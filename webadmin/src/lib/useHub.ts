import { useCallback, useEffect, useRef, useState } from "react";
import { readBoundedJson } from "./read-bounded-json";
import { MAX_STATUS_RESPONSE_BYTES, parseSnapshot, UnsupportedStatusContract } from "./status";
import type { HubSnapshot } from "./status";
import { observeSearch } from "./search-monitoring";
import type { SearchObservation } from "./search-monitoring";
import { observeTransfers } from "./transfer-monitoring";
import type { TransferObservation } from "./transfer-monitoring";

const POLL_INTERVAL = 5_000;
export const MAX_SAMPLE_AGE = 15_000;

type Failure = "offline" | "unconfigured" | "busy" | "unauthorized" | "invalid" | "incompatible" | "timeout";
type ReadState = "connecting" | "live" | Failure;
export type Connection = ReadState | "paused" | "stale" | "staticPreview";
type StatusResult = { snapshot: HubSnapshot } | { failure: Failure };
type StatusReader = (signal: AbortSignal, automatic: boolean) => Promise<StatusResult>;

export interface Sample {
  time: number;
  active: number;
}

const adapterErrors: Readonly<Record<string, readonly [number, Failure]>> = {
  api_unconfigured: [503, "unconfigured"],
  api_busy: [429, "busy"],
  api_unauthorized: [502, "unauthorized"],
  invalid_api_response: [502, "invalid"],
  incompatible_api_version: [502, "incompatible"],
  api_timeout: [504, "timeout"],
  api_unavailable: [502, "offline"],
};

async function adapterFailure(response: Response): Promise<Failure> {
  try {
    const body = await readBoundedJson(response);
    if (body && typeof body === "object" && "error" in body &&
        typeof body.error === "string" && Object.hasOwn(adapterErrors, body.error)) {
      const [status, failure] = adapterErrors[body.error];
      if (response.status === status) return failure;
    }
  } catch {
    // A non-adapter or unreadable error response is just unavailable.
  }
  return "offline";
}

async function readLocalStatus(signal: AbortSignal): Promise<StatusResult> {
  const response = await fetch("./admin-api/v1/status", {
    signal,
    cache: "no-store",
    credentials: "same-origin",
    redirect: "error",
  });
  if (!response.ok) return { failure: await adapterFailure(response) };
  try {
    return { snapshot: parseSnapshot(await readBoundedJson(response, MAX_STATUS_RESPONSE_BYTES)) };
  } catch (error) {
    return { failure: error instanceof UnsupportedStatusContract ? "incompatible" : "invalid" };
  }
}

export function useHub(autoRefresh: boolean, enabled: boolean, readStatus: StatusReader = readLocalStatus) {
  const [lastRead, setLastRead] = useState<ReadState>("connecting");
  const [snapshot, setSnapshot] = useState<HubSnapshot | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [checked, setChecked] = useState<number | null>(null);
  const [completedChecks, setCompletedChecks] = useState(0);
  const [stale, setStale] = useState(false);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [searchSamples, setSearchSamples] = useState<SearchObservation[]>([]);
  const [transferSamples, setTransferSamples] = useState<TransferObservation[]>([]);
  const active = useRef<AbortController | null>(null);
  const lastObservation = useRef<{
    time: number; ageClockStart: number; sourceAge: number; uptime: bigint;
    sourceTime?: number; sourceUptimeMs?: number; instanceId?: string;
  } | null>(null);

  const snapshotAge = useCallback((time = Date.now(), monotonic = performance.now()) => {
    const previous = lastObservation.current;
    return previous
      ? previous.sourceAge + Math.max(time - previous.time, monotonic - previous.ageClockStart)
      : 0;
  }, []);

  const refresh = useCallback(async (automatic = false) => {
    if (!enabled || active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const timer = setTimeout(() => controller.abort("timeout"), 4_000);
    setRefreshing(true);
    const fail = (failure: Failure) => {
      if (active.current !== controller) return;
      setLastRead(controller.signal.aborted ? "timeout" : failure);
      setSnapshot(null);
      lastObservation.current = null;
      setSamples([]);
      setSearchSamples([]);
      setTransferSamples([]);
    };
    try {
      const result = await readStatus(controller.signal, automatic);
      if (active.current !== controller) return;
      if (controller.signal.aborted) {
        fail("timeout");
        return;
      }
      if ("failure" in result) {
        fail(result.failure);
        return;
      }
      const value = result.snapshot;
      const time = Date.now();
      const monotonic = performance.now();
      const uptime = BigInt(value.server.uptime_seconds);
      const previous = lastObservation.current;
      const clockReversed = time < (previous?.time ?? time);
      const sourceTime = value.observation?.observed_unix_ms;
      const sourceUptimeMs = value.observation?.uptime_ms;
      const instanceId = value.server.instance_id;
      const restarted = previous !== null && (instanceId !== previous.instanceId || uptime < previous.uptime ||
        (sourceUptimeMs !== undefined && previous.sourceUptimeMs !== undefined && sourceUptimeMs < previous.sourceUptimeMs));
      const repeated = previous && !restarted && (sourceUptimeMs === undefined
        ? sourceTime !== undefined && sourceTime === previous.sourceTime && previous.sourceUptimeMs === undefined
        : sourceUptimeMs === previous.sourceUptimeMs);
      const sourceAge = Math.max(value.observation?.source_age_ms ?? 0,
        repeated ? snapshotAge(time, monotonic) : 0);
      lastObservation.current = { time, ageClockStart: monotonic, sourceAge, uptime, sourceTime, sourceUptimeMs, instanceId };
      setSnapshot(value);
      setLastRead("live");
      setChecked(time);
      setStale(sourceAge >= MAX_SAMPLE_AGE);
      const hasCounters = sourceTime !== undefined || value.server.core_running;
      if (!hasCounters || repeated || sourceAge >= MAX_SAMPLE_AGE) {
        if (restarted) setSamples([]);
        if (!hasCounters || !value.search || restarted) setSearchSamples([]);
        if (!hasCounters || !value.transfers || restarted) setTransferSamples([]);
        return;
      }
      setSearchSamples(previous => observeSearch(restarted ? [] : previous, value, monotonic));
      setTransferSamples(previous => observeTransfers(restarted ? [] : previous, value, monotonic));
      setSamples(previous => [
        ...(restarted || clockReversed ? [] : previous),
        { time, active: value.network.active_connections },
      ].slice(-30));
    } catch {
      fail("offline");
    } finally {
      clearTimeout(timer);
      if (active.current === controller) {
        active.current = null;
        setRefreshing(false);
        setCompletedChecks(previous => previous + 1);
      }
    }
  }, [enabled, readStatus, snapshotAge]);

  const refreshAfterServiceChange = useCallback(async () => {
    const previous = active.current;
    active.current = null;
    previous?.abort();
    lastObservation.current = null;
    setSnapshot(null);
    setChecked(null);
    setStale(false);
    setSamples([]);
    setSearchSamples([]);
    setTransferSamples([]);
    setLastRead("connecting");
    await refresh();
  }, [refresh]);

  useEffect(() => {
    if (!enabled) return;
    let mounted = true;
    queueMicrotask(() => { if (mounted) void refresh(); });
    return () => {
      mounted = false;
      const controller = active.current;
      active.current = null;
      controller?.abort();
    };
  }, [enabled, refresh]);

  useEffect(() => {
    if (!enabled || !autoRefresh) return;
    const timer = setInterval(() => void refresh(true), POLL_INTERVAL);
    return () => clearInterval(timer);
  }, [enabled, autoRefresh, refresh]);

  useEffect(() => {
    if (!snapshot) return;
    let timer: ReturnType<typeof setTimeout>;
    const updateFreshness = () => {
      clearTimeout(timer);
      const observation = lastObservation.current;
      if (!observation) return;
      // The wall clock can reveal time spent suspended and then be adjusted backward.
      const monotonic = performance.now();
      const age = snapshotAge(Date.now(), monotonic);
      observation.ageClockStart = monotonic - (age - observation.sourceAge);
      const remaining = MAX_SAMPLE_AGE - age;
      setStale(remaining <= 0);
      if (remaining > 0) timer = setTimeout(updateFreshness, remaining);
    };
    updateFreshness();
    document.addEventListener("visibilitychange", updateFreshness);
    window.addEventListener("pageshow", updateFreshness);
    return () => {
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", updateFreshness);
      window.removeEventListener("pageshow", updateFreshness);
    };
  }, [snapshot, snapshotAge]);

  let connection: Connection = enabled ? lastRead : "staticPreview";
  if (connection === "live" && stale) connection = "stale";
  if (connection === "live" && !autoRefresh) connection = "paused";
  const isHistorical = () => !autoRefresh || snapshotAge() >= MAX_SAMPLE_AGE;
  const clearSearchSamples = useCallback(() => setSearchSamples([]), []);
  const clearTransferSamples = useCallback(() => setTransferSamples([]), []);
  return {
    connection, snapshot, refreshing, checked, completedChecks, isHistorical, samples,
    searchSamples, clearSearchSamples, transferSamples, clearTransferSamples, refresh, refreshAfterServiceChange,
  };
}
