import { TRANSFER_COUNTERS } from "./transfer-status.ts";
import { observationElapsed, observationTime } from "./observation-clock.ts";
import type { ObservationClock } from "./observation-clock.ts";
import type { TransferCounter } from "./transfer-status.ts";
import type { StatusCounter } from "./dashboard.ts";
import type { HubSnapshot } from "./status.ts";

export interface TransferObservation extends ObservationClock {
  uptime: StatusCounter;
  version: string;
  counters: Record<TransferCounter, StatusCounter>;
}
export interface TransferInterval {
  at: number;
  seconds: number;
  ctm: number;
  rcm: number;
  refusals: number;
  queued: number;
}
export const TRANSFER_HISTORY_LIMIT = 30;
export const TRANSFER_MIN_INTERVAL_MS = 1000;
export const TRANSFER_MAX_INTERVAL_MS = 15000;

// Input is a validated API snapshot. Retain only owned aggregate counters.
export function observeTransfers(previous: readonly TransferObservation[], snapshot: HubSnapshot, at: number): TransferObservation[] {
  const transfers = snapshot.transfers;
  if (!transfers || !Number.isFinite(at) || at < 0) return [];
  const counters = Object.fromEntries(TRANSFER_COUNTERS.map(key => [key, transfers.statistics[key]])) as TransferObservation["counters"];
  const sourceUptimeMs = snapshot.observation?.uptime_ms;
  const sample = {
    at, uptime: snapshot.server.uptime_seconds, version: snapshot.server.version, counters,
    ...(sourceUptimeMs === undefined ? {} : { sourceUptimeMs }),
  };
  const last = previous.at(-1);
  if (!last) return [sample];
  const elapsed = observationElapsed(last, sample, TRANSFER_MAX_INTERVAL_MS);
  if (elapsed === undefined ||
    BigInt(sample.uptime) < BigInt(last.uptime) || sample.version !== last.version ||
    TRANSFER_COUNTERS.some(key => BigInt(counters[key]) < BigInt(last.counters[key]))) return [sample];
  // Keep the original baseline and its increments through rapid manual refreshes.
  if (elapsed < TRANSFER_MIN_INTERVAL_MS) return [...previous];
  return [...previous, sample].slice(-TRANSFER_HISTORY_LIMIT);
}

export function transferIntervals(samples: readonly TransferObservation[]): TransferInterval[] {
  return samples.slice(1).map((sample, index) => {
    const before = samples[index];
    const at = observationTime(sample);
    const seconds = (at - observationTime(before)) / 1000;
    const rate = (key: TransferCounter) => Number(BigInt(sample.counters[key]) - BigInt(before.counters[key])) / seconds;
    return {
      at, seconds,
      ctm: rate("ctm_received"), rcm: rate("rcm_received"),
      refusals: rate("ctm_rejected") + rate("rcm_rejected") + rate("ctm_rate_limited") +
        rate("rcm_rate_limited") + rate("ctm_recipient_limited") + rate("rcm_recipient_limited"),
      queued: rate("ctm_queued") + rate("rcm_queued"),
    };
  });
}
