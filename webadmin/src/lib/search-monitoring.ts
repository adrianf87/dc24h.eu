import { SEARCH_COUNTERS } from "./search-status.ts";
import type { SearchCounter } from "./search-status.ts";
import type { StatusCounter } from "./dashboard.ts";
import type { HubSnapshot } from "./status.ts";

export interface SearchObservation {
  at: number;
  sourceUptimeMs?: number;
  uptime: StatusCounter;
  version: string;
  counters: Record<SearchCounter, StatusCounter>;
}
export interface SearchInterval {
  at: number;
  seconds: number;
  queries: number;
  results: number;
  refusals: number;
  queued: number;
}
export const SEARCH_HISTORY_LIMIT = 30;
export const SEARCH_MIN_INTERVAL_MS = 1000;
export const SEARCH_MAX_INTERVAL_MS = 15000;

export function searchObservationTime(sample: SearchObservation): number {
  return sample.sourceUptimeMs ?? sample.at;
}

// Only sanitized aggregate counters enter this bounded, browser-local history.
export function observeSearch(previous: readonly SearchObservation[], snapshot: HubSnapshot, at: number): SearchObservation[] {
  const search = snapshot.search;
  if (!search || !Number.isFinite(at) || at < 0) return [];
  const counters = Object.fromEntries(SEARCH_COUNTERS.map(key => [key, search.statistics[key]])) as SearchObservation["counters"];
  const sourceUptimeMs = snapshot.observation?.uptime_ms;
  const sample = {
    at, uptime: snapshot.server.uptime_seconds, version: snapshot.server.version, counters,
    ...(sourceUptimeMs === undefined ? {} : { sourceUptimeMs }),
  };
  const last = previous.at(-1);
  if (!last) return [sample];
  const elapsed = searchObservationTime(sample) - searchObservationTime(last);
  if ((sourceUptimeMs === undefined) !== (last.sourceUptimeMs === undefined) ||
    at < last.at || at - last.at > SEARCH_MAX_INTERVAL_MS || elapsed < 0 || elapsed > SEARCH_MAX_INTERVAL_MS ||
    BigInt(sample.uptime) < BigInt(last.uptime) || sample.version !== last.version ||
    SEARCH_COUNTERS.some(key => BigInt(counters[key]) < BigInt(last.counters[key]))) return [sample];
  // Rapid manual refreshes still update the snapshot, without unstable tiny intervals.
  if (elapsed < SEARCH_MIN_INTERVAL_MS) return [...previous];
  return [...previous, sample].slice(-SEARCH_HISTORY_LIMIT);
}

export function searchIntervals(samples: readonly SearchObservation[]): SearchInterval[] {
  return samples.slice(1).map((sample, index) => {
    const before = samples[index];
    const at = searchObservationTime(sample);
    const seconds = (at - searchObservationTime(before)) / 1000;
    const rate = (key: SearchCounter) => Number(BigInt(sample.counters[key]) - BigInt(before.counters[key])) / seconds;
    return {
      at, seconds,
      queries: rate("queries_received"), results: rate("results_received"),
      refusals: rate("queries_rejected") + rate("queries_rate_limited") + rate("results_rejected") +
        rate("results_rate_limited") + rate("results_recipient_limited"),
      queued: rate("query_queued") + rate("result_queued"),
    };
  });
}
