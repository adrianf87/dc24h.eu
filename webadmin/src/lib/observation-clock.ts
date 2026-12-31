export interface ObservationClock {
  at: number;
  sourceUptimeMs?: number;
}

export function observationTime(sample: ObservationClock): number {
  return sample.sourceUptimeMs ?? sample.at;
}

export function observationElapsed(before: ObservationClock, after: ObservationClock, maxGapMs: number): number | undefined {
  const browserGap = after.at - before.at;
  const elapsed = observationTime(after) - observationTime(before);
  if ((before.sourceUptimeMs === undefined) !== (after.sourceUptimeMs === undefined) ||
      browserGap < 0 || browserGap > maxGapMs || elapsed < 0 || elapsed > maxGapMs) return undefined;
  return elapsed;
}
