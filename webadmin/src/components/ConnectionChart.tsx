import { Radio } from "lucide-react";
import type { Copy } from "../languages/us";
import { MAX_SAMPLE_AGE } from "../lib/useHub";
import type { Sample } from "../lib/useHub";

export function ConnectionChart({ samples, t, locale }: { samples: Sample[]; t: Copy; locale: string }) {
  const values = samples.map(sample => sample.active);
  const maximum = Math.max(0, ...values);
  const ceiling = Math.max(1, maximum);
  const first = samples[0];
  const last = samples.at(-1);
  const span = last && first ? last.time - first.time : 0;
  const segments: Sample[][] = [];
  for (const [index, sample] of samples.entries()) {
    if (index === 0 || sample.time - samples[index - 1].time > MAX_SAMPLE_AGE) segments.push([]);
    segments.at(-1)?.push(sample);
  }

  const x = (sample: Sample) => span ? 12 + (sample.time - first.time) / span * 776 : 400;
  const y = (sample: Sample) => 158 - sample.active / ceiling * 136;
  const numbers = new Intl.NumberFormat(locale);
  const showNumber = (value: number) => numbers.format(value);
  const times = new Intl.DateTimeFormat(locale, { hour: "numeric", minute: "2-digit", second: "2-digit" });
  const calendar = new Intl.DateTimeFormat(locale, { dateStyle: "short", timeStyle: "medium" });
  const acrossDates = first && last && new Date(first.time).toDateString() !== new Date(last.time).toDateString();
  const clock = acrossDates ? calendar : times;
  const range = first && last ? clock.formatRange(first.time, last.time) : "";
  const plural = new Intl.PluralRules(locale).select(samples.length);
  const observationLabel = {
    one: t.observationsOne, few: t.observationsFew, many: t.observationsMany,
    other: t.observationsMany, zero: t.observationsMany, two: t.observationsFew,
  }[plural];

  return (
    <section className="card activity-card">
      <div className="card-heading">
        <div>
          <h2>{t.activityTitle}</h2>
          <p>{t.activitySub}</p>
        </div>
      </div>
      <div className="connection-chart">
        {last && <div className="connection-axis" aria-hidden="true"><span>{showNumber(ceiling)}</span><span>0</span></div>}
        <div className="plot" data-testid="connection-plot">
          <svg viewBox="0 0 800 180" aria-hidden="true" preserveAspectRatio="none">
            <path d="M0 22H800M0 67H800M0 113H800M0 158H800" className="chart-grid" />
            {segments.map((segment, index) => (
              <polyline key={index} points={segment.map(sample => x(sample) + "," + y(sample)).join(" ")}
                fill="none" stroke="#4466d8" strokeWidth="2.5" vectorEffect="non-scaling-stroke" />
            ))}
            {samples.map((sample, index) =>
              <circle key={index} cx={x(sample)} cy={y(sample)} r={sample === last ? 5 : 3}
                fill="#4466d8" />
            )}
          </svg>
          {!last && (
            <div className="empty-plot">
              <span className="empty-icon"><Radio size={25} aria-hidden="true" /></span>
              <strong>{t.noObservations}</strong>
              <p>{t.noObservationsSub}</p>
            </div>
          )}
        </div>
      </div>
      {last && (
        <div className="connection-chart-summary">
          <p>{range} · {showNumber(samples.length)} {observationLabel}</p>
          <dl aria-label={t.activeConnections}>
            <div><dt>{t.chartLast}</dt><dd>{showNumber(last.active)}</dd></div>
            <div><dt>{t.chartMin}</dt><dd>{showNumber(Math.min(...values))}</dd></div>
            <div><dt>{t.chartMax}</dt><dd>{showNumber(maximum)}</dd></div>
          </dl>
          {segments.length > 1 && <p>{t.chartGaps}</p>}
        </div>
      )}
    </section>
  );
}
