import type { Copy } from "../languages/us";
import { ROLE_KEYS } from "../lib/roles";
import { emptySessionFilter } from "../lib/users";
import type { SessionFilter } from "../lib/users";

export function SessionFilters({ t, filter, onChange, includeSid, counts }: {
  t: Copy;
  filter: SessionFilter;
  onChange: (value: SessionFilter) => void;
  includeSid?: boolean;
  counts?: { visible: number; total: number };
}) {
  const hasFilters = !!(filter.query || filter.transport || filter.role);
  return <>
    <div className="session-filters" role="group" aria-label={t.usersFilters}>
      <label>{includeSid ? t.usersSearchNicknameSid : t.usersSearchNickname}
        <input type="search" dir="auto" value={filter.query} maxLength={64}
          onChange={event => onChange({ ...filter, query: event.currentTarget.value })}/>
      </label>
      <label>{t.usersTransport}
        <select value={filter.transport}
          onChange={event => onChange({ ...filter, transport: event.currentTarget.value as SessionFilter["transport"] })}>
          <option value="">{t.usersAllTransports}</option>
          <option value="adc">ADC</option>
          <option value="adcs">ADCS</option>
        </select>
      </label>
      <label>{t.usersRole}
        <select value={filter.role}
          onChange={event => onChange({ ...filter, role: event.currentTarget.value as SessionFilter["role"] })}>
          <option value="">{t.usersAllRoles}</option>
          {ROLE_KEYS.map(role => <option key={role} value={role}>{t[`role_${role}`]}</option>)}
        </select>
      </label>
      <button className="button secondary" type="button" disabled={!hasFilters} onClick={() => onChange(emptySessionFilter)}>
        {t.usersClearFilters}
      </button>
    </div>
    {counts && <p className="session-filter-count" role="status">
      {counts.visible === 0 && counts.total > 0
        ? t.usersNoMatches
        : `${t.usersVisibleSessions} ${counts.visible} / ${counts.total}`}
    </p>}
  </>;
}
