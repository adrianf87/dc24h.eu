import { MESSAGE_SCHEDULE_DAYS, messageScheduleWindow } from "../../lib/message-actions.ts";

const monday = Date.UTC(2024, 0, 1);

function weekdayLabels(language: string, style: "long" | "short") {
  const format = new Intl.DateTimeFormat(language, { weekday: style, timeZone: "UTC" });
  return MESSAGE_SCHEDULE_DAYS.map((_, index) => format.format(monday + index * 86_400_000));
}

export function scheduleLabel(value: string, language: string) {
  const [hours, days] = value.split("@");
  if (days === undefined) return hours;
  const selected = days.split(",");
  const labels = weekdayLabels(language, "short").filter((_, index) => selected.includes(MESSAGE_SCHEDULE_DAYS[index]));
  return `${hours} · ${labels.join(", ")}`;
}

export function MessageSchedule({ language, value, change }: {
  language: "en-US" | "pl"; value: string | undefined; change: (value: string | undefined) => void;
}) {
  const local = (english: string, polish: string) => language === "pl" ? polish : english;
  const [hours, weekdays] = value?.split("@") ?? [];
  const [start, end] = hours?.split("-") ?? ["", ""];
  const days = new Set(weekdays === undefined ? MESSAGE_SCHEDULE_DAYS : weekdays.split(",").filter(Boolean));
  const fullLabels = weekdayLabels(language, "long");
  const shortLabels = weekdayLabels(language, "short");

  function update(startTime: string, endTime: string) {
    const active = MESSAGE_SCHEDULE_DAYS.filter(day => days.has(day));
    const suffix = active.length === MESSAGE_SCHEDULE_DAYS.length ? "" : `@${active.join(",")}`;
    change(`${startTime}-${endTime}${suffix}`);
  }

  return <>
    <label className="api-confirm">
      <input type="checkbox" checked={value !== undefined}
        onChange={event => change(event.currentTarget.checked ? "08:00-22:00" : undefined)}/>
      {local("Limit scheduled sends to UTC hours", "Ogranicz zaplanowaną wysyłkę do godzin UTC")}
    </label>
    {value !== undefined && <>
      <div className="operation-split balanced-split">
        <label>{local("Start (UTC)", "Początek (UTC)")}
          <input type="time" required value={start} onChange={event => update(event.currentTarget.value, end)}/>
        </label>
        <label>{local("End (UTC)", "Koniec (UTC)")}
          <input type="time" required value={end} onChange={event => update(start, event.currentTarget.value)}/>
        </label>
      </div>
      <fieldset>
        <legend>{local("Days the window starts", "Dni rozpoczęcia okna wysyłki")}</legend>
        <div className="api-actions">
          {MESSAGE_SCHEDULE_DAYS.map((day, index) => <label key={day} className="api-confirm">
            <input type="checkbox" checked={days.has(day)} aria-label={fullLabels[index]}
              onChange={event => {
                if (event.currentTarget.checked) days.add(day);
                else days.delete(day);
                update(start, end);
              }}/>
            {shortLabels[index]}
          </label>)}
        </div>
      </fieldset>
      {days.size === 0 && <p role="alert">{local("Select at least one day.", "Wybierz co najmniej jeden dzień.")}</p>}
      {days.size > 0 && !messageScheduleWindow(value) &&
        <p role="alert">{local("Choose two different UTC times.", "Wybierz dwie różne godziny UTC.")}</p>}
    </>}
  </>;
}
