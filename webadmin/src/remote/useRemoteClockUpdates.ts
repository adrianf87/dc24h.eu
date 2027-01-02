import { useEffect } from "react";

export function useRemoteClockUpdates(summaryDeadline: number | null, sessionDeadline: number | null, setClock: (clock: number) => void) {
  useEffect(() => {
    const updateClock = () => setClock(performance.now());
    const timer = window.setInterval(updateClock, 1_000);
    document.addEventListener("visibilitychange", updateClock);
    window.addEventListener("pageshow", updateClock);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", updateClock);
      window.removeEventListener("pageshow", updateClock);
    };
  }, [setClock]);
  useEffect(() => {
    const deadlines = [summaryDeadline, sessionDeadline].filter(deadline => deadline !== null);
    const timers = deadlines.map(deadline => window.setTimeout(
      () => setClock(performance.now()), Math.max(0, Math.ceil(deadline - performance.now())),
    ));
    return () => timers.forEach(timer => window.clearTimeout(timer));
  }, [summaryDeadline, sessionDeadline, setClock]);
}
