import { useEffect, useState } from "react";
import { serverTime, type BanClock } from "./bans";

export function useBanClock() {
  const [clock, setClock] = useState<BanClock | null>(null);
  const [tick, setTick] = useState(0);

  function observe(at: number | undefined) {
    const received = performance.now();
    setClock(at === undefined ? null : { at, received });
    setTick(received);
  }

  useEffect(() => {
    if (clock === null) return;
    const timer = setInterval(() => setTick(performance.now()), 1000);
    return () => clearInterval(timer);
  }, [clock]);

  return { now: serverTime(clock, tick), observe };
}
