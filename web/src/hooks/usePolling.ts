import { useEffect, useRef } from "react";

/** Polls only while the page is visible (default 60 s), backing off
 *  exponentially (up to 10 min) after failures (REQ-CAP-008, REQ-CLD-020). */
export function usePolling(fn: () => Promise<void>, intervalMs = 60_000): void {
  const fnRef = useRef(fn);
  fnRef.current = fn;
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let failures = 0;
    let stopped = false;
    const schedule = (ms: number) => {
      if (timer) clearTimeout(timer);
      if (!stopped && document.visibilityState === "visible") timer = setTimeout(run, ms);
    };
    const run = async () => {
      if (document.visibilityState !== "visible") return;
      try {
        await fnRef.current();
        failures = 0;
      } catch {
        failures += 1;
      }
      schedule(Math.min(intervalMs * 2 ** failures, 600_000));
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") schedule(0);
      else if (timer) clearTimeout(timer);
    };
    document.addEventListener("visibilitychange", onVisibility);
    schedule(0);
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [intervalMs]);
}
