import { useCallback, useEffect, useRef, useState } from 'react';
import { notifications } from '@mantine/notifications';

export interface Poll<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  refresh: () => void;
}

/**
 * Loads fn now and every intervalMs (0: once), while the tab is visible.
 * deps change the request (for example a sandbox name).
 */
export function usePoll<T>(fn: () => Promise<T>, intervalMs: number, deps: unknown[] = []): Poll<T> {
  const [data, setData] = useState<T>();
  const [error, setError] = useState<unknown>();
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const seq = useRef(0);

  const refresh = useCallback(() => {
    const mine = ++seq.current;
    fnRef.current().then(
      (d) => {
        if (mine !== seq.current) return; // a newer request is in flight
        setData(d);
        setError(undefined);
        setLoading(false);
      },
      (e: unknown) => {
        if (mine !== seq.current) return;
        setError(e);
        setLoading(false);
      },
    );
  }, []);

  useEffect(() => {
    setLoading(true);
    setData(undefined);
    refresh();
    if (intervalMs <= 0) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') refresh();
    }, intervalMs);
    return () => window.clearInterval(id);
    // deps are the caller's request parameters
  }, [refresh, intervalMs, ...deps]);

  return { data, error, loading, refresh };
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Shows warnings a successful change reported (e.g. a sandbox not updated). */
export function notifyWarnings(warnings: string[] | undefined): void {
  for (const w of warnings ?? []) {
    notifications.show({ color: 'yellow', title: 'Warning', message: w, autoClose: false });
  }
}

/**
 * Wraps an action: tracks whether it runs, reports failure as a red
 * notification and success (if given) as a green one. Returns whether it
 * succeeded.
 */
export function useAction(): [boolean, (fn: () => Promise<unknown>, success?: string) => Promise<boolean>] {
  const [busy, setBusy] = useState(false);
  const run = useCallback(async (fn: () => Promise<unknown>, success?: string) => {
    setBusy(true);
    try {
      await fn();
      if (success) notifications.show({ color: 'green', message: success });
      return true;
    } catch (e) {
      notifications.show({ color: 'red', title: 'Failed', message: errorMessage(e), autoClose: 10000 });
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  return [busy, run];
}
