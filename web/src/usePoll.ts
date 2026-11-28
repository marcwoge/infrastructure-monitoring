// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useState } from "react";

export type PollState<T> = { data?: T; error?: Error; updatedAt?: Date; refresh: () => void };

/** Loads `fn` immediately and then every `intervalMs`; keeps the last good data on errors. */
export function usePoll<T>(fn: () => Promise<T>, intervalMs: number): PollState<T> {
  const [state, setState] = useState<Omit<PollState<T>, "refresh">>({});

  const load = useCallback(() => {
    fn()
      .then((data) => setState({ data, updatedAt: new Date() }))
      .catch((error: Error) => setState((s) => ({ ...s, error })));
  }, [fn]);

  useEffect(() => {
    load();
    const id = window.setInterval(load, intervalMs);
    return () => window.clearInterval(id);
  }, [load, intervalMs]);

  return { ...state, refresh: load };
}
