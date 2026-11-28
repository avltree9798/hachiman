import { useCallback, useEffect, useState } from "react";
import { ApiError } from "../api/client";
import type { Page } from "../api/types";

/** Loads a cursor-paginated list; `deps` reset the list (e.g. filters). */
export function useCursorList<T>(fetchPage: (cursor?: string) => Promise<Page<T>>, deps: unknown[]) {
  const [items, setItems] = useState<T[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (cursor?: string) => {
    setLoading(true);
    try {
      const page = await fetchPage(cursor);
      setItems((prev) => (cursor ? [...prev, ...page.items] : page.items));
      setNext(page.next_cursor);
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Couldn't load data.");
    } finally {
      setLoading(false);
    }
  }, deps);

  useEffect(() => { void load(); }, [load]);
  return { items, next, loading, error, reload: () => load(), more: () => (next ? load(next) : undefined) };
}
