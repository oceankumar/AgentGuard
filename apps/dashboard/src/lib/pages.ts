"use client";

import { useInfiniteQuery } from "@tanstack/react-query";
import { api, query } from "./api";

interface Page<T> { items: T[]; next_cursor?: string | null }

/** Cursor pagination as one growing list. */
export function usePages<T>(key: string, path: string, params: Record<string, string | null | undefined>, options: { cursorParam?: string; refetchInterval?: number } = {}) {
  const q = useInfiniteQuery({
    queryKey: [key, path, params],
    queryFn: ({ pageParam }) => api<Page<T>>(`${path}${query({ ...params, limit: 50, [options.cursorParam ?? "cursor"]: pageParam })}`),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.next_cursor ?? null,
    refetchInterval: options.refetchInterval,
  });
  return { ...q, data: q.data?.pages.flatMap((p) => p.items) };
}
