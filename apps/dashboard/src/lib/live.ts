"use client";

import { useEffect, useRef, useState } from "react";
import type { S } from "./api";
import { useSession } from "./session";

export type LiveEvent = S["RequestOut"] & { tool: string; findings: number; categories: string[]; approval_id: string | null };
export type Connection = "connecting" | "live" | "reconnecting";
const MAX_ROWS = 300;

/**
 * Subscribe to the workspace's event stream. EventSource reconnects by itself and resumes from the
 * last event it saw. While paused, events are counted but not shown, and the buffer stays bounded.
 */
export function useLiveEvents(paused: boolean) {
  const { workspace } = useSession();
  const [events, setEvents] = useState<LiveEvent[]>([]);
  const [held, setHeld] = useState(0);
  const [connection, setConnection] = useState<Connection>("connecting");
  const [missed, setMissed] = useState(false);
  const pausedRef = useRef(paused);
  const buffer = useRef<LiveEvent[]>([]);

  useEffect(() => {
    pausedRef.current = paused;
    if (paused) return;
    const waiting = buffer.current;
    buffer.current = [];
    if (waiting.length) {
      setEvents((prev) => [...waiting, ...prev].slice(0, MAX_ROWS));
      setHeld(0);
    }
  }, [paused]);

  useEffect(() => {
    let source: EventSource;
    let timer: ReturnType<typeof setTimeout>;
    const open = () => {
      source = new EventSource(`/api/v1/events/stream?workspace_id=${workspace.workspace_id}`);
      source.addEventListener("ready", () => setConnection("live"));
      source.addEventListener("gap", () => setMissed(true));
      source.addEventListener("request", (m: MessageEvent<string>) => {
        const raw = JSON.parse(m.data) as LiveEvent;
        const event = { ...raw, tool_name: raw.tool };
        if (pausedRef.current) {
          buffer.current = [event, ...buffer.current].slice(0, MAX_ROWS);
          setHeld(buffer.current.length);
        } else {
          setEvents((prev) => (prev.some((e) => e.id === event.id) ? prev : [event, ...prev].slice(0, MAX_ROWS)));
        }
      });
      source.onerror = () => {
        setConnection("reconnecting");
        // The browser gives up for good on an HTTP error such as 502, so reopen it ourselves.
        if (source.readyState === EventSource.CLOSED) timer = setTimeout(open, 3000);
      };
    };
    open();
    return () => {
      clearTimeout(timer);
      source.close();
    };
  }, [workspace.workspace_id]);

  return { events, held, connection, missed, dismissMissed: () => setMissed(false) };
}
