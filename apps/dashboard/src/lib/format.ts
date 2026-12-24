export const number = (n: number) => n.toLocaleString("en-US");
export const percent = (n: number | null | undefined, digits = 1) => (n === null || n === undefined ? "n/a" : `${(n * 100).toFixed(digits)}%`);

export function ms(n: number | null | undefined): string {
  if (n === null || n === undefined) return "n/a";
  if (n >= 1000) return `${(n / 1000).toFixed(2)} s`;
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ms`;
}

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  if (s < 0) return `in ${span(-s)}`;
  return s < 5 ? "just now" : `${span(s)} ago`;
}

function span(s: number): string {
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86_400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86_400)}d`;
}

export const dateTime = (iso: string) =>
  new Date(iso).toLocaleString("en-GB", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });

export const words = (s: string) => s.replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
