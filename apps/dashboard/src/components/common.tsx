"use client";

import { AlertTriangle, Ban, Check, CircleAlert, EyeOff, Hourglass, Info, type LucideIcon, OctagonAlert } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api";
import { ago, dateTime, words } from "@/lib/format";
import { cn } from "@/lib/utils";

export function PageHeader({ title, description, children }: { title: string; description?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-lg font-semibold tracking-tight">{title}</h1>
        {description && <p className="text-muted-foreground mt-0.5 max-w-2xl">{description}</p>}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  );
}

export function Panel({ title, aside, children, className, flush }: { title?: React.ReactNode; aside?: React.ReactNode; children: React.ReactNode; className?: string; flush?: boolean }) {
  return (
    <section className={cn("bg-card min-w-0 rounded-lg border", className)}>
      {title && (
        <header className="flex min-h-11 items-center justify-between gap-3 border-b px-4 py-2">
          <h2 className="font-medium">{title}</h2>
          {aside && <div className="text-muted-foreground flex items-center gap-2 text-xs">{aside}</div>}
        </header>
      )}
      <div className={flush ? "" : "p-4"}>{children}</div>
    </section>
  );
}

const TONES = {
  allow: "bg-allow/12 text-allow-ink",
  redact: "bg-redact/12 text-redact-ink",
  approval: "bg-approval/15 text-approval-ink",
  block: "bg-block/12 text-block-ink",
  serious: "bg-serious/15 text-serious-ink",
  neutral: "bg-secondary text-muted-foreground",
};
export type Tone = keyof typeof TONES;

export function Tag({ tone = "neutral", icon: Icon, children }: { tone?: Tone; icon?: LucideIcon; children: React.ReactNode }) {
  return (
    <span className={cn("inline-flex h-5 items-center gap-1 rounded px-1.5 text-xs font-medium whitespace-nowrap", TONES[tone])}>
      {Icon && <Icon className="size-3" aria-hidden />}
      {children}
    </span>
  );
}

const DECISIONS: Record<string, { tone: Tone; icon: LucideIcon; label: string }> = {
  allow: { tone: "allow", icon: Check, label: "Allowed" },
  redact: { tone: "redact", icon: EyeOff, label: "Redacted" },
  require_approval: { tone: "approval", icon: Hourglass, label: "Needs approval" },
  block: { tone: "block", icon: Ban, label: "Blocked" },
};
export function DecisionTag({ decision }: { decision: string }) {
  const d = DECISIONS[decision];
  return d ? <Tag tone={d.tone} icon={d.icon}>{d.label}</Tag> : <Tag>{words(decision)}</Tag>;
}

const LEVELS: Record<string, { tone: Tone; icon: LucideIcon }> = {
  low: { tone: "neutral", icon: Info },
  medium: { tone: "approval", icon: CircleAlert },
  high: { tone: "serious", icon: AlertTriangle },
  critical: { tone: "block", icon: OctagonAlert },
};
export function LevelTag({ level, score }: { level: string; score?: number }) {
  const l = LEVELS[level] ?? { tone: "neutral" as Tone, icon: Info };
  return (
    <Tag tone={l.tone} icon={l.icon}>
      {words(level)}
      {score !== undefined && <span className="tabular-nums opacity-80">{score.toFixed(2)}</span>}
    </Tag>
  );
}

const STATES: Record<string, Tone> = {
  active: "allow", completed: "allow", approved: "allow", resolved: "allow", consumed: "neutral", pending: "approval", queued: "approval",
  running: "redact", investigating: "redact", clarification_requested: "redact", open: "block", failed: "block", rejected: "block", suspended: "block",
  timed_out: "serious", executing: "redact",
};
export const StateTag = ({ state }: { state: string }) => <Tag tone={STATES[state] ?? "neutral"}>{words(state)}</Tag>;

export function Empty({ title, children, action }: { title: string; children?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-12 text-center">
      <p className="font-medium">{title}</p>
      {children && <p className="text-muted-foreground mt-1 max-w-md text-balance">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Failure({ error, retry }: { error: Error; retry?: () => void }) {
  const denied = error instanceof ApiError && error.status === 403;
  return (
    <div role="alert" className="flex flex-col items-center px-6 py-12 text-center">
      <p className="font-medium">{denied ? "Your role cannot view this" : "This could not be loaded"}</p>
      <p className="text-muted-foreground mt-1">{denied ? "Ask a workspace owner for access." : `${error.message}.`}</p>
      {retry && !denied && <Button variant="outline" size="sm" className="mt-4" onClick={retry}>Try again</Button>}
    </div>
  );
}

export function FormError({ error }: { error: Error | null | undefined }) {
  if (!error) return null;
  const problems = error instanceof ApiError ? error.problems : [];
  return (
    <div role="alert" className="border-block/30 bg-block/8 text-block-ink rounded-md border px-3 py-2 text-xs">
      <p className="font-medium">{error.message}</p>
      {problems.map((p, i) => (
        <p key={i} className="mt-0.5"><code className="font-mono">{p.path}</code> {p.message}</p>
      ))}
    </div>
  );
}

export function Loading({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2 p-4" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className="h-7 w-full" />)}
    </div>
  );
}

interface Queryish<T> { data?: T; error: Error | null; isPending: boolean; refetch: () => unknown }
/** One place that decides between loading, failure, empty and content. */
export function Async<T>({ query, children, empty, isEmpty, rows }: { query: Queryish<T>; children: (data: T) => React.ReactNode; empty?: React.ReactNode; isEmpty?: (d: T) => boolean; rows?: number }) {
  if (query.data !== undefined) return empty && isEmpty?.(query.data) ? empty : children(query.data);
  if (query.error) return <Failure error={query.error} retry={() => void query.refetch()} />;
  return <Loading rows={rows} />;
}

export function Table({ head, children, label }: { head: (string | { label: string; right?: boolean })[]; children: React.ReactNode; label: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left" aria-label={label}>
        <thead>
          <tr className="text-muted-foreground border-b text-xs">
            {head.map((h, i) => {
              const c = typeof h === "string" ? { label: h } : h;
              return <th key={i} scope="col" className={cn("h-8 px-3 font-medium whitespace-nowrap first:pl-4 last:pr-4", "right" in c && c.right && "text-right")}>{c.label}</th>;
            })}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

/** A row that opens something. The first cell should hold a real link or button for keyboard users. */
export function Row({ onClick, children, selected }: { onClick?: () => void; children: React.ReactNode; selected?: boolean }) {
  return (
    <tr onClick={onClick} data-selected={selected || undefined} className={cn("data-selected:bg-accent border-b last:border-0", onClick && "hover:bg-accent/60 cursor-pointer")}>
      {children}
    </tr>
  );
}
export function Cell({ children, className, right, mono }: { children?: React.ReactNode; className?: string; right?: boolean; mono?: boolean }) {
  return <td className={cn("h-10 px-3 py-1.5 first:pl-4 last:pr-4", right && "text-right tabular-nums", mono && "font-mono text-xs", className)}>{children}</td>;
}

/** Re-renders on a timer so that "3m ago" stays true. */
export function Time({ iso, absolute }: { iso: string | null | undefined; absolute?: boolean }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 15_000);
    return () => clearInterval(t);
  }, []);
  if (!iso) return <span className="text-muted-foreground">never</span>;
  return <time dateTime={iso} title={dateTime(iso)} className="whitespace-nowrap tabular-nums">{absolute ? dateTime(iso) : ago(iso, now)}</time>;
}

export function Select({ value, onChange, options, label, className }: { value: string; onChange: (v: string) => void; options: (string | { value: string; label: string })[]; label: string; className?: string }) {
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value)} className={cn("select border-input bg-card focus-visible:ring-ring/50 h-8 rounded-md border pr-8 pl-2.5 text-[13px] outline-none focus-visible:ring-[3px]", className)}>
      {options.map((o) => {
        const v = typeof o === "string" ? { value: o, label: words(o) } : o;
        return <option key={v.value} value={v.value}>{v.label}</option>;
      })}
    </select>
  );
}

export function Facts({ items }: { items: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-2">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted-foreground">{k}</dt>
          <dd className="min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Code({ children, className }: { children: string; className?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="group relative">
      <pre className={cn("bg-muted overflow-auto rounded-md border p-3 font-mono text-xs leading-5", className)}>{children}</pre>
      <button
        type="button"
        className="bg-card text-muted-foreground hover:text-foreground absolute top-2 right-2 rounded border px-1.5 text-xs opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
        onClick={() => void navigator.clipboard.writeText(children).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1500); })}
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}
export const Json = ({ value }: { value: unknown }) => <Code className="max-h-80">{JSON.stringify(value, null, 2) ?? "null"}</Code>;

export const TextLink = ({ href, children }: { href: string; children: React.ReactNode }) => (
  <Link href={href} onClick={(e) => e.stopPropagation()} className="font-medium underline-offset-4 hover:underline">{children}</Link>
);

export function Field({ label, hint, error, children }: { label: string; hint?: string; error?: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1.5">
      <span className="font-medium">{label}</span>
      {children}
      {error ? <span role="alert" className="text-block-ink block text-xs">{error}</span> : hint && <span className="text-muted-foreground block text-xs">{hint}</span>}
    </label>
  );
}
