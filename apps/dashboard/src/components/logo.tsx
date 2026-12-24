/** A gate: two posts and the one path between them. */
export function Logo({ className = "size-5" }: { className?: string }) {
  return (
    <svg viewBox="0 0 20 20" className={className} aria-hidden fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
      <path d="M4 3v14M16 3v14" />
      <path d="M8 10h4" stroke="var(--allow)" />
      <path d="M8 5.5h1M8 14.5h1" opacity=".45" />
    </svg>
  );
}
