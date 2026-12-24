"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Bot, ChartNoAxesColumn, FlaskConical, LayoutDashboard, LogOut, type LucideIcon, Menu, Moon, Plug, ScrollText, Settings, ShieldAlert, Siren, Sun, UserCheck, Workflow, Wrench } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useTheme } from "next-themes";
import { useState } from "react";
import { Failure, Select, Tag } from "@/components/common";
import { Logo } from "@/components/logo";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type S } from "@/lib/api";
import { SessionProvider, useSession } from "@/lib/session";
import { cn } from "@/lib/utils";

type Item = [href: string, label: string, icon: LucideIcon];
const GROUPS: [string, Item[]][] = [
  ["Observe", [["/", "Overview", LayoutDashboard], ["/monitor", "Live Monitor", Activity], ["/events", "Security Events", ShieldAlert], ["/incidents", "Incidents", Siren]]],
  ["Control", [["/approvals", "Approvals", UserCheck], ["/policies", "Policies", Workflow], ["/agents", "Agents", Bot], ["/tools", "Tool Registry", Wrench]]],
  ["Verify", [["/playground", "Playground", FlaskConical], ["/benchmarks", "Benchmarks", ChartNoAxesColumn], ["/audit", "Audit Logs", ScrollText]]],
  ["Workspace", [["/integrations", "Integrations", Plug], ["/settings", "Settings", Settings]]],
];

export function Shell({ children }: { children: React.ReactNode }) {
  return (
    <SessionProvider
      fallback={<div className="mx-auto max-w-5xl space-y-3 p-10" aria-busy="true"><Skeleton className="h-6 w-40" /><Skeleton className="h-40 w-full" /></div>}
      failure={(error, retry) => <div className="grid min-h-dvh place-items-center"><Failure error={error} retry={retry} /></div>}
    >
      <Frame>{children}</Frame>
    </SessionProvider>
  );
}

function Frame({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const { workspace } = useSession();
  return (
    <div className="lg:grid lg:min-h-dvh lg:grid-cols-[14rem_minmax(0,1fr)]">
      <a href="#main" className="bg-primary text-primary-foreground sr-only z-50 rounded px-3 py-1 focus:not-sr-only focus:fixed focus:top-2 focus:left-2">Skip to content</a>
      <aside className="bg-sidebar sticky top-0 hidden h-dvh flex-col border-r lg:flex"><Nav /></aside>
      <header className="bg-background sticky top-0 z-20 flex h-12 items-center gap-2 border-b px-3 lg:hidden">
        <Sheet open={open} onOpenChange={setOpen}>
          <SheetTrigger asChild><Button variant="ghost" size="icon" aria-label="Open navigation"><Menu /></Button></SheetTrigger>
          <SheetContent side="left" className="bg-sidebar w-60 gap-0 p-0"><SheetTitle className="sr-only">Navigation</SheetTitle><Nav onNavigate={() => setOpen(false)} /></SheetContent>
        </Sheet>
        <Logo /> <span className="font-semibold">AgentGuard</span>
      </header>
      <main id="main" className="min-w-0">
        {workspace.is_demo && (
          <p className="bg-approval/12 text-approval-ink border-b px-4 py-1.5 text-xs lg:px-8">Demo workspace: agents, traffic and data are synthetic. Decisions are real gateway decisions.</p>
        )}
        <div className="mx-auto max-w-[88rem] p-4 lg:px-8 lg:py-7">{children}</div>
      </main>
    </div>
  );
}

function Nav({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname();
  const router = useRouter();
  const client = useQueryClient();
  const { me, workspace, switchTo } = useSession();
  const { resolvedTheme, setTheme } = useTheme();
  const pending = useQuery({ queryKey: ["approvals", "pending"], queryFn: () => api<S["Page_ApprovalOut_"]>("/approvals?status=pending&limit=100"), refetchInterval: 15_000 });
  const logout = useMutation({ mutationFn: () => api("/auth/logout", { method: "POST" }), onSettled: () => { client.clear(); router.replace("/login"); } });
  const waiting = pending.data?.items.length ?? 0;
  return (
    <>
      <div className="flex h-12 items-center gap-2 px-4 font-semibold"><Logo /> AgentGuard</div>
      <div className="px-3 pb-3">
        <Select label="Workspace" className="w-full" value={workspace.workspace_id} onChange={switchTo} options={me.workspaces.map((w) => ({ value: w.workspace_id, label: w.name }))} />
      </div>
      <nav aria-label="Main" className="flex-1 space-y-4 overflow-y-auto px-3 pb-4">
        {GROUPS.map(([group, items]) => (
          <div key={group}>
            <p className="text-muted-foreground px-2 pb-1 text-xs">{group}</p>
            {items.map(([href, label, Icon]) => {
              const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
              return (
                <Link key={href} href={href} onClick={onNavigate} aria-current={active ? "page" : undefined}
                  className={cn("flex h-7.5 items-center gap-2.5 rounded-md px-2", active ? "bg-accent font-medium" : "text-muted-foreground hover:text-foreground hover:bg-accent/60")}>
                  <Icon className="size-4" aria-hidden /> <span className="flex-1">{label}</span>
                  {href === "/approvals" && waiting > 0 && <Tag tone="approval">{waiting}</Tag>}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>
      <div className="flex items-center gap-1 border-t p-3">
        <div className="min-w-0 flex-1 px-1"><p className="truncate font-medium">{me.name}</p><p className="text-muted-foreground truncate text-xs">{workspace.role.replace("_", " ")}</p></div>
        <Button variant="ghost" size="icon" className="size-7" aria-label="Switch between light and dark theme" onClick={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}><Sun className="hidden dark:block" /><Moon className="dark:hidden" /></Button>
        <Button variant="ghost" size="icon" className="size-7" aria-label="Sign out" onClick={() => logout.mutate()}><LogOut /></Button>
      </div>
    </>
  );
}

