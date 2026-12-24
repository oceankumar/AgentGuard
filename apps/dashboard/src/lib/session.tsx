"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useMemo, useState } from "react";
import { api, ApiError, type S, setWorkspace } from "./api";

type Membership = S["Membership"];
interface Session {
  me: S["Me"];
  workspace: Membership;
  can: (permission: string) => boolean;
  switchTo: (id: string) => void;
}

const Context = createContext<Session | null>(null);
const KEY = "agentguard.workspace";

export function SessionProvider({ children, fallback, failure }: { children: React.ReactNode; fallback: React.ReactNode; failure: (e: Error, retry: () => void) => React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const client = useQueryClient();
  const [chosen, choose] = useState<string | null>(() => (typeof window === "undefined" ? null : localStorage.getItem(KEY)));
  const { data: me, error, refetch } = useQuery({ queryKey: ["me"], queryFn: () => api<S["Me"]>("/auth/me"), staleTime: 60_000, retry: false });
  const signedOut = error instanceof ApiError && error.status === 401;

  useEffect(() => {
    if (signedOut) router.replace(`/login?next=${encodeURIComponent(pathname)}`);
  }, [signedOut, router, pathname]);

  const workspace = me?.workspaces.find((w) => w.workspace_id === chosen) ?? me?.workspaces[0];
  const session = useMemo<Session | null>(() => {
    if (!me || !workspace) return null;
    // Set while rendering, before any child query runs with the wrong tenant.
    setWorkspace(workspace.workspace_id);
    return {
      me,
      workspace,
      can: (p) => workspace.permissions.includes(p),
      switchTo: (id) => {
        localStorage.setItem(KEY, id);
        client.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
        choose(id);
      },
    };
  }, [me, workspace, client]);

  if (error && !signedOut) return failure(error, () => void refetch());
  if (!session) return fallback;
  return (
    <Context.Provider value={session} key={session.workspace.workspace_id}>
      {children}
    </Context.Provider>
  );
}

export function useSession(): Session {
  const s = useContext(Context);
  if (!s) throw new Error("useSession outside SessionProvider");
  return s;
}
