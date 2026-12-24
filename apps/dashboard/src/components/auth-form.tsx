"use client";

import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Field, FormError } from "@/components/common";
import { Logo } from "@/components/logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, type S } from "@/lib/api";

const login = z.object({ email: z.email("Enter an email address"), password: z.string().min(1, "Enter your password"), name: z.string().optional(), workspace_name: z.string().optional() });
const register = login.extend({
  name: z.string().min(1, "Enter your name"),
  workspace_name: z.string().min(1, "Name your workspace"),
  password: z.string().min(12, "Use at least 12 characters"),
});
type Values = z.infer<typeof login>;

export function AuthForm({ mode }: { mode: "login" | "register" }) {
  const isNew = mode === "register";
  const router = useRouter();
  const client = useQueryClient();
  const form = useForm<Values>({ resolver: zodResolver(isNew ? register : login), defaultValues: { email: "", password: "", name: "", workspace_name: "" } });
  const { errors } = form.formState;
  const submit = useMutation({
    mutationFn: (v: Values) => api<S["Me"]>(`/auth/${mode}`, { body: isNew ? v : { email: v.email, password: v.password } }),
    onSuccess: (me) => {
      client.clear();
      client.setQueryData(["me"], me);
      const next = new URLSearchParams(window.location.search).get("next");
      // Only same-site paths: "//host" and "/\host" would leave the site.
      router.replace(next && /^\/(?![/\\])/.test(next) ? next : "/");
    },
  });
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <div className="w-full max-w-sm">
        <div className="mb-8 flex items-center gap-2 font-semibold"><Logo /> AgentGuard</div>
        <h1 className="text-xl font-semibold tracking-tight">{isNew ? "Create your account" : "Sign in"}</h1>
        <p className="text-muted-foreground mt-1 mb-6">{isNew ? "You will own the first workspace." : "Review what your agents are doing."}</p>
        <form className="space-y-4" noValidate onSubmit={form.handleSubmit((v) => submit.mutate(v))}>
          {isNew && <Field label="Name" error={errors.name?.message}><Input autoComplete="name" {...form.register("name")} /></Field>}
          <Field label="Email" error={errors.email?.message}><Input type="email" autoComplete="email" {...form.register("email")} /></Field>
          <Field label="Password" error={errors.password?.message} hint={isNew ? "At least 12 characters" : undefined}>
            <Input type="password" autoComplete={isNew ? "new-password" : "current-password"} {...form.register("password")} />
          </Field>
          {isNew && <Field label="Workspace" error={errors.workspace_name?.message}><Input placeholder="Platform team" {...form.register("workspace_name")} /></Field>}
          <FormError error={submit.error} />
          <Button type="submit" className="w-full" disabled={submit.isPending}>{submit.isPending ? "One moment" : isNew ? "Create account" : "Sign in"}</Button>
        </form>
        <p className="text-muted-foreground mt-6">
          {isNew ? "Already registered? " : "New here? "}
          <Link className="text-foreground font-medium underline underline-offset-4" href={isNew ? "/login" : "/register"}>{isNew ? "Sign in" : "Create an account"}</Link>
        </p>
      </div>
    </main>
  );
}
