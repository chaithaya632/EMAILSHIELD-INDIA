// web/components/Header.tsx
"use client";

import { type ReactNode, useEffect, useState } from "react";
import { CircleDot } from "lucide-react";

interface HeaderProps {
  title: string;
  description: string;
  actions?: ReactNode;
}

export function Header({ title, description, actions }: HeaderProps) {
  const [authStatus, setAuthStatus] = useState<"checking" | "authenticated" | "unauthenticated">("checking");

  useEffect(() => {
    let active = true;
    fetch("/api/auth/session", { credentials: "include", cache: "no-store" })
      .then((res) => (res.ok ? res.json() : null))
      .then((json) => {
        if (!active) return;
        const ok = Boolean(json?.data?.authenticated ?? json?.authenticated);
        setAuthStatus(ok ? "authenticated" : "unauthenticated");
      })
      .catch(() => {
        if (active) setAuthStatus("unauthenticated");
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <header className="sticky top-0 z-20 bg-soc-bg border-b border-soc-border h-14 flex items-center px-4 lg:px-6 gap-4 shrink-0">
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <span className="hidden sm:block ops-eyebrow">SOC</span>
          <span className="hidden sm:block text-slate-600">/</span>
          <h1 className="text-base lg:text-lg font-medium text-slate-100 truncate">{title}</h1>
        </div>
        <p className="text-xs text-slate-400 truncate hidden sm:block">{description}</p>
      </div>

      <div className="hidden md:flex items-center gap-2 text-xs text-slate-400 font-mono px-3 py-1 rounded-md bg-soc-surface border border-soc-border">
        <CircleDot
          strokeWidth={1.5}
          className={`h-3.5 w-3.5 ${
            authStatus === "unauthenticated"
              ? "text-status-error"
              : "text-status-connected"
          }`}
        />
        <span>{authStatus === "unauthenticated" ? "Sign in required" : "Authenticated"}</span>
      </div>

      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </header>
  );
}
