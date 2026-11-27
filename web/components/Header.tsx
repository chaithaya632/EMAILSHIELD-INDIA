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
    <header className="sticky top-0 z-20 bg-soc-bg/95 backdrop-blur border-b border-soc-border h-14 flex items-center px-4 lg:px-6 gap-4 shrink-0">
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <span className="hidden sm:block ops-eyebrow">SOC /</span>
          <h1 className="text-base lg:text-lg font-semibold text-slate-100 truncate">{title}</h1>
        </div>
        <p className="text-xs text-slate-500 truncate hidden sm:block">{description}</p>
      </div>

      <div className="hidden md:flex items-center gap-2 text-[0.65rem] text-slate-500 font-mono px-2 py-1 rounded bg-soc-surface border border-soc-border">
        <CircleDot
          className={`h-2.5 w-2.5 ${
            authStatus === "unauthenticated"
              ? "text-status-error"
              : "text-status-connected animate-pulse"
          }`}
        />
        <span>{authStatus === "unauthenticated" ? "SIGN IN REQUIRED" : "AUTHENTICATED"}</span>
      </div>

      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </header>
  );
}
