// web/components/Sidebar.tsx
"use client";

import { useState, useEffect } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  LayoutDashboard,
  Search,
  Radio,
  UserSearch,
  Globe,
  Network,
  FileText,
  Smartphone,
  Settings,
  Stethoscope,
  ShieldCheck,
  LogOut,
  ChevronLeft,
  ChevronRight,
  CircleDot,
  Menu,
  X,
} from "lucide-react";

export interface NavItem {
  key: string;
  href: string;
  label: string;
  icon: typeof LayoutDashboard;
}

export const NAV_ITEMS: NavItem[] = [
  { key: "dashboard", href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { key: "analyze", href: "/analyze", label: "Analyze Email", icon: Search },
  { key: "live-mail", href: "/live-mail", label: "Live Mail Analysis", icon: Radio },
  { key: "investigations", href: "/investigations", label: "Investigations", icon: UserSearch },
  { key: "intel", href: "/intel", label: "IOC / URL Intelligence", icon: Globe },
  { key: "attack-graph", href: "/attack-graph", label: "Attack Graph", icon: Network },
  { key: "reports", href: "/reports", label: "Evidence & Reports", icon: FileText },
  { key: "alerts", href: "/alerts", label: "Mobile Alerts", icon: Smartphone },
  { key: "settings", href: "/settings", label: "Settings", icon: Settings },
  { key: "diagnostics", href: "/diagnostics", label: "Diagnostics", icon: Stethoscope },
];

export default function Sidebar() {
  const pathname = usePathname();
  const router = useRouter();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [sessionActive, setSessionActive] = useState<boolean | null>(null);

  useEffect(() => {
    setMobileOpen(false);
  }, [pathname]);

  useEffect(() => {
    if (pathname === "/login" || pathname === "/signup") return;
    let active = true;
    fetch("/api/auth/session", { credentials: "include", cache: "no-store" })
      .then((res) => res.json())
      .then((json) => {
        if (active) setSessionActive(Boolean(json?.data?.authenticated ?? json?.authenticated));
      })
      .catch(() => {
        if (active) setSessionActive(false);
      });
    return () => {
      active = false;
    };
  }, [pathname]);

  async function handleLogout() {
    try {
      await fetch("/api/auth/logout", { method: "POST", credentials: "include" });
      router.push("/login");
      router.refresh();
    } catch {
      router.push("/login");
    }
  }

  // Hide sidebar entirely on authentication routes
  if (pathname === "/login" || pathname === "/signup") return null;

  return (
    <>
      {/* Mobile Drawer Trigger */}
      <button
        type="button"
        onClick={() => setMobileOpen(true)}
        className="md:hidden fixed bottom-4 right-4 z-40 p-3 rounded-full bg-accent text-[#06141a] border border-accent-hover hover:bg-accent-hover transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent/50"
        aria-label="Open navigation menu"
      >
        <Menu className="h-5 w-5" strokeWidth={1.5} />
      </button>

      {/* Mobile Backdrop */}
      {mobileOpen && (
        <div
          className="md:hidden fixed inset-0 z-40 bg-black/60"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside
        className={`border-r border-soc-border bg-soc-bg flex flex-col h-screen transition-[width] duration-200 ease-[cubic-bezier(0.22,1,0.36,1)] z-50 shrink-0 ${
          mobileOpen ? "fixed inset-y-0 left-0 w-64" : "hidden md:flex sticky top-0"
        } ${!mobileOpen && collapsed ? "w-16" : "w-64"}`}
      >
        {/* Brand Header */}
        <div className="h-14 flex items-center justify-between px-4 border-b border-soc-border shrink-0">
          <div className="flex items-center gap-3 min-w-0 flex-1">
            <div className="p-2 rounded-lg bg-soc-surface border border-soc-border shrink-0">
              <ShieldCheck className="h-4 w-4 text-accent" strokeWidth={1.5} />
            </div>
            {(!collapsed || mobileOpen) && (
              <div className="min-w-0">
                <span className="font-semibold text-sm text-slate-100 font-mono block leading-tight">
                  EMAILSHIELD <span className="text-accent font-mono">INDIA</span>
                </span>
                <span className="ops-eyebrow block">SOC console</span>
              </div>
            )}
          </div>
          {mobileOpen && (
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="md:hidden p-1 rounded text-slate-400 hover:text-slate-100 transition-colors"
              aria-label="Close navigation menu"
            >
              <X className="h-4 w-4" strokeWidth={1.5} />
            </button>
          )}
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-2 py-3 space-y-1 overflow-y-auto scrollbar-thin">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = pathname === item.href || (item.href !== "/dashboard" && pathname.startsWith(item.href));

            return (
              <Link
                key={item.href}
                href={item.href}
                title={collapsed && !mobileOpen ? item.label : undefined}
                className={`flex items-center gap-3 px-3 py-2 h-9 rounded-lg text-sm font-medium transition-colors duration-150 ${
                  isActive
                    ? "bg-soc-surface-2 text-accent border border-soc-border-light"
                    : "text-slate-400 hover:text-slate-100 hover:bg-soc-surface"
                } ${collapsed && !mobileOpen ? "justify-center px-2" : ""}`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${isActive ? "text-accent" : "text-slate-400"}`} strokeWidth={1.5} />
                {(!collapsed || mobileOpen) && <span className="truncate">{item.label}</span>}
              </Link>
            );
          })}
        </nav>

        {/* Session State Footer */}
        <div className="p-3 border-t border-soc-border shrink-0 space-y-2">
          {(!collapsed || mobileOpen) && (
            <div className="px-2 py-1 flex items-center gap-2 text-xs text-slate-400 font-mono">
              <CircleDot
                strokeWidth={1.5}
                className={`h-3.5 w-3.5 shrink-0 ${
                  sessionActive === false ? "text-status-error" : "text-status-connected"
                }`}
              />
              <span className="truncate">
                {sessionActive === false ? "Session expired" : "RLS session active"}
              </span>
            </div>
          )}

          <button
            type="button"
            onClick={handleLogout}
            title={collapsed && !mobileOpen ? "Logout" : undefined}
            className={`flex items-center gap-3 w-full px-3 py-2 h-9 text-xs font-medium text-severity-critical hover:bg-severity-critical-bg/30 rounded-lg transition-colors duration-150 ${
              collapsed && !mobileOpen ? "justify-center px-2" : ""
            }`}
          >
            <LogOut className="h-4 w-4 shrink-0" strokeWidth={1.5} />
            {(!collapsed || mobileOpen) && <span>Logout</span>}
          </button>

          {/* Collapse / Expand Toggle Button */}
          <button
            type="button"
            onClick={() => setCollapsed(!collapsed)}
            className="hidden md:flex items-center justify-center w-full py-2 border-t border-soc-border text-slate-400 hover:text-slate-100 hover:bg-soc-surface-2 transition-colors duration-150 rounded-lg text-xs"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? <ChevronRight className="h-4 w-4" strokeWidth={1.5} /> : <ChevronLeft className="h-4 w-4" strokeWidth={1.5} />}
          </button>
        </div>
      </aside>
    </>
  );
}
