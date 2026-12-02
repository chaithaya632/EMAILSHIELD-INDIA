// web/app/login/page.tsx
"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { ShieldCheck, Lock, Mail, ArrowRight } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });

      const data = await res.json();

      if (!res.ok || !data.success) {
        setError(data.error?.message || "Invalid credentials");
      } else {
        router.push("/dashboard");
        router.refresh();
      }
    } catch {
      setError("Network error while signing in");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex-1 flex items-center justify-center p-6 bg-soc-bg">
      <div className="w-full max-w-md bg-soc-surface border border-soc-border rounded-xl p-8 animate-fade-in">
        <div className="text-center mb-8">
          <div className="inline-flex p-3 bg-soc-surface-2 border border-soc-border rounded-xl mb-3 text-accent">
            <ShieldCheck className="w-6 h-6" strokeWidth={1.5} />
          </div>
          <h1 className="text-2xl font-semibold text-slate-100">
            EMAILSHIELD <span className="text-accent">INDIA</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Email forensics and incident triage console
          </p>
        </div>

        {error && (
          <div className="mb-6 p-4 bg-severity-critical-bg/40 border border-severity-critical/30 rounded-lg text-severity-critical text-xs font-medium">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-300 mb-2">
              Email address
            </label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" strokeWidth={1.5} />
              <input
                id="login-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="investigator@agency.gov.in"
                className="w-full h-10 pl-10 pr-4 py-2 bg-soc-surface-2 border border-soc-border rounded-lg text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent font-mono transition-colors duration-150"
              />
            </div>
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-slate-300 mb-2">
              Password
            </label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" strokeWidth={1.5} />
              <input
                id="login-password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="w-full h-10 pl-10 pr-4 py-2 bg-soc-surface-2 border border-soc-border rounded-lg text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent transition-colors duration-150"
              />
            </div>
          </div>

          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={loading}
            className="w-full mt-2"
          >
            <span>{loading ? "Authenticating" : "Login"}</span>
            {!loading && <ArrowRight className="w-4 h-4" strokeWidth={1.5} />}
          </Button>
        </form>

        <div className="mt-6 pt-4 border-t border-soc-border text-center">
          <p className="text-xs text-slate-400">
            Don&apos;t have an account?{" "}
            <Link href="/signup" className="text-accent hover:underline font-medium">
              Create Account
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
