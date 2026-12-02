// web/app/signup/page.tsx
"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import { ShieldCheck, Lock, Mail, User, ArrowRight, CheckCircle2 } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function SignUpPage() {
  const router = useRouter();
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setInfoMessage(null);

    // Client-side validation
    const emailTrim = email.trim();
    if (!emailTrim || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailTrim)) {
      setError("Enter a valid email address.");
      return;
    }

    if (!password) {
      setError("Password is required.");
      return;
    }

    if (!confirmPassword) {
      setError("Please confirm your password.");
      return;
    }

    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setLoading(true);

    try {
      const res = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fullName: fullName.trim(),
          email: emailTrim,
          password,
          confirmPassword,
        }),
      });

      const data = await res.json();

      if (!res.ok || !data.success) {
        setError(data.error?.message || "Unable to create your account right now. Please try again.");
      } else {
        if (data.data?.session_created) {
          // Direct session established
          router.push("/dashboard");
          router.refresh();
        } else {
          // Email confirmation required
          setInfoMessage(
            data.data?.message ||
              "Account created. Please check your email to confirm your account before logging in."
          );
        }
      }
    } catch {
      setError("Unable to create your account right now. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="flex-1 flex items-center justify-center p-6 bg-soc-bg">
      <div className="w-full max-w-md bg-soc-surface border border-soc-border rounded-xl p-8 animate-fade-in">
        <div className="text-center mb-8">
          <div className="inline-flex p-3 bg-soc-surface-2 border border-soc-border rounded-xl mb-4 text-accent">
            <ShieldCheck className="w-7 h-7" strokeWidth={1.5} />
          </div>
          <h1 className="text-2xl font-semibold text-slate-100">
            EMAILSHIELD <span className="text-accent">INDIA</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Investigator account registration
          </p>
        </div>

        {error && (
          <div className="mb-6 p-4 bg-severity-critical-bg/40 border border-severity-critical/30 rounded-lg text-severity-critical text-xs font-medium">
            {error}
          </div>
        )}

        {infoMessage && (
          <div className="mb-6 p-4 bg-accent/10 border border-accent/30 rounded-lg text-accent text-xs font-medium flex items-start gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.5} />
            <div>
              <p>{infoMessage}</p>
              <div className="mt-3">
                <Link
                  href="/login"
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:underline"
                >
                  <span>Proceed to Login</span>
                  <ArrowRight className="w-3.5 h-3.5" strokeWidth={1.5} />
                </Link>
              </div>
            </div>
          </div>
        )}

        {!infoMessage && (
          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label htmlFor="signup-name" className="block text-xs font-medium text-slate-300 mb-2">
                Full name
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" strokeWidth={1.5} />
                <input
                  id="signup-name"
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Officer or analyst name"
                  className="w-full h-10 pl-10 pr-4 py-2 bg-soc-surface-2 border border-soc-border rounded-lg text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent transition-colors duration-150"
                />
              </div>
            </div>

            <div>
              <label htmlFor="signup-email" className="block text-xs font-medium text-slate-300 mb-2">
                Email address
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" strokeWidth={1.5} />
                <input
                  id="signup-email"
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
              <label htmlFor="signup-password" className="block text-xs font-medium text-slate-300 mb-2">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" strokeWidth={1.5} />
                <input
                  id="signup-password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter password"
                  className="w-full h-10 pl-10 pr-4 py-2 bg-soc-surface-2 border border-soc-border rounded-lg text-sm text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-accent transition-colors duration-150"
                />
              </div>
            </div>

            <div>
              <label htmlFor="signup-confirm-password" className="block text-xs font-medium text-slate-300 mb-2">
                Confirm password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" strokeWidth={1.5} />
                <input
                  id="signup-confirm-password"
                  type="password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter password"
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
              <span>{loading ? "Creating Account" : "Create Account"}</span>
              {!loading && <ArrowRight className="w-4 h-4" strokeWidth={1.5} />}
            </Button>
          </form>
        )}

        <div className="mt-6 pt-4 border-t border-soc-border text-center">
          <p className="text-xs text-slate-400">
            Already have an account?{" "}
            <Link href="/login" className="text-accent hover:underline font-medium">
              Login
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
