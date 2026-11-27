/**
 * web/middleware.ts
 * Next.js Middleware for session refresh and route protection.
 * Refreshes auth sessions and redirects unauthenticated page navigations to /login.
 * API routes remain responsible for returning structured 401 JSON responses.
 */

import { createServerClient, type CookieOptions } from "@supabase/ssr";
import { NextResponse, type NextRequest } from "next/server";

const PROTECTED_PAGES = [
  "/dashboard",
  "/analyze",
  "/live-mail",
  "/investigations",
  "/attack-graph",
  "/intel",
  "/reports",
  "/alerts",
  "/settings",
  "/diagnostics",
];

export async function middleware(request: NextRequest) {
  let response = NextResponse.next({
    request: {
      headers: request.headers,
    },
  });

  const supabaseUrl = process.env.NEXT_PUBLIC_SUPABASE_URL || "https://wajnscjisvtdwohdcnnl.supabase.co";
  const supabaseAnonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || "sb_publishable_wF0aXuO4PUuTso83hvWSZg_3Ltyxz5Y";

  const accessToken = request.cookies.get("sb-access-token")?.value;

  const supabase = createServerClient(supabaseUrl, supabaseAnonKey, {
    global: accessToken ? { headers: { Authorization: `Bearer ${accessToken}` } } : undefined,
    cookies: {
      get(name: string) {
        return request.cookies.get(name)?.value;
      },
      set(name: string, value: string, options: CookieOptions) {
        request.cookies.set({ name, value, ...options });
        response = NextResponse.next({ request: { headers: request.headers } });
        response.cookies.set({ name, value, ...options });
      },
      remove(name: string, options: CookieOptions) {
        request.cookies.set({ name, value: "", ...options });
        response = NextResponse.next({ request: { headers: request.headers } });
        response.cookies.set({ name, value: "", ...options });
      },
    },
  });

  const { data: { user } } = await supabase.auth.getUser(accessToken || undefined);

  const { pathname } = request.nextUrl;
  const isProtectedPage = PROTECTED_PAGES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`)
  );

  // Only redirect browser page navigations when no valid session and no refresh token exist
  const hasRefreshToken = Boolean(request.cookies.get("sb-refresh-token")?.value);
  if (isProtectedPage && !user && !hasRefreshToken) {
    const loginUrl = new URL("/login", request.url);
    loginUrl.searchParams.set("next", pathname);
    return NextResponse.redirect(loginUrl);
  }

  return response;
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico).*)",
  ],
};
