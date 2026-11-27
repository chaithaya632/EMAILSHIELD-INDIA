/**
 * web/lib/supabase/route.ts
 * Request-scoped Supabase client helper specifically designed for API Route Handlers.
 * Handles HTTP-only cookies, automatic refresh on expired access tokens, and Authorization: Bearer <jwt> headers.
 */

import { createServerClient, type CookieOptions } from "@supabase/ssr";
import { cookies } from "next/headers";
import { NextRequest } from "next/server";

function getSupabaseConfig() {
  return {
    supabaseUrl: process.env.NEXT_PUBLIC_SUPABASE_URL || "https://wajnscjisvtdwohdcnnl.supabase.co",
    supabaseAnonKey: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY || "sb_publishable_wF0aXuO4PUuTso83hvWSZg_3Ltyxz5Y",
  };
}

async function buildRouteClient(token?: string | null) {
  const cookieStore = await cookies();
  const { supabaseUrl, supabaseAnonKey } = getSupabaseConfig();

  return createServerClient(supabaseUrl, supabaseAnonKey, {
    global: token ? { headers: { Authorization: `Bearer ${token}` } } : undefined,
    cookies: {
      get(name: string) {
        return cookieStore.get(name)?.value;
      },
      set(name: string, value: string, options: CookieOptions) {
        try {
          cookieStore.set({ name, value, ...options });
        } catch {
          // ignore if response headers already sent
        }
      },
      remove(name: string, options: CookieOptions) {
        try {
          cookieStore.set({ name, value: "", ...options, maxAge: 0 });
        } catch {
          // ignore
        }
      },
    },
  });
}

export async function createRouteClient(request?: NextRequest) {
  const cookieStore = await cookies();
  const authHeader = request?.headers.get("Authorization");
  const bearerToken = authHeader?.startsWith("Bearer ") ? authHeader.substring(7).trim() : null;
  const token = bearerToken || cookieStore.get("sb-access-token")?.value;
  return await buildRouteClient(token);
}

export async function getAuthenticatedUser(request?: NextRequest) {
  const cookieStore = await cookies();
  const authHeader = request?.headers.get("Authorization");
  const bearerToken = authHeader?.startsWith("Bearer ") ? authHeader.substring(7).trim() : null;
  const accessToken = bearerToken || cookieStore.get("sb-access-token")?.value;
  const refreshToken = cookieStore.get("sb-refresh-token")?.value;

  const client = await createRouteClient(request);

  if (accessToken) {
    const { data: { user }, error } = await client.auth.getUser(accessToken);
    if (!error && user) {
      return { user, client, error: null };
    }
  }

  // Fallback 1: check @supabase/ssr managed session cookies
  const ssrRes = await client.auth.getUser();
  if (!ssrRes.error && ssrRes.data?.user) {
    return { user: ssrRes.data.user, client, error: null };
  }

  // Fallback 2: refresh expired sb-access-token using sb-refresh-token (only for cookie sessions, not explicit bearer header)
  if (!bearerToken && refreshToken) {
    const { data: refreshed, error: refErr } = await client.auth.refreshSession({
      refresh_token: refreshToken,
    });
    if (!refErr && refreshed.session && refreshed.user) {
      try {
        cookieStore.set("sb-access-token", refreshed.session.access_token, {
          httpOnly: true,
          secure: process.env.NODE_ENV === "production",
          sameSite: "lax",
          path: "/",
          maxAge: refreshed.session.expires_in,
        });
        cookieStore.set("sb-refresh-token", refreshed.session.refresh_token, {
          httpOnly: true,
          secure: process.env.NODE_ENV === "production",
          sameSite: "lax",
          path: "/",
          maxAge: 60 * 60 * 24 * 7,
        });
      } catch {
        // ignore if cookies immutable
      }
      const refreshedClient = await buildRouteClient(refreshed.session.access_token);
      return { user: refreshed.user, client: refreshedClient, error: null };
    }
  }

  return { user: null, client, error: new Error("Unauthenticated") };
}
