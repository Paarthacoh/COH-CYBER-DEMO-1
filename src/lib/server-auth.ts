import { NextResponse } from "next/server";

const BACKEND_BASE = process.env.SENTINEL_API_BASE || "http://localhost:8000";

export async function requireSentinelSession(request: Request): Promise<NextResponse | null> {
  const cookie = request.headers.get("cookie");
  if (!cookie) return NextResponse.json({ error: "Sign in to use this lookup." }, { status: 401 });
  try {
    const response = await fetch(`${BACKEND_BASE}/api/v1/auth/me`, {
      headers: { cookie },
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
    if (response.ok) return null;
    return NextResponse.json({ error: "Your session is no longer valid. Sign in again." }, { status: 401 });
  } catch {
    return NextResponse.json({ error: "The Sentinel API is not reachable." }, { status: 503 });
  }
}
