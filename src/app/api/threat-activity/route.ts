import { NextResponse } from "next/server";

const RADAR_BASE = "https://api.cloudflare.com/client/v4/radar/attacks/layer7";
const BACKEND_BASE = process.env.SENTINEL_API_BASE || "http://localhost:8000";
const CACHE_TTL_MS = 5 * 60 * 1000;
let cachedRadar: { savedAt: number; payload: Record<string, unknown> } | null = null;

type RadarEnvelope = {
  success?: boolean;
  errors?: Array<{ message?: string }>;
  result?: {
    meta?: { lastUpdated?: string; confidenceInfo?: { level?: number | null } | null; units?: Array<{ value?: string }> };
    serie_0?: { timestamps?: string[]; values?: string[] };
    attacks?: { timestamps?: string[]; values?: string[] };
    top_0?: Array<{
      originCountryAlpha2?: string;
      originCountryName?: string;
      targetCountryAlpha2?: string;
      targetCountryName?: string;
      value?: string;
    }>;
  };
};

export async function GET(request: Request) {
  const cookie = request.headers.get("cookie");
  if (!cookie) return NextResponse.json({ status: "unauthorized", message: "Sign in to view workspace data." }, { status: 401 });

  try {
    const session = await fetch(`${BACKEND_BASE}/api/v1/auth/me`, {
      headers: { cookie },
      cache: "no-store",
      signal: AbortSignal.timeout(5000),
    });
    if (!session.ok) return NextResponse.json({ status: "unauthorized", message: "Your session is no longer valid." }, { status: 401 });
  } catch {
    return NextResponse.json({ status: "unavailable", message: "The Sentinel API is not reachable." }, { status: 503 });
  }

  const token = process.env.CLOUDFLARE_API_TOKEN?.trim();
  if (!token) {
    return NextResponse.json({
      status: "not_configured",
      source: "Cloudflare Radar",
      message: "Add a read-only Cloudflare API token to the project .env.local file, then restart Next.js.",
    });
  }
  if (cachedRadar && Date.now() - cachedRadar.savedAt < CACHE_TTL_MS) {
    return NextResponse.json({ ...cachedRadar.payload, cached: true });
  }

  const headers = { Authorization: `Bearer ${token}`, Accept: "application/json" };
  const seriesUrl = new URL(`${RADAR_BASE}/timeseries`);
  seriesUrl.search = new URLSearchParams({ dateRange: "7d", aggInterval: "1h", name: "attacks", format: "json" }).toString();
  const pairsUrl = new URL(`${RADAR_BASE}/top/attacks`);
  // Cloudflare Radar accepts relative ranges such as 1d and 7d, not 24h.
  pairsUrl.search = new URLSearchParams({ dateRange: "1d", limit: "8", format: "json" }).toString();

  try {
    const [seriesResponse, pairsResponse] = await Promise.all([
      fetch(seriesUrl, { headers, cache: "no-store", signal: AbortSignal.timeout(10000) }),
      fetch(pairsUrl, { headers, cache: "no-store", signal: AbortSignal.timeout(10000) }),
    ]);
    if (!seriesResponse.ok || !pairsResponse.ok) {
      return NextResponse.json({
        status: "provider_error",
        source: "Cloudflare Radar",
        message: seriesResponse.status === 401 || pairsResponse.status === 401 || seriesResponse.status === 403 || pairsResponse.status === 403
          ? "Cloudflare rejected the token. Check that it is valid and has User Details: Read permission."
          : "Cloudflare Radar could not return the requested data. Try again shortly.",
      }, { status: 502 });
    }

    const [series, pairs] = await Promise.all([
      seriesResponse.json() as Promise<RadarEnvelope>,
      pairsResponse.json() as Promise<RadarEnvelope>,
    ]);
    const seriesResult = series.result;
    const attackSeries = seriesResult?.attacks ?? seriesResult?.serie_0;
    if (series.success !== true || pairs.success !== true || !seriesResult || !attackSeries) {
      return NextResponse.json({ status: "provider_error", source: "Cloudflare Radar", message: "Cloudflare returned an incomplete Radar response." }, { status: 502 });
    }

    const timestamps = attackSeries.timestamps ?? [];
    const values = attackSeries.values ?? [];
    const trend = timestamps.flatMap((timestamp, index) => {
      const value = Number(values[index]);
      return Number.isFinite(value) ? [{ timestamp, value }] : [];
    });
    const corridors = (pairs.result?.top_0 ?? []).flatMap((pair) => {
      const share = Number(pair.value);
      if (!pair.originCountryAlpha2 || !pair.targetCountryAlpha2 || !Number.isFinite(share)) return [];
      return [{
        originCode: pair.originCountryAlpha2,
        origin: pair.originCountryName ?? pair.originCountryAlpha2,
        targetCode: pair.targetCountryAlpha2,
        target: pair.targetCountryName ?? pair.targetCountryAlpha2,
        share,
      }];
    });

    const payload = {
      status: "ready",
      source: "Cloudflare Radar · Layer 7 attacks",
      fetchedAt: new Date().toISOString(),
      lastUpdated: seriesResult.meta?.lastUpdated ?? pairs.result?.meta?.lastUpdated ?? null,
      confidence: seriesResult.meta?.confidenceInfo?.level ?? pairs.result?.meta?.confidenceInfo?.level ?? null,
      unit: seriesResult.meta?.units?.[0]?.value ?? "Cloudflare Radar units",
      range: "Hourly trend · last 7 days",
      trend,
      corridors,
      cached: false,
    };
    cachedRadar = { savedAt: Date.now(), payload };
    return NextResponse.json(payload);
  } catch {
    return NextResponse.json({ status: "unavailable", source: "Cloudflare Radar", message: "The Radar request timed out or returned invalid data. Try refreshing." }, { status: 502 });
  }
}
