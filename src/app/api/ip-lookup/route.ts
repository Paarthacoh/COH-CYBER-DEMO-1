import { isIP } from "node:net";
import { NextResponse } from "next/server";
import { requireSentinelSession } from "../../../lib/server-auth";

type AddressScope = "public" | "private" | "shared" | "loopback" | "link-local" | "reserved";

function ipv4Number(ip: string): number {
  return ip.split(".").reduce((value, octet) => value * 256 + Number(octet), 0) >>> 0;
}

function ipv4Scope(ip: string): AddressScope {
  const value = ipv4Number(ip);
  const inRange = (base: number, prefix: number) => {
    const mask = (0xffffffff << (32 - prefix)) >>> 0;
    return (value & mask) >>> 0 === (base & mask) >>> 0;
  };
  if (inRange(0x7f000000, 8)) return "loopback";
  if (inRange(0x0a000000, 8) || inRange(0xac100000, 12) || inRange(0xc0a80000, 16)) return "private";
  if (inRange(0xa9fe0000, 16)) return "link-local";
  if (inRange(0x64400000, 10)) return "shared";
  if (inRange(0x00000000, 8) || inRange(0xc0000000, 24) || inRange(0xc0000200, 23)
    || inRange(0xc0586300, 24) || inRange(0xc6120000, 15) || inRange(0xc6336400, 24)
    || inRange(0xcb007100, 24) || inRange(0xe0000000, 4) || inRange(0xf0000000, 4)) return "reserved";
  return "public";
}

function addressScope(ip: string, family: 4 | 6): AddressScope {
  if (family === 4) return ipv4Scope(ip);
  const lower = ip.toLowerCase();
  if (lower === "::1") return "loopback";
  if (lower === "::" || lower.startsWith("fc") || lower.startsWith("fd")) return "private";
  if (/^fe[89ab]/.test(lower)) return "link-local";
  if (lower.startsWith("ff")) return "reserved";
  const groups = lower.split(":");
  const firstHextet = Number.parseInt(groups[0] || "0", 16);
  const secondHextet = Number.parseInt(groups[1] || "0", 16);
  if (firstHextet === 0x2001 && secondHextet === 0x0db8) return "reserved";
  return firstHextet >= 0x2000 && firstHextet <= 0x3fff ? "public" : "reserved";
}

type GeoResponse = {
  success?: boolean;
  message?: string;
  continent?: string;
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  connection?: { asn?: number; org?: string; isp?: string; domain?: string };
  timezone?: { id?: string };
};

export async function POST(request: Request) {
  const unauthorized = await requireSentinelSession(request);
  if (unauthorized) return unauthorized;
  let body: { ip?: unknown; includeLocation?: unknown };
  try { body = await request.json(); }
  catch { return NextResponse.json({ error: "Send a JSON body with an ip field." }, { status: 400 }); }

  if (typeof body.ip !== "string" || body.ip.trim().length === 0) {
    return NextResponse.json({ error: "Enter an IPv4 or IPv6 address." }, { status: 400 });
  }
  const ip = body.ip.trim().replace(/^\[|\]$/g, "");
  const family = isIP(ip);
  if (family !== 4 && family !== 6) return NextResponse.json({ error: "Enter a valid IPv4 or IPv6 address." }, { status: 400 });

  const scope = addressScope(ip, family);
  const isPublic = scope === "public";
  let location: Record<string, unknown> | null = null;
  let locationStatus: "not_requested" | "complete" | "unavailable" | "not_public" = "not_requested";

  if (body.includeLocation === true) {
    if (!isPublic) {
      locationStatus = "not_public";
    } else {
      try {
          const response = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}?fields=success,message,continent,country,country_code,region,city,latitude,longitude,connection,timezone`, {
          cache: "no-store",
          signal: AbortSignal.timeout(6000),
        });
        if (!response.ok) throw new Error("provider unavailable");
        const data = await response.json() as GeoResponse;
        if (data.success === false) throw new Error(data.message || "provider lookup failed");
        location = {
          continent: data.continent ?? null,
          country: data.country ?? null,
          countryCode: data.country_code ?? null,
          region: data.region ?? null,
          city: data.city ?? null,
          latitude: data.latitude ?? null,
          longitude: data.longitude ?? null,
          asn: data.connection?.asn ?? null,
          organization: data.connection?.org ?? null,
          isp: data.connection?.isp ?? null,
          networkDomain: data.connection?.domain ?? null,
          timezone: data.timezone?.id ?? null,
        };
        locationStatus = "complete";
      } catch {
        locationStatus = "unavailable";
      }
    }
  }

  return NextResponse.json({
    ip,
    family,
    version: family === 4 ? "IPv4" : "IPv6",
    scope,
    isPublic,
    checkedAt: new Date().toISOString(),
    source: "Local address classification",
    locationStatus,
    location,
    locationSource: locationStatus === "complete" ? "ipwho.is" : null,
    limitations: "IP geolocation is an approximate network-level estimate, not a person’s location. Proxy/VPN flags are provider signals, not proof of malicious activity. Private and reserved ranges are classified locally and are never sent to the location provider.",
  });
}
