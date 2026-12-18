import { lookup as dnsLookup, resolve4, resolve6, resolveCname, resolveMx, resolveNs } from "node:dns/promises";
import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP, type LookupFunction } from "node:net";
import type { TLSSocket } from "node:tls";
import { NextResponse } from "next/server";
import { requireSentinelSession } from "../../../lib/server-auth";

type Signal = { title: string; detail: string; points: number };
type Reputation = {
  status: "match" | "no_match" | "not_configured" | "unavailable" | "not_requested";
  message: string;
  threat?: string;
  urlStatus?: string;
  dateAdded?: string;
  reference?: string;
  tags?: string[];
};
type SiteFinding = { title: string; detail: string; severity: "review" | "info" };
type SiteInspection = {
  status: "complete" | "blocked" | "unavailable";
  message: string;
  httpStatus?: number;
  contentType?: string;
  server?: string;
  technologies?: string[];
  findings?: SiteFinding[];
  redirectNotFollowed?: boolean;
  vulnerabilityNote?: string;
};
type LookupStatus = "complete" | "blocked" | "unavailable" | "not_requested";
type EvidenceLookup<T> = { status: LookupStatus; message: string; checkedAt?: string; data?: T };

async function dnsEvidence(host: string): Promise<EvidenceLookup<Record<string, unknown>>> {
  const checkedAt = new Date().toISOString();
  if (isIP(host.replace(/^\[|\]$/g, ""))) return { status: "not_requested", message: "DNS record lookup is not applicable to an IP address.", checkedAt };
  try {
    const [a, aaaa, cname, mx, ns] = await Promise.all([
      resolve4(host).catch(() => []), resolve6(host).catch(() => []), resolveCname(host).catch(() => []),
      resolveMx(host).catch(() => []), resolveNs(host).catch(() => []),
    ]);
    return { status: "complete", message: "DNS records returned by the configured system resolver; records can change over time.", checkedAt, data: { a, aaaa, cname, mx: mx.map((row) => ({ exchange: row.exchange, priority: row.priority })), ns } };
  } catch {
    return { status: "unavailable", message: "The DNS resolver could not complete this lookup.", checkedAt };
  }
}

async function rdapEvidence(host: string): Promise<EvidenceLookup<Record<string, unknown>>> {
  const checkedAt = new Date().toISOString();
  if (isIP(host.replace(/^\[|\]$/g, ""))) return { status: "not_requested", message: "This registration lookup currently covers domain names, not IP network registrations.", checkedAt };
  try {
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(host)}`, { cache: "no-store", signal: AbortSignal.timeout(7000), headers: { Accept: "application/rdap+json, application/json" } });
    if (!response.ok) return { status: "unavailable", message: `RDAP did not return registration data (HTTP ${response.status}).`, checkedAt };
    const data = await response.json() as { ldhName?: string; handle?: string; events?: Array<{ eventAction?: string; eventDate?: string }>; entities?: Array<{ roles?: string[]; vcardArray?: unknown[] }> };
    const registrar = data.entities?.find((entity) => entity.roles?.includes("registrar"));
    const vcard = Array.isArray(registrar?.vcardArray) && Array.isArray(registrar.vcardArray[1]) ? registrar.vcardArray[1] as unknown[][] : [];
    const registrarName = vcard.find((row) => row[0] === "fn")?.[3];
    return { status: "complete", message: "Registration data published through RDAP; privacy redactions and registry coverage may limit fields.", checkedAt, data: { domain: data.ldhName ?? host, handle: data.handle, registrar: typeof registrarName === "string" ? registrarName : undefined, events: data.events?.filter((event) => ["registration", "expiration", "last changed"].includes((event.eventAction ?? "").toLowerCase())).map((event) => ({ action: event.eventAction, date: event.eventDate })) ?? [] } };
  } catch {
    return { status: "unavailable", message: "RDAP registration data could not be reached or parsed.", checkedAt };
  }
}

type RedirectHop = { url: string; status: number; location?: string };
async function redirectEvidence(start: URL): Promise<EvidenceLookup<RedirectHop[]>> {
  const checkedAt = new Date().toISOString();
  const hops: RedirectHop[] = [];
  let current = new URL(start);
  try {
    for (let count = 0; count < 1; count++) {
      if (!(["http:", "https:"].includes(current.protocol)) || current.username || current.password || (current.port && !["80", "443"].includes(current.port))) throw new Error("Only public HTTP/HTTPS destinations on ports 80 and 443 are allowed.");
      const pinned = await publicAddresses(current.hostname);
      const pinnedLookup: LookupFunction = (_hostname, options, callback) => options.all ? callback(null, [{ address: pinned.address, family: pinned.family }]) : callback(null, pinned.address, pinned.family);
      const response = await new Promise<{ status: number; location?: string }>((resolve, reject) => {
        const fn = current.protocol === "https:" ? httpsRequest : httpRequest;
        const req = fn(current, { method: "HEAD", lookup: pinnedLookup, headers: { "User-Agent": "SentinelIntel-PassiveInspector/0.1" } }, (res) => { res.resume(); resolve({ status: res.statusCode ?? 0, location: typeof res.headers.location === "string" ? res.headers.location : undefined }); });
        req.setTimeout(5000, () => req.destroy(new Error("timeout")));
        req.on("error", reject); req.end();
      });
      const location = response.location ? new URL(response.location, current).toString() : undefined;
      hops.push({ url: current.toString(), status: response.status, location });
      if (response.status < 300 || response.status >= 400 || !location) return { status: "complete", message: "One bounded HEAD request was made. The next destination is shown but was not visited.", checkedAt, data: hops };
      return { status: "complete", message: "The first redirect destination is shown but was not visited. Run a separate authorized lookup if you want to inspect it.", checkedAt, data: hops };
    }
    return { status: "complete", message: "One bounded HEAD request was made.", checkedAt, data: hops };
  } catch (error) {
    return { status: "blocked", message: error instanceof Error ? error.message : "Redirect check stopped for safety.", checkedAt, data: hops };
  }
}

type CertificateInfo = { subject: string; issuer: string; validFrom: string; validTo: string; subjectAltName?: string; authorized: boolean };
async function certificateEvidence(url: URL): Promise<EvidenceLookup<CertificateInfo>> {
  const checkedAt = new Date().toISOString();
  if (url.protocol !== "https:") return { status: "blocked", message: "TLS certificate details are only available for HTTPS URLs.", checkedAt };
  if (url.port && url.port !== "443") return { status: "blocked", message: "TLS inspection is limited to standard HTTPS port 443.", checkedAt };
  try {
    const pinned = await publicAddresses(url.hostname);
    const pinnedLookup: LookupFunction = (_hostname, options, callback) => options.all ? callback(null, [{ address: pinned.address, family: pinned.family }]) : callback(null, pinned.address, pinned.family);
    const data = await new Promise<CertificateInfo>((resolve, reject) => {
      const req = httpsRequest(url, { method: "HEAD", lookup: pinnedLookup, rejectUnauthorized: false, headers: { "User-Agent": "SentinelIntel-PassiveInspector/0.1" } }, (res) => {
        const socket = res.socket as TLSSocket | null;
        const cert = socket?.getPeerCertificate();
        res.resume();
        if (!cert || !cert.subject || !cert.issuer) { reject(new Error("No certificate details were returned.")); return; }
        resolve({ subject: String(cert.subject.CN ?? "Not provided"), issuer: String(cert.issuer.O ?? cert.issuer.CN ?? "Not provided"), validFrom: String(cert.valid_from), validTo: String(cert.valid_to), subjectAltName: String(cert.subjectaltname ?? ""), authorized: socket?.authorized ?? false });
      });
      req.setTimeout(5000, () => req.destroy(new Error("timeout"))); req.on("error", reject); req.end();
    });
    return { status: "complete", message: "Certificate metadata observed from a bounded TLS handshake; this does not establish site trustworthiness.", checkedAt, data };
  } catch {
    return { status: "unavailable", message: "TLS certificate details could not be retrieved from this public host.", checkedAt };
  }
}

type UrlscanResult = { total: number; sightings: Array<{ id?: string; time?: string; url?: string; malicious?: boolean; report?: string }> };
async function queryUrlscan(url: URL): Promise<EvidenceLookup<UrlscanResult>> {
  const checkedAt = new Date().toISOString();
  const query = `page.domain:${url.hostname}`;
  try {
    const headers: Record<string, string> = { Accept: "application/json", "User-Agent": "SentinelIntel/0.1 (historical reputation lookup)" };
    if (process.env.URLSCAN_API_KEY) headers["API-Key"] = process.env.URLSCAN_API_KEY;
    const response = await fetch(`https://urlscan.io/api/v1/search/?q=${encodeURIComponent(query)}&size=10`, { headers, cache: "no-store", redirect: "error", signal: AbortSignal.timeout(7000) });
    if (response.status === 429) return { status: "unavailable", message: "urlscan.io search quota was reached; try again later.", checkedAt };
    if (!response.ok) return { status: "unavailable", message: `urlscan.io search did not complete (HTTP ${response.status}).`, checkedAt };
    const payload = await response.json() as { total?: number; results?: Array<{ _id?: string; task?: { time?: string }; page?: { url?: string }; verdicts?: { overall?: { malicious?: boolean } } }> };
    const sightings = (payload.results ?? []).slice(0, 10).map((item) => ({ id: item._id, time: item.task?.time, url: item.page?.url, malicious: item.verdicts?.overall?.malicious, report: item._id && /^[\da-f-]{20,}$/i.test(item._id) ? `https://urlscan.io/result/${item._id}/` : undefined }));
    return { status: "complete", message: sightings.length ? "Historical urlscan.io reports found for this domain; these are sightings, not a verdict on the submitted URL." : "No historical urlscan.io reports matched this domain. A search miss does not prove safety.", checkedAt, data: { total: payload.total ?? sightings.length, sightings } };
  } catch {
    return { status: "unavailable", message: "urlscan.io historical search could not be reached.", checkedAt };
  }
}

const shortenerHosts = new Set(["bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "buff.ly", "cutt.ly", "rebrand.ly"]);
const suspiciousWords = /\b(login|verify|account|secure|password|auth|update|wallet|billing|support|confirm)\b/i;

function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) {
    const octets = address.split(".").map(Number);
    if (octets.length !== 4 || octets.some((value) => value < 0 || value > 255)) return false;
    const value = (((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3]) >>> 0;
    const ranges: Array<[number, number]> = [
      [0x00000000, 8], [0x0a000000, 8], [0x64400000, 10], [0x7f000000, 8],
      [0xa9fe0000, 16], [0xac100000, 12], [0xc0000000, 24], [0xc0000200, 24],
      [0xc0586300, 24], [0xc0a80000, 16], [0xc6120000, 15], [0xc6336400, 24],
      [0xcb007100, 24], [0xe0000000, 4], [0xf0000000, 4],
    ];
    return !ranges.some(([base, bits]) => {
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      return (value & mask) >>> 0 === (base & mask) >>> 0;
    });
  }
  if (family === 6) {
    const lower = address.toLowerCase();
    if (lower.startsWith("::ffff:")) return false;
    if (lower === "::" || lower === "::1" || lower.startsWith("fc") || lower.startsWith("fd")
      || /^fe[89ab]/.test(lower) || lower.startsWith("ff") || lower.startsWith("2001:db8")) return false;
    const first = Number.parseInt(lower.split(":")[0] || "0", 16);
    return first >= 0x2000 && first <= 0x3fff;
  }
  return false;
}

async function publicAddresses(host: string) {
  const plainHost = host.replace(/^\[|\]$/g, "");
  if (plainHost === "localhost" || plainHost.endsWith(".localhost") || plainHost.endsWith(".local") || plainHost.endsWith(".internal")) {
    throw new Error("Local and private network targets are not allowed.");
  }
  const records = isIP(plainHost)
    ? [{ address: plainHost, family: isIP(plainHost) as 4 | 6 }]
    : await dnsLookup(plainHost, { all: true, verbatim: true });
  if (records.length === 0 || records.some((record) => !isPublicAddress(record.address))) {
    throw new Error("The hostname does not resolve only to public IP addresses.");
  }
  return records[0];
}

async function inspectSite(url: URL): Promise<SiteInspection> {
  if (url.port && !["80", "443"].includes(url.port)) return { status: "blocked", message: "Site inspection is limited to standard HTTP/HTTPS ports 80 and 443." };
  let pinned;
  try {
    pinned = await publicAddresses(url.hostname);
  } catch (error) {
    return { status: "blocked", message: error instanceof Error ? error.message : "The target could not be safely resolved." };
  }

  const pinnedLookup: LookupFunction = (_hostname, options, callback) => {
    if (options.all) callback(null, [{ address: pinned.address, family: pinned.family }]);
    else callback(null, pinned.address, pinned.family);
  };

  let response: { statusCode: number; headers: Record<string, string | string[]>; body: string };
  try {
    response = await new Promise((resolve, reject) => {
      const requestFn = url.protocol === "https:" ? httpsRequest : httpRequest;
      const req = requestFn(url, {
        method: "GET",
        lookup: pinnedLookup,
        headers: {
          "User-Agent": "SentinelIntel-PassiveInspector/0.1",
          "Accept": "text/html,application/xhtml+xml",
          "Accept-Encoding": "identity",
        },
      }, (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 512_000) {
            req.destroy(new Error("The page exceeded the 500 KB inspection limit."));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          const headers: Record<string, string | string[]> = {};
          for (const [name, value] of Object.entries(res.headers)) {
            if (value !== undefined) headers[name] = value;
          }
          resolve({
            statusCode: res.statusCode ?? 0,
            headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      });
      req.setTimeout(8000, () => req.destroy(new Error("The request timed out.")));
      req.on("error", reject);
      req.end();
    });
  } catch (error) {
    const message = error instanceof Error && error.message.includes("500 KB")
      ? "The page exceeded the 500 KB inspection limit."
      : "The site could not be reached within the 8-second limit.";
    return { status: "unavailable", message };
  }

  const headers = Object.fromEntries(Object.entries(response.headers).map(([key, value]) => [
    key.toLowerCase(),
    Array.isArray(value) ? value.join(", ") : value,
  ])) as Record<string, string>;
  const contentType = headers["content-type"] ?? "unknown";
  const html = contentType.toLowerCase().includes("text/html") || contentType.toLowerCase().includes("application/xhtml+xml")
    ? response.body
    : "";
  const technologies = new Set<string>();
  const serverHeader = headers.server;
  if (serverHeader) technologies.add("Web server: " + serverHeader);
  if (headers["x-powered-by"]) technologies.add("Application runtime: " + headers["x-powered-by"]);
  if (headers["x-vercel-id"]) technologies.add("Hosting edge: Vercel (header fingerprint)");
  if (headers["cf-ray"] || /cloudflare/i.test(serverHeader ?? "")) technologies.add("Reverse proxy/CDN: Cloudflare (header fingerprint)");
  if (/wp-content|wp-includes|wp-json|name=["']generator["'][^>]*wordpress/i.test(html)) technologies.add("WordPress");
  if (/_next\/static|__next_data__|id=["']__next["']/i.test(html)) technologies.add("Next.js");
  if (/react-dom|data-reactroot|__react/i.test(html)) technologies.add("React");
  if (/_nuxt\/|__nuxt/i.test(html)) technologies.add("Nuxt");
  if (/ng-version=|angular/i.test(html)) technologies.add("Angular");
  if (/data-drupal-selector|drupalsettings/i.test(html)) technologies.add("Drupal");
  if (/cdn\.shopify\.com|shopify\.theme/i.test(html)) technologies.add("Shopify");
  if (/webflow\.js|data-wf-page/i.test(html)) technologies.add("Webflow");

  const findings: SiteFinding[] = [];
  const addHeaderFinding = (name: string, recommendation: string) => {
    findings.push({ title: "Missing " + name, detail: recommendation, severity: "review" });
  };
  if (url.protocol === "https:" && !headers["strict-transport-security"]) addHeaderFinding("HSTS", "Review whether browsers should be instructed to use HTTPS for this host.");
  if (!headers["content-security-policy"]) addHeaderFinding("Content-Security-Policy", "A CSP can reduce the impact of some script-injection issues; confirm a policy that fits the site.");
  if (!headers["x-content-type-options"]) addHeaderFinding("X-Content-Type-Options", "Consider sending nosniff to reduce MIME-type confusion.");
  if (!headers["referrer-policy"]) addHeaderFinding("Referrer-Policy", "Set an explicit policy to control referrer information sent to other sites.");
  if (!headers["permissions-policy"]) addHeaderFinding("Permissions-Policy", "Consider restricting browser features the site does not need.");
  const version = serverHeader?.match(/\b(?:nginx|apache|iis|express|openresty)[\s\/-][\w.-]+/i)?.[0];
  if (version) findings.push({ title: "Server version disclosed", detail: "The response reveals " + version + ". Confirm it is supported and patched; this observation alone is not a vulnerability.", severity: "info" });

  const redirectNotFollowed = response.statusCode >= 300 && response.statusCode < 400;
  return {
    status: "complete",
    message: redirectNotFollowed
      ? "One request was made. Redirects are not followed by this inspector."
      : "One bounded GET request completed. The response body was inspected in memory and is not stored.",
    httpStatus: response.statusCode,
    contentType,
    server: serverHeader,
    technologies: Array.from(technologies),
    findings,
    redirectNotFollowed,
    vulnerabilityNote: "No exploit or active vulnerability tests were run. These are technology fingerprints and security-header observations, not confirmed CVEs.",
  };
}

export async function GET() {
  return NextResponse.json({ urlhausConfigured: Boolean(process.env.URLHAUS_AUTH_KEY), urlscanApiKeyConfigured: Boolean(process.env.URLSCAN_API_KEY) });
}

async function queryUrlhaus(url: string): Promise<Reputation> {
  const authKey = process.env.URLHAUS_AUTH_KEY;
  if (!authKey) {
    return { status: "not_configured", message: "URLhaus lookup is not configured. Add URLHAUS_AUTH_KEY to the project root .env.local file, then restart the development server." };
  }
  try {
    const response = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
      method: "POST",
      headers: { "Auth-Key": authKey, "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ url }),
      cache: "no-store",
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) return { status: "unavailable", message: "URLhaus did not complete the lookup (HTTP " + response.status + "). Try again later." };
    const data = await response.json() as {
      query_status?: string; threat?: string; url_status?: string; date_added?: string;
      urlhaus_reference?: string; tags?: Array<{ tag?: string }>;
    };
    if (data.query_status === "ok") {
      return {
        status: "match", message: "URLhaus has a record for this URL.",
        threat: data.threat, urlStatus: data.url_status, dateAdded: data.date_added,
        reference: typeof data.urlhaus_reference === "string" && /^https:\/\/urlhaus\.abuse\.ch\//.test(data.urlhaus_reference) ? data.urlhaus_reference : undefined,
        tags: data.tags?.map((tag) => tag.tag).filter((tag): tag is string => Boolean(tag)),
      };
    }
    if (data.query_status === "no_results") return { status: "no_match", message: "URLhaus returned no record for this exact URL. This does not prove that it is safe." };
    return { status: "unavailable", message: "URLhaus could not validate this lookup (" + (data.query_status || "unknown response") + ")." };
  } catch {
    return { status: "unavailable", message: "Could not reach URLhaus before the 8-second timeout. Local URL checks are still available." };
  }
}

export async function POST(request: Request) {
  const unauthorized = await requireSentinelSession(request);
  if (unauthorized) return unauthorized;
  let body: { url?: unknown; includeReputation?: unknown; inspectSite?: unknown; authorizedForInspection?: unknown; includeUrlscan?: unknown; includeNetworkContext?: unknown; includeRedirects?: unknown; includeCertificate?: unknown };
  try { body = await request.json(); }
  catch { return NextResponse.json({ error: "Send a JSON body with a url field." }, { status: 400 }); }
  if (typeof body.url !== "string" || body.url.trim().length === 0) {
    return NextResponse.json({ error: "Enter a URL or domain to analyze." }, { status: 400 });
  }
  const submitted = body.url.trim();
  if (submitted.length > 2048) return NextResponse.json({ error: "The URL is too long to analyze." }, { status: 400 });

  let parsed: URL;
  try {
    const candidate = /^[a-z][a-z\d+.-]*:\/\//i.test(submitted) ? submitted : "https://" + submitted;
    parsed = new URL(candidate);
  } catch {
    return NextResponse.json({ error: "Enter a valid URL, such as https://example.com/path." }, { status: 400 });
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return NextResponse.json({ error: "Only HTTP and HTTPS URLs can be analyzed." }, { status: 400 });
  }
  if (parsed.username || parsed.password) {
    return NextResponse.json({ error: "URLs containing embedded usernames or passwords are not accepted." }, { status: 400 });
  }

  const host = parsed.hostname.toLowerCase();
  const signals: Signal[] = [];
  const add = (title: string, detail: string, points: number) => signals.push({ title, detail, points });
  if (parsed.protocol === "http:") add("Unencrypted HTTP", "The URL uses HTTP instead of HTTPS.", 10);
  if (isIP(host.replace(/^\[|\]$/g, ""))) add("IP address host", "The destination is written as an IP address rather than a domain.", 20);
  if (host.split(".").some((part) => part.startsWith("xn--"))) add("Internationalized domain encoding", "The hostname contains a punycode label that can obscure lookalike characters.", 18);
  if (host.split(".").length >= 5) add("Many subdomains", "The hostname has four or more labels before its public suffix.", 8);
  if (suspiciousWords.test(host + parsed.pathname)) add("Sensitive-action wording", "The hostname or path contains wording often used in credential or payment lures.", 12);
  if (shortenerHosts.has(host)) add("URL shortener", "The short link hides its eventual destination.", 12);
  const tld = host.split(".").at(-1) ?? "";
  if (["click", "top", "zip", "mov", "work"].includes(tld)) add("Less-common top-level domain", "The hostname uses the ." + tld + " top-level domain.", 8);
  if (parsed.port && !["80", "443"].includes(parsed.port)) add("Non-standard port", "The URL specifies port " + parsed.port + ".", 8);
  if (submitted.length > 150) add("Unusually long URL", "Long URLs can make the true destination harder to inspect.", 6);
  if (/[?&](redirect|redirect_url|next|continue|return|url)=/i.test(parsed.search)) add("Redirect parameter", "A query parameter may send the browser to another destination.", 8);

  const score = Math.min(100, signals.reduce((total, signal) => total + signal.points, 0));
  const level = score >= 40 ? "High concern" : score >= 20 ? "Review" : "Lower concern";
  const reputation: Reputation = body.includeReputation === true
    ? await queryUrlhaus(parsed.toString())
    : { status: "not_requested", message: "External reputation lookup was not requested." };
  const siteInspection: SiteInspection = body.inspectSite === true
    ? body.authorizedForInspection === true
      ? await inspectSite(parsed)
      : { status: "blocked", message: "Confirm that you are authorized to inspect this site before requesting it." }
    : { status: "unavailable", message: "Site inspection was not requested." };

  const requested = async <T,>(enabled: unknown, task: () => Promise<EvidenceLookup<T>>, label: string): Promise<EvidenceLookup<T>> => enabled === true
    ? task()
    : { status: "not_requested", message: `${label} was not requested.` };
  const [dns, registration, urlscan, redirects, certificate] = await Promise.all([
    requested(body.includeNetworkContext, () => dnsEvidence(host), "DNS evidence"),
    requested(body.includeNetworkContext, () => rdapEvidence(host), "Domain registration context"),
    requested(body.includeUrlscan, () => queryUrlscan(parsed), "urlscan.io historical search"),
    requested(body.includeRedirects, () => body.authorizedForInspection === true ? redirectEvidence(parsed) : Promise.resolve({ status: "blocked" as const, message: "Confirm authorization to check this public site before requesting its redirect chain." }), "Redirect check"),
    requested(body.includeCertificate, () => body.authorizedForInspection === true ? certificateEvidence(parsed) : Promise.resolve({ status: "blocked" as const, message: "Confirm authorization before making a TLS connection to this site." }), "TLS certificate lookup"),
  ]);

  return NextResponse.json({
    submitted, normalizedUrl: parsed.toString(), host, score, level, signals,
    checkedAt: new Date().toISOString(),
    method: "Local URL-structure heuristics",
    reputation,
    urlscan,
    dns,
    registration,
    redirects,
    certificate,
    siteInspection,
    limitations: "The structure score is heuristic. URLhaus checks an exact known-URL record; site inspection is passive and non-exploitative. Neither result proves a URL or site is safe.",
  });
}
