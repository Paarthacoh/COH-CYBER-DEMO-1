"use client";

import { useEffect, useState, type FormEvent } from "react";

type Signal = { title: string; detail: string; points: number };
type Reputation = { status: string; message: string; threat?: string; urlStatus?: string; dateAdded?: string; reference?: string; tags?: string[] };
type SiteFinding = { title: string; detail: string; severity: "review" | "info" };
type SiteInspection = { status: "complete" | "blocked" | "unavailable"; message: string; httpStatus?: number; contentType?: string; server?: string; technologies?: string[]; findings?: SiteFinding[]; vulnerabilityNote?: string };
type LookupStatus = "complete" | "blocked" | "unavailable" | "not_requested";
type EvidenceLookup<T = unknown> = { status: LookupStatus; message: string; checkedAt?: string; data?: T };
type UrlAssessment = { submitted: string; normalizedUrl: string; host: string; score: number; level: "Lower concern" | "Review" | "High concern"; signals: Signal[]; checkedAt: string; method: string; limitations: string; reputation: Reputation; siteInspection: SiteInspection; urlscan: EvidenceLookup<{ total: number; sightings: Array<{ id?: string; time?: string; url?: string; malicious?: boolean; report?: string }> }>; dns: EvidenceLookup<Record<string, unknown>>; registration: EvidenceLookup<Record<string, unknown>>; redirects: EvidenceLookup<Array<{ url: string; status: number; location?: string }>>; certificate: EvidenceLookup<{ subject: string; issuer: string; validFrom: string; validTo: string; subjectAltName?: string; authorized: boolean }> };
type IpLocation = { continent?: string | null; country?: string | null; countryCode?: string | null; region?: string | null; city?: string | null; latitude?: number | null; longitude?: number | null; asn?: number | null; organization?: string | null; isp?: string | null; networkDomain?: string | null; timezone?: string | null };
type IpAssessment = { ip: string; family: 4 | 6; version: string; scope: string; isPublic: boolean; checkedAt: string; source: string; locationStatus: "not_requested" | "complete" | "unavailable" | "not_public"; location: IpLocation | null; locationSource: string | null; limitations: string };
type DomainRecord = { type: "A" | "AAAA"; value: string };
type DomainAssessment = { domain: string; records: DomainRecord[]; status: "resolved" | "unavailable" | "no_records"; checkedAt: string; source: string; limitations: string };
type KevFinding = { id: string; title: string; description: string; severity: string; source: string; external_id: string; observed_at: string; reference_urls: string[]; metadata: { vendorProject?: string; product?: string; dateAdded?: string; dueDate?: string; requiredAction?: string; knownRansomwareCampaignUse?: string; cwes?: string[] } };
type Preview =
  | { kind: "url"; value: string; url: UrlAssessment }
  | { kind: "domain"; value: string; domain: DomainAssessment; url: UrlAssessment }
  | { kind: "ip"; value: string; ip: IpAssessment }
  | { kind: "cve"; value: string; finding: KevFinding | null };
type Message = { id: number; role: "analyst" | "user"; text: string; detail?: string };
type SaveState = "idle" | "saving" | "saved" | "error";

const API_BASE = "http://localhost:8000";
const initialMessages: Message[] = [{
  id: 1,
  role: "analyst",
  text: "I’m your threat intelligence analyst. Enter a URL, domain, IPv4 or IPv6 address, or CVE ID. I’ll run the available lookups and show the evidence in the preview.",
  detail: "Results are tool-driven. Nothing is saved to your workspace unless you choose Save indicator.",
}];

function apiFetch(input: string, init: RequestInit = {}) {
  const url = input.startsWith("http") ? input : `${API_BASE}${input}`;
  return fetch(url, { ...init, credentials: "include" });
}

function looksLikeIp(value: string) {
  if (value.includes(":")) return /^[0-9a-f:.]+$/i.test(value);
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value);
}

function classify(value: string): "url" | "domain" | "ip" | "cve" | "unknown" {
  if (/^CVE-\d{4}-\d{4,}$/i.test(value)) return "cve";
  if (looksLikeIp(value)) return "ip";
  if (/^https?:\/\//i.test(value) || /[/?#]/.test(value)) return "url";
  if (/^[a-z\d](?:[a-z\d-]*[a-z\d])?(?:\.[a-z\d](?:[a-z\d-]*[a-z\d])?)+\.?$/i.test(value)) return "domain";
  return "unknown";
}

async function readJson<T>(response: Response): Promise<T> {
  const data = await response.json();
  if (!response.ok) throw new Error(typeof data.error === "string" ? data.error : typeof data.detail === "string" ? data.detail : "The lookup could not be completed.");
  return data as T;
}

function resultSummary(preview: Preview): string {
  if (preview.kind === "url") return `URL structure check finished for ${preview.url.host}. The heuristic score is ${preview.url.score}/100 (${preview.url.level.toLowerCase()}).`;
  if (preview.kind === "domain") return `Domain lookup finished for ${preview.domain.domain}. DNS returned ${preview.domain.records.length} address record${preview.domain.records.length === 1 ? "" : "s"}; URL structure score is ${preview.url.score}/100.`;
  if (preview.kind === "ip") return `${preview.ip.version} ${preview.ip.ip} is classified as ${preview.ip.scope.replaceAll("-", " ")}${preview.ip.locationStatus === "complete" && preview.ip.location?.country ? `; approximate network location is ${preview.ip.location.city ? `${preview.ip.location.city}, ` : ""}${preview.ip.location.country}` : ""}.`;
  return preview.finding ? `${preview.finding.external_id} is present in the local CISA KEV catalog.` : `${preview.value.toUpperCase()} was not found in the local CISA KEV catalog. A local miss does not prove the CVE is not vulnerable or known elsewhere.`;
}

export default function AiAnalystWorkspace({ onOpenIndicators, onOpenThreatFeed }: { onOpenIndicators: () => void; onOpenThreatFeed: () => void }) {
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<Message[]>(initialMessages);
  const [preview, setPreview] = useState<Preview | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [includeReputation, setIncludeReputation] = useState(false);
  const [inspectSite, setInspectSite] = useState(false);
  const [includeLocation, setIncludeLocation] = useState(false);
  const [includeUrlscan, setIncludeUrlscan] = useState(false);
  const [includeNetworkContext, setIncludeNetworkContext] = useState(false);
  const [includeRedirects, setIncludeRedirects] = useState(false);
  const [includeCertificate, setIncludeCertificate] = useState(false);
  const [urlhausReady, setUrlhausReady] = useState<boolean | null>(null);
  const [saveState, setSaveState] = useState<SaveState>("idle");
  const [saveMessage, setSaveMessage] = useState("");

  useEffect(() => {
    let current = true;
    fetch("/api/analyze-url", { cache: "no-store" })
      .then((response) => response.json())
      .then((data: { urlhausConfigured?: boolean }) => { if (current) setUrlhausReady(data.urlhausConfigured === true); })
      .catch(() => { if (current) setUrlhausReady(false); });
    return () => { current = false; };
  }, []);

  async function runLookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const value = input.trim();
    if (!value || busy) return;
    setError("");
    setSaveState("idle");
    setSaveMessage("");
    setInput("");
    const kind = classify(value);
    const userMessage: Message = { id: Date.now(), role: "user", text: value };
    const runningMessage: Message = { id: Date.now() + 1, role: "analyst", text: kind === "unknown" ? "I can’t route that value to a connected lookup yet." : `I recognized this as ${kind === "ip" ? "an IP address" : kind === "cve" ? "a CVE identifier" : `a ${kind}`} and am checking the available sources.` };
    setMessages((current) => [...current, userMessage, runningMessage]);
    setBusy(true);
    setPreview(null);

    try {
      if (kind === "unknown") {
        setMessages((current) => [...current, { id: Date.now() + 2, role: "analyst", text: "Supported in this first phase: URL, domain, IPv4, IPv6, and CVE ID. Hash reputation lookups are not connected yet." }]);
        return;
      }
      let result: Preview;
      if (kind === "url") {
        const response = await fetch("/api/analyze-url", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: value, includeReputation, includeUrlscan, includeNetworkContext, includeRedirects, includeCertificate, inspectSite, authorizedForInspection: inspectSite }),
        });
        result = { kind: "url", value, url: await readJson<UrlAssessment>(response) };
      } else if (kind === "domain") {
        const [domainResponse, urlResponse] = await Promise.all([
          fetch("/api/domain-lookup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ domain: value }) }),
          fetch("/api/analyze-url", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: `https://${value}`, includeReputation, includeUrlscan, includeNetworkContext, includeRedirects, includeCertificate, inspectSite, authorizedForInspection: inspectSite }) }),
        ]);
        const [domain, url] = await Promise.all([readJson<DomainAssessment>(domainResponse), readJson<UrlAssessment>(urlResponse)]);
        result = { kind: "domain", value, domain, url };
      } else if (kind === "ip") {
        const response = await fetch("/api/ip-lookup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ip: value, includeLocation }) });
        result = { kind: "ip", value, ip: await readJson<IpAssessment>(response) };
      } else {
        const response = await apiFetch("/api/v1/findings?limit=2500", { cache: "no-store" });
        const data = await readJson<{ items: KevFinding[] }>(response);
        const finding = data.items.find((item) => item.external_id.toUpperCase() === value.toUpperCase()) ?? null;
        result = { kind: "cve", value: value.toUpperCase(), finding };
      }
      setPreview(result);
      setMessages((current) => [...current, { id: Date.now() + 3, role: "analyst", text: resultSummary(result), detail: "The evidence and its source are shown in the preview. Review the limitations before treating this as a conclusion." }]);
    } catch (failure) {
      const message = failure instanceof Error ? failure.message : "The lookup could not be completed.";
      setError(message);
      setMessages((current) => [...current, { id: Date.now() + 4, role: "analyst", text: `I couldn’t complete that lookup: ${message}` }]);
    } finally {
      setBusy(false);
    }
  }

  async function saveIndicator() {
    if (!preview || preview.kind === "cve" || saveState === "saving" || saveState === "saved") return;
    setSaveState("saving");
    setSaveMessage("");
    const value = preview.kind === "url" ? preview.url.normalizedUrl : preview.kind === "domain" ? preview.domain.domain : preview.ip.ip;
    const kind = preview.kind === "url" ? "url" : preview.kind === "domain" ? "domain" : preview.ip.family === 4 ? "ipv4" : "ipv6";
    const metadata = preview.kind === "url" ? { aiAnalyst: preview.url } : preview.kind === "domain" ? { aiAnalyst: { domain: preview.domain, urlAssessment: preview.url } } : { aiAnalyst: preview.ip };
    try {
      await readJson(await apiFetch("/api/v1/indicators", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value, kind, source: "ai-analyst", confidence: 50, metadata }),
      }));
      setSaveState("saved");
      setSaveMessage("Saved to this workspace’s PostgreSQL indicators.");
    } catch (failure) {
      setSaveState("error");
      setSaveMessage(failure instanceof Error ? failure.message : "Could not save this indicator.");
    }
  }

  return (
    <section className="ai-analyst-shell" aria-label="AI threat intelligence analyst">
      <div className="ai-analyst-banner">
        <div><span className="ai-kicker"><i /> TOOL-DRIVEN ANALYST · PREVIEW MODE</span><h2>Ask about an indicator</h2><p>One message starts the relevant lookup. Evidence appears in the intelligence preview.</p></div>
        <div className="ai-scope-chip"><span>CONNECTED LOOKUPS</span><b>URL · DOMAIN · IP · CISA KEV</b></div>
      </div>

      <div className="ai-workspace-grid">
        <section className="ai-chat-card" aria-label="Analyst chat">
          <header className="ai-card-head"><div><span className="ai-avatar">S</span><span><b>Sentinel analyst</b><small>Workspace intelligence tools</small></span></div><span className="ai-online"><i /> READY</span></header>
          <div className="ai-message-list" aria-live="polite">
            {messages.map((message) => <article key={message.id} className={`ai-message ${message.role}`}>
              {message.role === "analyst" && <span className="ai-message-mark">S</span>}
              <div><p>{message.text}</p>{message.detail && <small>{message.detail}</small>}</div>
            </article>)}
            {busy && <div className="ai-working"><span /><span /><span /> Checking connected sources…</div>}
          </div>
          {error && <p className="ai-inline-error" role="alert">{error}</p>}
          <div className="ai-optin-row">
            <label title="This sends a URL to URLhaus when you submit a URL or domain."><input type="checkbox" checked={includeReputation} disabled={urlhausReady !== true} onChange={(event) => setIncludeReputation(event.target.checked)} /> URLhaus reputation{urlhausReady === false ? " (not configured)" : ""}</label>
            <label title="This makes one bounded GET request to the submitted URL. Private destinations are blocked; redirects are not followed."><input type="checkbox" checked={inspectSite} onChange={(event) => setInspectSite(event.target.checked)} /> Authorized site check</label>
            <label title="Searches past public urlscan.io reports for the domain; it does not submit a scan."><input type="checkbox" checked={includeUrlscan} onChange={(event) => setIncludeUrlscan(event.target.checked)} /> Historical urlscan.io reports</label>
            <label title="Queries DNS and public RDAP for domain registration context."><input type="checkbox" checked={includeNetworkContext} onChange={(event) => setIncludeNetworkContext(event.target.checked)} /> DNS + RDAP</label>
            <label title="At most five public HEAD requests, ports 80/443, and only after you authorize the site check."><input type="checkbox" checked={includeRedirects} disabled={!inspectSite} onChange={(event) => setIncludeRedirects(event.target.checked)} /> Redirect chain (authorized)</label>
            <label title="Makes a bounded TLS handshake to an authorized HTTPS host."><input type="checkbox" checked={includeCertificate} disabled={!inspectSite} onChange={(event) => setIncludeCertificate(event.target.checked)} /> TLS certificate (authorized)</label>
            <label title="This shares a public IP address with ipwho.is for approximate network geolocation."><input type="checkbox" checked={includeLocation} onChange={(event) => setIncludeLocation(event.target.checked)} /> Approx. IP location</label>
          </div>
          <form className="ai-composer" onSubmit={runLookup}>
            <label htmlFor="ai-indicator-input" className="sr-only">URL, domain, IP address, or CVE ID</label>
            <textarea id="ai-indicator-input" placeholder="Paste a URL, domain, IP, or CVE ID…" value={input} onChange={(event) => setInput(event.target.value)} maxLength={2048} rows={2} disabled={busy} onKeyDown={(event) => { if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); event.currentTarget.form?.requestSubmit(); } }} />
            <button type="submit" disabled={busy || !input.trim()} aria-label="Run lookup">{busy ? "…" : "↑"}</button>
          </form>
          <div className="ai-chat-foot"><span>Enter to check · Shift+Enter for a new line</span><span>No changes are saved automatically</span></div>
          <div className="ai-privacy-note">Domain checks query your configured DNS resolver. Optional providers receive only the indicator you submit when you enable their check.</div>
        </section>

        <section className="ai-preview-card" aria-label="Intelligence preview">
          <header className="ai-preview-head"><div><span className="ai-kicker">LIVE INVESTIGATION VIEW</span><h3>Intelligence preview</h3></div><span className="ai-preview-mode">PREVIEW</span></header>
          {!preview ? <div className="ai-preview-empty"><div className="ai-empty-orbit"><span>⌕</span></div><h4>{busy ? "Collecting evidence" : "Your findings will appear here"}</h4><p>{busy ? "The selected tools are running. This panel will update when they finish." : "Start with an IP, URL, domain, or CVE ID. Results include source and check time."}</p><div className="ai-suggested-inputs"><button type="button" onClick={() => setInput("8.8.8.8")}>IPv4 address</button><button type="button" onClick={() => setInput("example.com")}>Domain</button><button type="button" onClick={() => setInput("CVE-2021-44228")}>CVE ID</button></div></div> : <div className="ai-preview-content">
            <div className="ai-preview-subject"><div><span className="ai-subject-type">{preview.kind === "ip" ? preview.ip.version : preview.kind === "cve" ? "CISA KEV RECORD" : preview.kind.toUpperCase()}</span><h4>{preview.kind === "url" ? preview.url.host : preview.kind === "domain" ? preview.domain.domain : preview.kind === "ip" ? preview.ip.ip : preview.value}</h4><small>Checked {new Date(preview.kind === "url" ? preview.url.checkedAt : preview.kind === "domain" ? preview.domain.checkedAt : preview.kind === "ip" ? preview.ip.checkedAt : preview.finding?.observed_at ?? Date.now()).toLocaleString()}</small></div>
              {preview.kind === "url" && <span className={`ai-risk-chip ${preview.url.level === "High concern" ? "high" : preview.url.level === "Review" ? "review" : "low"}`}>{preview.url.level}<b>{preview.url.score}/100</b></span>}
              {preview.kind === "ip" && <span className={`ai-risk-chip ${preview.ip.isPublic ? "low" : "review"}`}>{preview.ip.scope.replaceAll("-", " ")}</span>}
              {preview.kind === "domain" && <span className={`ai-risk-chip ${preview.domain.status === "resolved" ? "low" : "review"}`}>{preview.domain.status.replaceAll("_", " ")}</span>}
              {preview.kind === "cve" && <span className={`ai-risk-chip ${preview.finding ? "high" : "review"}`}>{preview.finding ? "KEV listed" : "No local match"}</span>}
            </div>

            {preview.kind === "url" && <>
              <div className="ai-evidence-section"><h5>URL signals <span>{preview.url.signals.length}</span></h5>{preview.url.signals.length ? <ul className="ai-evidence-list">{preview.url.signals.map((signal) => <li key={signal.title}><span><b>{signal.title}</b><small>{signal.detail}</small></span><i>+{signal.points}</i></li>)}</ul> : <p>No common URL structure warnings detected.</p>}</div>
              <div className="ai-evidence-section"><h5>Reputation &amp; site observations</h5><p><b>URLhaus:</b> {preview.url.reputation.message}</p>{preview.url.siteInspection.status !== "unavailable" && <><p><b>Site request:</b> {preview.url.siteInspection.message}</p>{preview.url.siteInspection.status === "complete" && <><div className="ai-fact-grid"><span><small>HTTP</small><b>{preview.url.siteInspection.httpStatus}</b></span><span><small>Server</small><b>{preview.url.siteInspection.server || "Not disclosed"}</b></span><span><small>Content</small><b>{preview.url.siteInspection.contentType || "Unknown"}</b></span></div><p><b>Observed technology:</b> {preview.url.siteInspection.technologies?.join(", ") || "No fingerprints identified"}</p>{preview.url.siteInspection.findings?.map((finding) => <p key={finding.title}><b>{finding.title}:</b> {finding.detail}</p>)}</>}</>}</div>
              <div className="ai-evidence-section"><h5>Network + registration context</h5><p><b>DNS:</b> {preview.url.dns.message}</p>{preview.url.dns.data && <p>{Object.entries(preview.url.dns.data).map(([key, value]) => `${key.toUpperCase()}: ${Array.isArray(value) ? value.join(", ") || "none" : String(value)}`).join(" · ")}</p>}<p><b>RDAP:</b> {preview.url.registration.message}</p>{preview.url.registration.data && <p>{Object.entries(preview.url.registration.data).map(([key, value]) => `${key}: ${Array.isArray(value) ? JSON.stringify(value) : String(value ?? "not available")}`).join(" · ")}</p>}<p><b>Historical urlscan:</b> {preview.url.urlscan.message}</p>{preview.url.urlscan.data?.sightings.map((row, index) => <p key={row.id ?? index}>{row.time ?? "Time unavailable"} · {row.malicious === true ? "malicious community verdict" : "no malicious verdict reported"}{row.report ? <> · <a href={row.report} target="_blank" rel="noreferrer">Open report ↗</a></> : null}</p>)}</div>
              <div className="ai-evidence-section"><h5>Redirects + TLS</h5><p><b>Redirects:</b> {preview.url.redirects.message}</p>{preview.url.redirects.data?.map((hop, index) => <p key={`${hop.url}-${index}`}>{hop.status} · {hop.url}{hop.location ? ` → ${hop.location}` : ""}</p>)}<p><b>Certificate:</b> {preview.url.certificate.message}</p>{preview.url.certificate.data && <p>{preview.url.certificate.data.subject} · Issuer {preview.url.certificate.data.issuer} · Valid {preview.url.certificate.data.validFrom} to {preview.url.certificate.data.validTo} · Hostname validation {preview.url.certificate.data.authorized ? "passed" : "not passed"}</p>}</div>
              <div className="ai-source-note"><b>Method:</b> {preview.url.method}. {preview.url.limitations}</div>
            </>}

            {preview.kind === "domain" && <>
              <div className="ai-evidence-section"><h5>DNS records <span>{preview.domain.records.length}</span></h5>{preview.domain.records.length ? <ul className="ai-dns-list">{preview.domain.records.map((record) => <li key={`${record.type}-${record.value}`}><i>{record.type}</i><code>{record.value}</code></li>)}</ul> : <p>{preview.domain.status === "unavailable" ? "The configured DNS resolver could not complete the lookup." : "No A or AAAA records were returned."}</p>}</div>
              <div className="ai-evidence-section"><h5>URL structure</h5><p><b>{preview.url.level}</b> · {preview.url.score}/100 heuristic points</p>{preview.url.signals.length ? <ul className="ai-evidence-list">{preview.url.signals.map((signal) => <li key={signal.title}><span><b>{signal.title}</b><small>{signal.detail}</small></span></li>)}</ul> : <p>No common URL structure warnings detected.</p>}</div>
              <div className="ai-source-note"><b>Sources:</b> {preview.domain.source}; {preview.url.method}. {preview.domain.limitations} {preview.url.limitations}</div>
            </>}

            {preview.kind === "ip" && <>
              <div className="ai-fact-grid"><span><small>Address format</small><b>{preview.ip.version}</b></span><span><small>Address scope</small><b>{preview.ip.scope.replaceAll("-", " ")}</b></span><span><small>Routable</small><b>{preview.ip.isPublic ? "Public" : "No"}</b></span></div>
              <div className="ai-evidence-section"><h5>Approximate network location</h5>{preview.ip.locationStatus === "complete" && preview.ip.location ? <><p className="ai-location-line">{[preview.ip.location.city, preview.ip.location.region, preview.ip.location.country].filter(Boolean).join(", ") || "Location details unavailable"}</p><div className="ai-fact-grid"><span><small>Country</small><b>{preview.ip.location.countryCode || "Unknown"}</b></span><span><small>ASN</small><b>{preview.ip.location.asn ? `AS${preview.ip.location.asn}` : "Unknown"}</b></span><span><small>ISP</small><b>{preview.ip.location.isp || "Unknown"}</b></span></div><p><b>Network organization:</b> {preview.ip.location.organization || "Not reported"}{preview.ip.location.timezone ? ` · ${preview.ip.location.timezone}` : ""}</p></> : <p>{preview.ip.locationStatus === "not_requested" ? "Location was not requested. Enable “Approx. IP location” before submitting to share this public IP with the provider." : preview.ip.locationStatus === "not_public" ? "Geolocation is skipped for private, link-local, loopback, and reserved addresses." : "The geolocation provider did not return a result."}</p>}</div>
              <div className="ai-source-note"><b>Classification:</b> {preview.ip.source}{preview.ip.locationSource ? ` · Approximate location: ${preview.ip.locationSource}` : ""}. {preview.ip.limitations}</div>
            </>}

            {preview.kind === "cve" && <>
              {preview.finding ? <><div className="ai-evidence-section"><h5>{preview.finding.title}</h5><p>{preview.finding.description}</p><div className="ai-fact-grid"><span><small>Vendor</small><b>{preview.finding.metadata.vendorProject || "Not listed"}</b></span><span><small>Product</small><b>{preview.finding.metadata.product || "Not listed"}</b></span><span><small>KEV added</small><b>{preview.finding.metadata.dateAdded || "Not listed"}</b></span><span><small>Remediation due</small><b>{preview.finding.metadata.dueDate || "Not listed"}</b></span></div>{preview.finding.metadata.requiredAction && <p><b>Action:</b> {preview.finding.metadata.requiredAction}</p>}{preview.finding.reference_urls.map((url) => <a key={url} className="ai-reference-link" href={url} target="_blank" rel="noreferrer">Open source reference ↗</a>)}</div><div className="ai-source-note">Source: CISA Known Exploited Vulnerabilities catalog stored in this workspace. KEV listing indicates known exploitation, not that your asset is affected.</div></> : <div className="ai-evidence-section"><h5>No local CISA KEV match</h5><p>This CVE is not in the locally stored CISA KEV snapshot. That is not a general vulnerability database search.</p><button className="ai-secondary-action" type="button" onClick={onOpenThreatFeed}>Open Threat Feed</button><div className="ai-source-note">Source: local PostgreSQL CISA KEV catalog. Refresh is manual in Threat Feed.</div></div>}
            </>}

            {preview.kind !== "cve" && <div className="ai-preview-actions"><button type="button" className="ai-save-action" onClick={() => void saveIndicator()} disabled={saveState === "saving" || saveState === "saved"}>{saveState === "saving" ? "Saving…" : saveState === "saved" ? "Saved to indicators" : "Save indicator"}</button>{saveState === "saved" && <button type="button" className="ai-secondary-action" onClick={onOpenIndicators}>View Indicators →</button>}{saveMessage && <small className={saveState === "error" ? "ai-inline-error" : "ai-saved-note"} role={saveState === "error" ? "alert" : "status"}>{saveMessage}</small>}</div>}
          </div>}
        </section>
      </div>

      <footer className="ai-footnote"><span>Analyst review required</span><span>Location is approximate · indicator lookups are not proof of compromise</span></footer>
    </section>
  );
}
