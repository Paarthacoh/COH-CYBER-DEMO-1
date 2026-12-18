"use client";

import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import AiAnalystWorkspace from "./ai-analyst-workspace";
import { countryCentroids } from "./world-country-centroids";

type KevFinding = { id: string; title: string; description: string; severity: "critical" | "high" | "medium" | "low" | "info"; source: string; external_id: string; observed_at: string; reference_urls: string[]; metadata: { vendorProject?: string; product?: string; dateAdded?: string; dueDate?: string; requiredAction?: string; knownRansomwareCampaignUse?: string; notes?: string; cwes?: string[]; priorityBasis?: string } };
type FeedStatus = { source: string; lastSyncedAt: string | null; details: { catalogVersion?: string; dateReleased?: string; recordsUpserted?: number } | null };
type OverviewData = { stats: { indicators: number; kev_findings: number; due_within_30_days: number; overdue: number; known_ransomware_use: number }; lastSyncedAt: string | null; lastSyncDetails: { catalogVersion?: string } | null; priorityFindings: KevFinding[] };
type AssetKevMatch = { cveId: string; findingId: string; title: string; description: string; vendorProject: string; product: string; dateAdded: string; dueDate: string; requiredAction: string; knownRansomwareCampaignUse: string; nvdUrl: string | null; investigationId: string | null; investigationStatus: InvestigationStatus | null };
type InventoryAsset = { id: string; name: string; vendor: string; product: string; version: string; website_url: string; environment: string; notes: string; created_at: string; kevMatches: AssetKevMatch[]; urlIndicators: { id: string; value: string; kind: "url" | "domain"; source: string; confidence: number; created_at: string; hostnameRelation: "exact" | "indicator_subdomain" | "indicator_parent_domain"; assessmentLevel: string | null; checkedAt: string | null; reputationStatus: string | null }[] };
type AssetDraft = Pick<InventoryAsset, "name" | "vendor" | "product" | "version" | "website_url" | "environment" | "notes">;
type InvestigationStatus = "new" | "investigating" | "applicable" | "not_affected" | "mitigated" | "closed";
type UrlInvestigationStatus = "new" | "investigating" | "suspicious" | "no_issue_found" | "mitigated" | "closed";
type Investigation = { id: string; asset_id: string; asset_name: string; vendor: string; product: string; version: string; environment: string; finding_id: string; cve_id: string; finding_title: string; finding_description: string; status: InvestigationStatus; notes: string; created_at: string; updated_at: string; reference_urls: string[]; finding_metadata: { requiredAction?: string; dueDate?: string; knownRansomwareCampaignUse?: string } };
type UrlEvidenceSnapshot = { id: string; evidence: UrlAssessment; assessed_at: string; recorded_at: string };
type UrlInvestigation = { id: string; indicator_id: string; asset_id: string | null; indicator_value: string; indicator_source: string; asset_name: string | null; status: UrlInvestigationStatus; notes: string; evidence: UrlAssessment; evidenceHistory: UrlEvidenceSnapshot[]; created_at: string; updated_at: string; history: { id?: string; action: string; created_at: string; details?: Record<string, unknown> }[] };
type AssetOption = { id: string; name: string; vendor: string; product: string };
type Indicator = { id: string; value: string; kind: "domain" | "ipv4" | "ipv6" | "url" | "sha256" | "sha1" | "md5"; source: string; confidence: number; created_at: string; metadata?: { urlAssessment?: UrlAssessment } };
type UrlSignal = { title: string; detail: string; points: number };
type UrlhausResult = { status: "match" | "no_match" | "not_configured" | "unavailable" | "not_requested"; message: string; threat?: string; urlStatus?: string; dateAdded?: string; reference?: string; tags?: string[] };
type SiteFinding = { title: string; detail: string; severity: "review" | "info" };
type SiteInspection = { status: "complete" | "blocked" | "unavailable"; message: string; httpStatus?: number; contentType?: string; server?: string; technologies?: string[]; findings?: SiteFinding[]; redirectNotFollowed?: boolean; vulnerabilityNote?: string };
type LookupStatus = "complete" | "blocked" | "unavailable" | "not_requested";
type EvidenceLookup<T = unknown> = { status: LookupStatus; message: string; checkedAt?: string; data?: T };
type RedirectHop = { url: string; status: number; location?: string };
type UrlAssessment = { submitted: string; normalizedUrl: string; host: string; score: number; level: "Lower concern" | "Review" | "High concern"; signals: UrlSignal[]; checkedAt: string; method: string; limitations: string; reputation: UrlhausResult; siteInspection: SiteInspection; urlscan: EvidenceLookup<{ total: number; sightings: Array<{ id?: string; time?: string; url?: string; malicious?: boolean; report?: string }> }>; dns: EvidenceLookup<Record<string, unknown>>; registration: EvidenceLookup<Record<string, unknown>>; redirects: EvidenceLookup<RedirectHop[]>; certificate: EvidenceLookup<{ subject: string; issuer: string; validFrom: string; validTo: string; subjectAltName?: string; authorized: boolean }> };
type SessionInfo = { user: { id: string; email: string }; workspace: { id: string; name: string; role: "owner" | "admin" | "analyst" | "viewer" } };
type WorkspaceMembership = { id: string; name: string; role: SessionInfo["workspace"]["role"] };
type WorkspaceMember = { id: string; email: string; role: SessionInfo["workspace"]["role"]; created_at: string };
type RadarCorridor = { originCode: string; origin: string; targetCode: string; target: string; share: number };
type ThreatActivityData = { status: "ready" | "not_configured" | "provider_error" | "unavailable" | "unauthorized"; source?: string; message?: string; fetchedAt?: string; lastUpdated?: string | null; confidence?: number | null; unit?: string; range?: string; trend?: { timestamp: string; value: number }[]; corridors?: RadarCorridor[] };
const API_BASE = "http://localhost:8000";
function apiFetch(input: string, init: RequestInit = {}) {
  const url = input.startsWith("http") ? input : `${API_BASE}${input}`;
  return fetch(url, { ...init, credentials: "include" });
}

const nav = [
  ["✳", "AI Analyst"], ["◫", "Overview"], ["⌁", "Threat Activity"], ["⌁", "Threat feed"], ["◎", "Investigations"], ["◇", "Indicators"], ["▣", "Assets"], ["⌘", "Tool center"],
];

function UrlContextEvidence({ assessment }: { assessment: UrlAssessment }) {
  const { dns, registration, urlscan, redirects, certificate } = assessment;
  return <div className="url-context-evidence">
    <section className="site-inspection"><div className="site-inspection-heading"><h4>DNS evidence</h4><span>{dns.status.replaceAll("_", " ")}</span></div><p>{dns.message}{dns.checkedAt ? ` · Checked ${new Date(dns.checkedAt).toLocaleString()}` : ""}</p>{dns.data && <dl>{Object.entries(dns.data).map(([key, value]) => <div key={key}><dt>{key.toUpperCase()}</dt><dd>{Array.isArray(value) ? value.map((item) => typeof item === "object" ? JSON.stringify(item) : String(item)).join(", ") || "No records returned" : String(value)}</dd></div>)}</dl>}</section>
    <section className="site-inspection"><div className="site-inspection-heading"><h4>Domain registration (RDAP)</h4><span>{registration.status.replaceAll("_", " ")}</span></div><p>{registration.message}{registration.checkedAt ? ` · Checked ${new Date(registration.checkedAt).toLocaleString()}` : ""}</p>{registration.data && <dl>{Object.entries(registration.data).map(([key, value]) => <div key={key}><dt>{key}</dt><dd>{Array.isArray(value) ? value.map((item) => typeof item === "object" ? JSON.stringify(item) : String(item)).join(" · ") : String(value ?? "Not available")}</dd></div>)}</dl>}</section>
    <section className="site-inspection"><div className="site-inspection-heading"><h4>urlscan.io historical reports</h4><span>{urlscan.status.replaceAll("_", " ")}</span></div><p>{urlscan.message}{urlscan.checkedAt ? ` · Checked ${new Date(urlscan.checkedAt).toLocaleString()}` : ""}</p>{urlscan.data && <><p>{urlscan.data.total} result(s) in the search response</p>{urlscan.data.sightings.slice(0, 3).map((row, index) => <p key={row.id ?? index}>{row.time ?? "Time unavailable"} · {row.malicious === true ? "Community verdict: malicious" : row.malicious === false ? "No malicious verdict reported" : "No verdict reported"} {row.report && <a href={row.report} target="_blank" rel="noreferrer">Open report ↗</a>}</p>)}{urlscan.data.sightings.length > 3 && <details className="url-sightings-more"><summary>Show {urlscan.data.sightings.length - 3} more results</summary>{urlscan.data.sightings.slice(3).map((row, index) => <p key={row.id ?? index}>{row.time ?? "Time unavailable"} · {row.malicious === true ? "Community verdict: malicious" : row.malicious === false ? "No malicious verdict reported" : "No verdict reported"} {row.report && <a href={row.report} target="_blank" rel="noreferrer">Open report ↗</a>}</p>)}</details>}</>}</section>
    <section className="site-inspection"><div className="site-inspection-heading"><h4>Redirect chain</h4><span>{redirects.status.replaceAll("_", " ")}</span></div><p>{redirects.message}{redirects.checkedAt ? ` · Checked ${new Date(redirects.checkedAt).toLocaleString()}` : ""}</p>{redirects.data?.map((hop, index) => <p key={`${hop.url}-${index}`}>{hop.status} · {hop.url}{hop.location ? ` → ${hop.location}` : ""}</p>)}</section>
    <section className="site-inspection"><div className="site-inspection-heading"><h4>HTTPS certificate</h4><span>{certificate.status.replaceAll("_", " ")}</span></div><p>{certificate.message}{certificate.checkedAt ? ` · Checked ${new Date(certificate.checkedAt).toLocaleString()}` : ""}</p>{certificate.data && <p>Subject: {certificate.data.subject} · Issuer: {certificate.data.issuer} · Valid {certificate.data.validFrom} to {certificate.data.validTo} · Hostname validation: {certificate.data.authorized ? "passed" : "not passed"}</p>}</section>
  </div>;
}

export default function Home() {
  const [active, setActive] = useState("AI Analyst");
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  useEffect(() => {
    let current = true;
    apiFetch("/api/v1/auth/me", { cache: "no-store" }).then(async (response) => {
      if (response.ok && current) setSession(await response.json() as SessionInfo);
    }).catch(() => {}).finally(() => { if (current) setAuthLoading(false); });
    return () => { current = false; };
  }, []);
  const [urlInput, setUrlInput] = useState("");
  const [urlAssessment, setUrlAssessment] = useState<UrlAssessment | null>(null);
  const [urlError, setUrlError] = useState("");
  const [urlBusy, setUrlBusy] = useState(false);
  const [urlSaveState, setUrlSaveState] = useState<"idle" | "saving" | "saved">("idle");
  const [urlSaveError, setUrlSaveError] = useState("");
  const [urlhausConfigured, setUrlhausConfigured] = useState<boolean | null>(null);
  const [includeReputation, setIncludeReputation] = useState(false);
  const [siteInspectionAuthorized, setSiteInspectionAuthorized] = useState(false);
  const [includeUrlscan, setIncludeUrlscan] = useState(false);
  const [includeNetworkContext, setIncludeNetworkContext] = useState(false);
  const [includeRedirects, setIncludeRedirects] = useState(false);
  const [includeCertificate, setIncludeCertificate] = useState(false);

  useEffect(() => {
    let active = true;
    fetch("/api/analyze-url")
      .then((response) => response.json())
      .then((data: { urlhausConfigured?: boolean }) => {
        if (active) setUrlhausConfigured(data.urlhausConfigured === true);
      })
      .catch(() => { if (active) setUrlhausConfigured(false); });
    return () => { active = false; };
  }, []);

  async function analyzeUrl(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setUrlBusy(true);
    setUrlError("");
    setUrlAssessment(null);
    setUrlSaveState("idle");
    setUrlSaveError("");
    try {
      const response = await fetch("/api/analyze-url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: urlInput, includeReputation, includeUrlscan, includeNetworkContext, includeRedirects, includeCertificate, inspectSite: siteInspectionAuthorized, authorizedForInspection: siteInspectionAuthorized }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Could not analyze this URL.");
      setUrlAssessment(data as UrlAssessment);
    } catch (error) {
      setUrlError(error instanceof Error ? error.message : "Could not analyze this URL.");
    } finally {
      setUrlBusy(false);
    }
  }

  async function saveAssessedUrl() {
    if (!urlAssessment) return;
    setUrlSaveState("saving");
    setUrlSaveError("");
    try {
      const response = await apiFetch("http://localhost:8000/api/v1/indicators", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          value: urlAssessment.normalizedUrl,
          kind: "url",
          source: "url-analysis",
          confidence: 50,
          metadata: {
            urlAssessment,
          },
        }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Could not save this URL. Check that the backend is running.");
      setUrlSaveState("saved");
    } catch (error) {
      setUrlSaveState("idle");
      setUrlSaveError(error instanceof Error ? error.message : "Could not save this URL. Check that the backend is running.");
    }
  }
  async function signOut() {
    await apiFetch("/api/v1/auth/logout", { method: "POST" }).catch(() => undefined);
    setSession(null);
  }
  if (authLoading) return <main className="auth-shell"><section className="panel auth-panel"><h1>Sentinel Intel</h1><p>Checking your local workspace session…</p></section></main>;
  if (!session) return <AuthGate onSignedIn={setSession} />;
  return (
    <main className="shell">
      <aside className="sidebar">
        <a className="brand" href="#overview"><span className="brand-mark">S</span><span>sentinel<span className="brand-light">/intel</span></span></a>
        <div className="workspace-label">WORKSPACE</div>
        <button className="workspace-switch" onClick={() => setActive("Settings")}><span className="workspace-dot">{session.workspace.name.slice(0, 1).toUpperCase()}</span><span><b>{session.workspace.name}</b><small>{session.workspace.role} workspace</small></span><span className="chevron">⌄</span></button>
        <div className="nav-label">OPERATIONS</div>
        <nav>{nav.map(([icon, label]) => <button key={label} className={`nav-item ${active === label ? "selected" : ""}`} onClick={() => setActive(label)}><span className="nav-icon">{icon}</span>{label}</button>)}</nav>
        <div className="sidebar-bottom"><div className="nav-label">SYSTEM</div><button className={`nav-item ${active === "Settings" ? "selected" : ""}`} onClick={() => setActive("Settings")}><span className="nav-icon">⚙</span>Settings</button><div className="plan-card"><span className="plan-icon">✦</span><b>Intelligence, connected.</b><p>Bring your threat data together in one place.</p><a href="#sources">Explore data sources <span>↗</span></a></div><button className="profile" onClick={() => void signOut()} title="Sign out"><span className="avatar">{session.user.email.slice(0, 1).toUpperCase()}</span><span><b>{session.user.email}</b><small>Sign out</small></span><span className="chevron">↗</span></button></div>
      </aside>

      <section className="main-panel" id="overview">
        <header className="topbar"><div className="breadcrumbs"><span>{session.workspace.name}</span><span className="crumb-slash">/</span><b>{active}</b></div><div className="top-actions"><span className="system-status"><i /> {session.workspace.role} access</span><span className="top-avatar">{session.user.email.slice(0, 1).toUpperCase()}</span></div></header>
        <div className="content" key={session.workspace.id}>
          <div className="page-heading"><div><div className="eyebrow"><span className="live-dot" /> THREAT OPERATIONS <span className="eyebrow-sep">/</span> LIVE WORKSPACE</div><h1>{active === "Overview" ? "Threat overview" : active} <span className="wave">✳</span></h1><p className="subtitle">{active === "AI Analyst" ? "Investigate an indicator in chat and review the evidence beside it." : active === "Overview" ? "A current view of indicators and known exploited vulnerabilities in your local database." : active === "Threat Activity" ? "Explore aggregated global signals beside the activity your workspace actually recorded." : active === "Threat feed" ? "Browse the locally stored CISA Known Exploited Vulnerabilities catalog." : active === "Assets" ? "Record your products and review matching CISA KEV entries." : active === "Investigations" ? "Track URL assessments and asset vulnerability review in one queue." : active === "Settings" ? "Manage your account, workspace memberships, and access roles." : "Manage and review indicators stored in your local PostgreSQL database."}</p></div></div>

          {active === "AI Analyst" ? <AiAnalystWorkspace onOpenIndicators={() => setActive("Indicators")} onOpenThreatFeed={() => setActive("Threat feed")} /> : active === "Threat Activity" ? <ThreatActivityWorkspace onOpenTools={() => setActive("Tool center")} onOpenFeed={() => setActive("Threat feed")} onOpenIndicators={() => setActive("Indicators")} /> : active === "Settings" ? <WorkspaceSettings session={session} onWorkspaceChanged={setSession} /> : active === "Threat feed" ? <ThreatFeedWorkspace /> : active === "Investigations" ? <InvestigationsWorkspace /> : active === "Indicators" ? <IndicatorsWorkspace onOpenInvestigations={() => setActive("Investigations")} /> : active === "Assets" ? <AssetInventoryWorkspace onOpenInvestigations={() => setActive("Investigations")} /> : <>

          <section className="panel url-check-panel" id="url-analysis">
            <div className="url-check-heading">
              <div><span className="url-kicker">INDICATOR TRIAGE</span><h2>Analyze a URL</h2><p>Review URL structure for common phishing and deception signals.</p></div>
              <span className="url-mode">PASSIVE CHECK</span>
            </div>
            <form className="url-form" onSubmit={analyzeUrl}>
              <label htmlFor="url-input">URL or domain</label>
              <div className="url-input-row"><span aria-hidden="true">↗</span><input id="url-input" type="text" autoComplete="url" placeholder="https://example.com/login" value={urlInput} onChange={(event) => setUrlInput(event.target.value)} required maxLength={2048} /><button type="submit" disabled={urlBusy}>{urlBusy ? "Analyzing…" : "Analyze URL"}</button></div>
            </form>
            <div className="urlhaus-optin">
              <label><input type="checkbox" checked={includeReputation} disabled={urlhausConfigured !== true} onChange={(event) => setIncludeReputation(event.target.checked)} /> Check URLhaus reputation (sends this URL to abuse.ch)</label>
              {urlhausConfigured === false && <small>URLhaus is not configured. Add URLHAUS_AUTH_KEY to the project root .env.local file and restart the dev server.</small>}
              {urlhausConfigured === null && <small>Checking URLhaus setup…</small>}
            </div>
            <div className="site-inspect-consent">
              <label><input type="checkbox" checked={siteInspectionAuthorized} onChange={(event) => setSiteInspectionAuthorized(event.target.checked)} /> I’m authorized to inspect this site. Make one bounded request to identify its public technology and security headers.</label>
              <small>Private or local addresses are blocked. Redirects are not followed. No exploit or vulnerability probes are run.</small>
            </div>            <div className="url-note">The structure check is local. URLhaus sends the exact URL to abuse.ch. Site inspection sends one bounded GET to the target after you confirm authorization; it never follows redirects or runs exploits.</div>
            <div className="urlhaus-optin"><label><input type="checkbox" checked={includeUrlscan} onChange={(event) => setIncludeUrlscan(event.target.checked)} /> Search existing urlscan.io reports (shares this domain; does not submit a scan)</label><small>Public historical sightings only. No match does not prove safety; search limits may apply.</small></div>
            <div className="urlhaus-optin"><label><input type="checkbox" checked={includeNetworkContext} onChange={(event) => setIncludeNetworkContext(event.target.checked)} /> Include DNS records and domain registration context (RDAP)</label><small>Queries the system DNS resolver and public RDAP service; registration fields may be redacted.</small></div>
            <div className="site-inspect-consent"><label><input type="checkbox" checked={includeRedirects} disabled={!siteInspectionAuthorized} onChange={(event) => setIncludeRedirects(event.target.checked)} /> Check redirect chain (authorized public site)</label><small>At most five HEAD requests, ports 80/443 only; each hop is checked before requesting it. No page body is fetched.</small></div>
            <div className="site-inspect-consent"><label><input type="checkbox" checked={includeCertificate} disabled={!siteInspectionAuthorized} onChange={(event) => setIncludeCertificate(event.target.checked)} /> Check HTTPS certificate metadata (authorized site)</label><small>One bounded TLS handshake; certificate details do not establish that a site is trustworthy.</small></div>
            {urlError && <p className="url-error" role="alert">{urlError}</p>}
            {urlAssessment && <div className="url-result" aria-live="polite">
              <div className="url-result-top"><div><span className="url-kicker">ASSESSMENT</span><h3>{urlAssessment.level}</h3><p>{urlAssessment.host}</p></div><div className={"url-score " + (urlAssessment.level === "High concern" ? "high" : urlAssessment.level === "Review" ? "review" : "low")}><b>{urlAssessment.score}</b><small>/ 100</small></div></div>
              <p className="url-normalized"><b>Normalized URL</b><br /><span>{urlAssessment.normalizedUrl}</span></p>
              <div className="url-save-row"><button type="button" onClick={saveAssessedUrl} disabled={urlSaveState !== "idle"}>{urlSaveState === "saving" ? "Saving…" : urlSaveState === "saved" ? "Saved to Indicators" : "Save to Indicators"}</button>{urlSaveState === "saved" && <><small role="status">Stored in PostgreSQL.</small><button className="url-view-indicators" type="button" onClick={() => setActive("Indicators")}>View in Indicators →</button></>}{urlSaveError && <small className="url-save-error" role="alert">{urlSaveError}</small>}</div>
              {urlAssessment.signals.length > 0 ? <ul className="url-signals">{urlAssessment.signals.map((signal) => <li key={signal.title}><span><b>{signal.title}</b><small>{signal.detail}</small></span><i>+{signal.points}</i></li>)}</ul> : <p className="url-no-signals">No common URL-structure warning patterns were detected.</p>}
              {urlAssessment.reputation.status !== "not_requested" && <div className={"urlhaus-result " + urlAssessment.reputation.status}>
                <div className="urlhaus-result-heading"><b>URLhaus reputation</b><span>{urlAssessment.reputation.status === "match" ? "Known malware URL" : urlAssessment.reputation.status === "no_match" ? "No exact record found" : urlAssessment.reputation.status === "not_configured" ? "Setup required" : "Lookup unavailable"}</span></div>
                <p>{urlAssessment.reputation.message}</p>
                {(urlAssessment.reputation.threat || urlAssessment.reputation.urlStatus || urlAssessment.reputation.dateAdded) && <small>{[urlAssessment.reputation.threat, urlAssessment.reputation.urlStatus, urlAssessment.reputation.dateAdded].filter(Boolean).join(" · ")}</small>}
                {urlAssessment.reputation.tags && urlAssessment.reputation.tags.length > 0 && <small>Tags: {urlAssessment.reputation.tags.join(", ")}</small>}
                {urlAssessment.reputation.reference && <a href={urlAssessment.reputation.reference} target="_blank" rel="noreferrer">Open URLhaus report ↗</a>}
              </div>}
{siteInspectionAuthorized && <section className={"site-inspection " + urlAssessment.siteInspection.status}>
                <div className="site-inspection-heading"><h4>Site technology &amp; security posture</h4><span>{urlAssessment.siteInspection.status === "complete" ? "REQUEST COMPLETE" : urlAssessment.siteInspection.status === "blocked" ? "REQUEST BLOCKED" : "NOT AVAILABLE"}</span></div>
                <p className="site-inspection-message">{urlAssessment.siteInspection.message}</p>
                {urlAssessment.siteInspection.status === "complete" && <>
                  <div className="site-meta"><span><b>HTTP</b> {urlAssessment.siteInspection.httpStatus}</span><span><b>Content</b> {urlAssessment.siteInspection.contentType}</span><span><b>Server</b> {urlAssessment.siteInspection.server || "Not disclosed"}</span></div>
                  <div className="site-report-group"><b>Observed technologies</b>{urlAssessment.siteInspection.technologies && urlAssessment.siteInspection.technologies.length > 0 ? <ul>{urlAssessment.siteInspection.technologies.map((item) => <li key={item}>{item}</li>)}</ul> : <p>No technology fingerprints were identified in the response.</p>}</div>
                  <div className="site-report-group"><b>Security observations</b>{urlAssessment.siteInspection.findings && urlAssessment.siteInspection.findings.length > 0 ? <ul>{urlAssessment.siteInspection.findings.map((finding) => <li key={finding.title}><span><strong>{finding.title}</strong><small>{finding.detail}</small></span><i>{finding.severity === "review" ? "Review" : "Info"}</i></li>)}</ul> : <p>No missing headers or exposed server versions were observed.</p>}</div>
                  <p className="site-vulnerability-note">{urlAssessment.siteInspection.vulnerabilityNote}</p>
                </>}
              </section>}              <p className="url-limitations">{urlAssessment.limitations}</p>
              <UrlContextEvidence assessment={urlAssessment} />
            </div>}
          </section>
          <OverviewLiveSummary onOpenFeed={() => setActive("Threat feed")} />
          </>}
          <footer className="footer"><span>Sentinel Intel <b>·</b> Threat intelligence workspace</span><span><i/> Data from local PostgreSQL · CISA KEV sync is manual</span></footer>
        </div>
      </section>
    </main>
  );
}

function AuthGate({ onSignedIn }: { onSignedIn: (session: SessionInfo) => void }) {
  const [register, setRegister] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const response = await apiFetch(`/api/v1/auth/${register ? "register" : "login"}`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(register ? { email, password, workspace_name: workspaceName } : { email, password }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not sign in.");
      onSignedIn(data as SessionInfo);
    } catch (failure) { setError(failure instanceof Error ? failure.message : "Could not reach the API. Start the backend first."); }
    finally { setBusy(false); }
  }
  return <main className="auth-shell"><section className="panel auth-panel"><a className="brand" href="#"><span className="brand-mark">S</span><span>sentinel<span className="brand-light">/intel</span></span></a><h1>{register ? "Create your workspace account" : "Sign in to Sentinel Intel"}</h1><p>{register ? "Your first account takes ownership of the existing local workspace and its records." : "Use the account registered for this local Sentinel Intel database."}</p><form className="auth-form" onSubmit={submit}><label>Email<input type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} required maxLength={254} /></label>{register && <label>Workspace name<input value={workspaceName} onChange={(event) => setWorkspaceName(event.target.value)} required minLength={2} maxLength={120} placeholder="My security team" /></label>}<label>Password<input type="password" autoComplete={register ? "new-password" : "current-password"} value={password} onChange={(event) => setPassword(event.target.value)} required minLength={register ? 12 : 1} maxLength={128} />{register && <small>Use at least 12 characters.</small>}</label><button className="indicator-submit" disabled={busy}>{busy ? "Please wait…" : register ? "Create account" : "Sign in"}</button></form>{error && <p className="url-error" role="alert">{error}</p>}<button className="auth-toggle" type="button" onClick={() => { setRegister(!register); setError(""); }}>{register ? "Already registered? Sign in" : "First time here? Create an account"}</button><p className="auth-footnote">This local instance uses PostgreSQL accounts. Registration creates a workspace after the first account.</p></section></main>;
}

function WorkspaceSettings({ session, onWorkspaceChanged }: { session: SessionInfo; onWorkspaceChanged: (session: SessionInfo) => void }) {
  const [workspaces, setWorkspaces] = useState<WorkspaceMembership[]>([]);
  const [members, setMembers] = useState<WorkspaceMember[]>([]);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<"admin" | "analyst" | "viewer">("analyst");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    setError("");
    try {
      const [workspaceResponse, memberResponse] = await Promise.all([apiFetch("/api/v1/auth/workspaces"), apiFetch("/api/v1/workspace/members")]);
      const workspaceData = await workspaceResponse.json(); const memberData = await memberResponse.json();
      if (!workspaceResponse.ok) throw new Error(workspaceData.detail || "Could not load workspaces.");
      if (!memberResponse.ok) throw new Error(memberData.detail || "Could not load workspace members.");
      setWorkspaces(workspaceData.items as WorkspaceMembership[]); setMembers(memberData.items as WorkspaceMember[]);
    } catch (failure) { setError(failure instanceof Error ? failure.message : "Could not load workspace settings."); }
  }, []);
  useEffect(() => { const timer = window.setTimeout(() => void load(), 0); return () => window.clearTimeout(timer); }, [load]);
  async function switchWorkspace(id: string) {
    setBusy(true); setError("");
    try { const response = await apiFetch(`/api/v1/auth/workspaces/${id}/switch`, { method: "POST" }); const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Could not switch workspace."); onWorkspaceChanged(data as SessionInfo); }
    catch (failure) { setError(failure instanceof Error ? failure.message : "Could not switch workspace."); }
    finally { setBusy(false); }
  }
  async function addMember(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try { const response = await apiFetch("/api/v1/workspace/members", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, role }) }); const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Could not add member."); setNotice(`${email} added as ${role}.`); setEmail(""); await load(); }
    catch (failure) { setError(failure instanceof Error ? failure.message : "Could not add member."); }
    finally { setBusy(false); }
  }
  async function removeMember(member: WorkspaceMember) {
    if (member.id === session.user.id || !window.confirm(`Remove ${member.email} from ${session.workspace.name}?`)) return;
    setBusy(true); setError(""); setNotice("");
    try { const response = await apiFetch(`/api/v1/workspace/members/${member.id}`, { method: "DELETE" }); const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Could not remove this member."); setNotice(`${member.email} was removed from this workspace.`); await load(); }
    catch (failure) { setError(failure instanceof Error ? failure.message : "Could not remove this member."); }
    finally { setBusy(false); }
  }
  async function changePassword(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try { const response = await apiFetch("/api/v1/auth/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }) }); const data = await response.json(); if (!response.ok) throw new Error(data.detail || "Could not change your password."); setNotice("Password updated. Other signed-in sessions were ended."); setCurrentPassword(""); setNewPassword(""); }
    catch (failure) { setError(failure instanceof Error ? failure.message : "Could not change your password."); }
    finally { setBusy(false); }
  }
  return <>
    <section className="panel workspace-settings"><div className="panel-heading"><div><span className="url-kicker">ACCOUNT &amp; ACCESS</span><h2>Workspace settings</h2><p>Signed in as {session.user.email}. Your current role is <b>{session.workspace.role}</b>.</p></div><button className="select-button" type="button" onClick={() => void load()}>↻ Refresh</button></div>
      <label className="workspace-picker">Current workspace<select value={session.workspace.id} disabled={busy} onChange={(event) => void switchWorkspace(event.target.value)}>{workspaces.map((workspace) => <option key={workspace.id} value={workspace.id}>{workspace.name} · {workspace.role}</option>)}</select></label>
      {session.workspace.role !== "viewer" && <form className="member-form" onSubmit={addMember}><label>Add existing account by email<input type="email" value={email} onChange={(event) => setEmail(event.target.value)} required placeholder="teammate@example.com" /></label><label>Role<select value={role} onChange={(event) => setRole(event.target.value as typeof role)}><option value="analyst">Analyst</option><option value="viewer">Viewer (read-only)</option><option value="admin">Admin</option></select></label><button className="indicator-submit" disabled={busy}>Add member</button><small>They must register an account first. This adds that account to this workspace.</small></form>}
      {error && <p className="url-error" role="alert">{error}</p>}{notice && <p className="indicator-notice" role="status">{notice}</p>}
    </section>
    <section className="panel workspace-settings"><div className="panel-heading"><div><span className="url-kicker">ACCOUNT SECURITY</span><h2>Change password</h2><p>Changing your password signs out other active sessions.</p></div></div><form className="password-change-form" onSubmit={changePassword}><label>Current password<input type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} required maxLength={128} /></label><label>New password<input type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} required minLength={12} maxLength={128} /><small>At least 12 characters.</small></label><button className="indicator-submit" disabled={busy}>Update password</button></form><p className="auth-footnote">Password recovery by email is not configured. If you lose access, contact your local instance administrator; avoid storing a reset password in chat or email.</p></section>
    <section className="panel member-list"><div className="panel-heading"><div><h2>Workspace members</h2><p>{members.length} account{members.length === 1 ? "" : "s"} in {session.workspace.name}</p></div></div>{members.length ? members.map((member) => <div className="member-row" key={member.id}><b>{member.email}</b><span>{member.role}</span>{(session.workspace.role === "owner" || (session.workspace.role === "admin" && ["analyst", "viewer"].includes(member.role))) && member.id !== session.user.id && <button type="button" className="member-remove" disabled={busy} onClick={() => void removeMember(member)}>Remove</button>}</div>) : <div className="empty-state">Loading workspace members…</div>}</section>
  </>;
}

function ThreatActivityWorkspace({ onOpenTools, onOpenFeed, onOpenIndicators }: { onOpenTools: () => void; onOpenFeed: () => void; onOpenIndicators: () => void }) {
  const [data, setData] = useState<ThreatActivityData | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(async () => {
    setBusy(true); setError("");
    try {
      const response = await fetch("/api/threat-activity", { cache: "no-store" });
      const result = await response.json() as ThreatActivityData;
      if (!response.ok && result.status !== "provider_error" && result.status !== "not_configured") throw new Error(result.message || "Could not load threat activity.");
      setData(result);
    } catch (failure) { setError(failure instanceof Error ? failure.message : "Could not load global Radar data."); }
    finally { setBusy(false); }
  }, []);
  useEffect(() => { const timer = window.setTimeout(() => void load(), 0); return () => window.clearTimeout(timer); }, [load]);

  const ready = data?.status === "ready";
  const latestUpdate = data?.lastUpdated ? new Date(data.lastUpdated).toLocaleString() : null;
  const topShare = data?.corridors?.[0];
  return <div className="threat-activity-shell">
    <section className="radar-theatre">
      <div className="radar-theatre-heading"><div><span className="radar-eyebrow"><i /> GLOBAL SIGNAL THEATRE</span><h2>Threats in motion</h2><p>Aggregated Layer 7 attack activity observed across Cloudflare’s network.</p></div><div className="radar-actions"><span className={`radar-connection ${ready ? "connected" : "waiting"}`}><i />{ready ? "RADAR CONNECTED" : data?.status === "not_configured" ? "TOKEN REQUIRED" : busy ? "CONNECTING" : "SOURCE STATUS"}</span><button type="button" className="radar-refresh" onClick={() => void load()} disabled={busy}>↻ {busy ? "Refreshing…" : "Refresh data"}</button></div></div>
      <div className="radar-signal-strip"><div><span>INTELLIGENCE SOURCE</span><b>Cloudflare Radar · Layer 7</b></div><div><span>TIME WINDOW</span><b>{ready ? data.range : "7 day trend · 24 hour corridors"}</b></div><div><span>DATA UPDATED</span><b>{latestUpdate ?? (busy ? "Fetching provider data…" : "Waiting for connection")}</b></div><div><span>TOP CORRIDOR SHARE</span><b>{ready && topShare ? `${topShare.share.toFixed(2)}%` : "—"}</b></div></div>
      {error && <p className="url-error" role="alert">{error}</p>}
      {data?.status === "provider_error" && <p className="radar-provider-error" role="alert">{data.message}</p>}
      <div className="radar-map-layout">
        <GlobalAttackMap corridors={ready ? data.corridors ?? [] : []} />
        <aside className="radar-corridor-panel"><div className="radar-section-title"><div><span>ROUTE ANALYSIS</span><h3>Top attack corridors</h3></div><b>24H</b></div><p className="radar-corridor-note">Country-level shares of Cloudflare-observed Layer 7 attacks. These are global aggregates, not attacks against your workspace.</p>{ready && data.corridors?.length ? <div className="radar-corridor-list">{data.corridors.slice(0, 7).map((corridor, index) => <div className="radar-corridor-row" key={`${corridor.originCode}-${corridor.targetCode}`}><span className="corridor-rank">{String(index + 1).padStart(2, "0")}</span><span className="corridor-route"><b>{corridor.originCode}</b><i>→</i><b>{corridor.targetCode}</b><small>{corridor.origin} to {corridor.target}</small></span><span className="corridor-share">{corridor.share.toFixed(2)}<small>%</small></span></div>)}</div> : <div className="radar-corridor-empty">{busy ? "Loading country pairs…" : "Connect Cloudflare Radar to reveal the current top country pairs."}</div>}</aside>
      </div>
      <div className="radar-source-foot"><span><i className="source-dot" /> Provider: Cloudflare Radar</span><span>Country centroids are approximate; lines show aggregated country pairs, not individual connections.</span><a href="https://developers.cloudflare.com/api/radar/attacks/layer7/" target="_blank" rel="noreferrer">Source details ↗</a></div>
    </section>

    <div className="activity-dashboard-lower">
      <section className="radar-trend-card"><div className="radar-section-title"><div><span>GLOBAL TRAFFIC SIGNAL</span><h3>Layer 7 activity · 7 days</h3></div><span className="trend-chip">HOURLY</span></div><p className="radar-corridor-note">A time-series view of Cloudflare’s aggregated attack dataset. This chart does not represent Sentinel Intel sensor traffic.</p>{ready && data.trend?.length ? <RadarTrendChart points={data.trend} unit={data.unit ?? "Radar units"} /> : <div className="radar-trend-empty">{busy ? "Loading the hourly series…" : "The trend appears here after Cloudflare Radar is connected."}</div>}<div className="radar-trend-footer"><span>{data?.confidence != null ? `Provider confidence level ${data.confidence}` : "Provider confidence metadata unavailable"}</span><span>{data?.fetchedAt ? `Retrieved ${new Date(data.fetchedAt).toLocaleTimeString()}` : "Manual refresh · no simulated data"}</span></div></section>
      <div className="activity-status-rail">
        <section className="sensor-status-card"><div className="sensor-card-top"><span className="sensor-icon">⌁</span><span className="sensor-pill">NOT CONNECTED</span></div><span className="radar-eyebrow">YOUR ENVIRONMENT</span><h3>Local sensor telemetry</h3><p>No firewall, WAF, IDS, or honeypot telemetry is connected. This panel will only show events after an authorized sensor integration is configured.</p><button type="button" onClick={onOpenTools}>Review available tools <span>↗</span></button></section>
        <section className="activity-context-card"><span className="radar-eyebrow">WORKSPACE CONTEXT</span><h3>Pair global signals with your records</h3><p>Use CISA KEV and saved indicators to investigate whether a global trend relates to assets or cases you track.</p><div><button type="button" onClick={onOpenFeed}>Open CISA feed →</button><button type="button" onClick={onOpenIndicators}>Review indicators →</button></div></section>
      </div>
    </div>
    {data?.status === "not_configured" && <div className="radar-setup-overlay"><div className="radar-setup-card"><span className="radar-eyebrow"><i /> ONE-TIME CONNECTION</span><h3>Connect Cloudflare Radar</h3><p>Radar uses a Cloudflare API token to fetch real aggregated Layer 7 trends and country-level attack shares. Create a token with <b>User Details: Read</b> permission; the token stays server-side.</p><ol><li>In Cloudflare, open <b>My Profile → API Tokens</b> and create a read-only token.</li><li>Open the project-root <code>.env.local</code> and add:<pre>CLOUDFLARE_API_TOKEN=your_token_here</pre></li><li>Restart <code>npm run dev</code>, then click <b>Refresh data</b>.</li></ol><a href="https://developers.cloudflare.com/fundamentals/api/get-started/create-token/" target="_blank" rel="noreferrer">Cloudflare token setup guide ↗</a></div></div>}
  </div>;
}

function projectCountry(code: string): [number, number] | null {
  const centroid = countryCentroids[code];
  if (!centroid) return null;
  return [30 + ((centroid[0] + 180) / 360) * 800, 24 + ((90 - centroid[1]) / 180) * 340];
}

function GlobalAttackMap({ corridors }: { corridors: RadarCorridor[] }) {
  const mapped = corridors.slice(0, 8).flatMap((corridor) => {
    const from = projectCountry(corridor.originCode); const to = projectCountry(corridor.targetCode);
    return from && to ? [{ corridor, from, to }] : [];
  });
  return <div className="radar-map-card"><div className="radar-map-label"><span>GLOBAL NETWORK VIEW</span><b>{mapped.length ? `${mapped.length} COUNTRY ROUTES SHOWN` : "AWAITING RADAR DATA"}</b></div><svg className="radar-world-map" viewBox="0 0 860 390" role="img" aria-label="World map with Cloudflare Radar country-level Layer 7 attack corridors">
    <defs><linearGradient id="flowGradient"><stop stopColor="#ff807d"/><stop offset=".55" stopColor="#ffc17d"/><stop offset="1" stopColor="#35e0b7"/></linearGradient></defs>
    {[90, 155, 220, 285].map((y) => <path key={`lat-${y}`} className="map-grid" d={`M30 ${y} H830`} />)}
    {[190, 350, 510, 670].map((x) => <path key={`lon-${x}`} className="map-grid" d={`M${x} 24 V364`} />)}
    <image href="/world-map.svg" x="0" y="0" width="860" height="390" preserveAspectRatio="xMidYMid meet" />
    {mapped.map(({ corridor, from, to }) => { const midX = (from[0] + to[0]) / 2; const arcY = Math.max(32, Math.min(from[1], to[1]) - Math.min(105, Math.abs(to[0] - from[0]) * .17)); const width = Math.min(4, Math.max(1.4, Math.sqrt(corridor.share) * 1.1)); return <g key={`${corridor.originCode}-${corridor.targetCode}`}><path className="radar-flow" style={{ strokeWidth: width }} d={`M${from[0]} ${from[1]} Q${midX} ${arcY} ${to[0]} ${to[1]}`} /><circle className="radar-map-point origin" cx={from[0]} cy={from[1]} r="5"/><circle className="radar-map-point target" cx={to[0]} cy={to[1]} r="4"/><title>{corridor.origin} to {corridor.target}: {corridor.share.toFixed(2)}% of reported global Layer 7 attacks</title></g>; })}
  </svg><div className="radar-map-legend"><span><i className="legend-origin"/>Origin</span><span><i className="legend-target"/>Target</span><small>Thicker line = larger share · country positions are approximate</small></div></div>;
}

function RadarTrendChart({ points, unit }: { points: { timestamp: string; value: number }[]; unit: string }) {
  const values = points.map((point) => point.value); const min = Math.min(...values); const max = Math.max(...values); const span = max - min || 1;
  const coords = points.map((point, index) => [24 + (index / Math.max(points.length - 1, 1)) * 812, 156 - ((point.value - min) / span) * 122] as const);
  const line = coords.map(([x, y], index) => `${index === 0 ? "M" : "L"}${x.toFixed(1)} ${y.toFixed(1)}`).join(" ");
  const area = `${line} L${coords.at(-1)?.[0] ?? 836} 166 L24 166 Z`;
  return <div className="radar-chart-wrap"><div className="radar-chart-reading"><b>{points.length}</b><span>hourly data points</span><i>Unit: {unit}</i></div><svg viewBox="0 0 860 190" className="radar-trend-svg" role="img" aria-label="Cloudflare Radar hourly global Layer 7 trend over the last seven days"><defs><linearGradient id="trendFill" x1="0" x2="0" y1="0" y2="1"><stop stopColor="#12e2b1" stopOpacity=".28"/><stop offset="1" stopColor="#12e2b1" stopOpacity="0"/></linearGradient></defs>{[34, 75, 116, 157].map((y) => <path key={y} className="trend-gridline" d={`M24 ${y} H836`}/>)}<path d={area} fill="url(#trendFill)"/><path d={line} className="trend-line"/><circle cx={coords.at(-1)?.[0] ?? 836} cy={coords.at(-1)?.[1] ?? 95} r="4" className="trend-endpoint"/></svg><div className="radar-chart-labels"><span>{new Date(points[0].timestamp).toLocaleString()}</span><span>{new Date(points[Math.floor(points.length / 2)].timestamp).toLocaleString()}</span><span>{new Date(points.at(-1)!.timestamp).toLocaleString()}</span></div></div>;
}

function OverviewLiveSummary({ onOpenFeed }: { onOpenFeed: () => void }) {
  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const endpoint = "http://localhost:8000/api/v1/overview";

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiFetch(endpoint, { cache: "no-store" });
      const result = await response.json();
      if (!response.ok) throw new Error(result.detail || "Could not load live overview data.");
      setData(result as OverviewData);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Could not reach the API. Keep the backend running on port 8000.");
    } finally {
      setLoading(false);
    }
  }, [endpoint]);

  useEffect(() => { const timer = window.setTimeout(() => void loadOverview(), 0); return () => window.clearTimeout(timer); }, [loadOverview]);

  return <section className="overview-live">
    <div className="overview-live-heading"><div><span className="url-kicker">LIVE DATABASE SUMMARY</span><h2>Current threat picture</h2><p>Counts and priority items from your local PostgreSQL database.</p></div><button className="select-button" type="button" onClick={() => void loadOverview()} disabled={loading}>↻ Refresh</button></div>
    {data && <p className="overview-sync-status">CISA KEV last synced: {data.lastSyncedAt ? new Date(data.lastSyncedAt).toLocaleString() : "Not synced yet"}{data.lastSyncDetails?.catalogVersion ? ` · Catalog ${data.lastSyncDetails.catalogVersion}` : ""}</p>}
    {error && <p className="url-error" role="alert">{error}</p>}
    <div className="stats-grid">
      <LiveStat label="Indicators tracked" value={loading && !data ? "—" : (data?.stats.indicators ?? 0).toLocaleString()} detail="Stored in PostgreSQL" tone="blue" icon="◎" />
      <LiveStat label="CISA KEV records" value={loading && !data ? "—" : (data?.stats.kev_findings ?? 0).toLocaleString()} detail="Known exploited vulnerabilities" tone="red" icon="⚠" />
      <LiveStat label="CISA due in 30 days" value={loading && !data ? "—" : (data?.stats.due_within_30_days ?? 0).toLocaleString()} detail="Catalog remediation dates" tone="purple" icon="◷" />
      <LiveStat label="Past CISA due date" value={loading && !data ? "—" : (data?.stats.overdue ?? 0).toLocaleString()} detail={`${(data?.stats.known_ransomware_use ?? 0).toLocaleString()} KEV entries note ransomware use`} tone="green" icon="⌁" />
    </div>
    <section className="panel overview-priority-panel">
      <div className="panel-heading"><div><h2>Recently added to CISA KEV</h2><p>Most recent records in the local catalog snapshot</p></div><button className="view-all" type="button" onClick={onOpenFeed}>Open Threat Feed <span>→</span></button></div>
      {loading && !data ? <div className="empty-state">Loading live overview…</div> : data?.priorityFindings.length ? <div className="overview-priority-list">{data.priorityFindings.map((finding) => <div className="overview-priority-row" key={finding.id}><span><a href={finding.reference_urls[1] ?? `https://nvd.nist.gov/vuln/detail/${finding.external_id}`} target="_blank" rel="noreferrer">{finding.external_id} ↗</a><b>{finding.title}</b><small>{finding.metadata.vendorProject} · {finding.metadata.product} · Added {finding.metadata.dateAdded}</small></span><i>KEV · High priority</i></div>)}</div> : <div className="empty-state">{error ? "Live findings are unavailable until the API connection is restored." : "No CISA KEV records are stored yet. Sync the feed from Threat Feed."}</div>}
    </section>
    <p className="overview-data-note">Triage priority reflects CISA KEV membership, not a CVSS severity rating. CISA due dates are catalog guidance; check applicability to your organization. No catalog sync is scheduled; use <strong>Threat Feed → Sync KEV</strong> to refresh it.</p>
  </section>;
}

function LiveStat({ label, value, detail, tone, icon }: { label: string; value: string; detail: string; tone: string; icon: string }) {
  return <article className="stat-card"><div className="stat-top"><span>{label}</span><i className={`stat-icon ${tone}`}>{icon}</i></div><div className="stat-main"><b>{value}</b></div><div className="stat-bottom"><span className="stat-change">LIVE</span><span>{detail}</span></div></article>;
}

function ThreatFeedWorkspace() {
  const [items, setItems] = useState<KevFinding[]>([]);
  const [status, setStatus] = useState<FeedStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const findingsEndpoint = "http://localhost:8000/api/v1/findings?limit=2500";
  const statusEndpoint = "http://localhost:8000/api/v1/feeds/status";

  const loadFeed = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [findingsResponse, statusResponse] = await Promise.all([
        apiFetch(findingsEndpoint, { cache: "no-store" }),
        apiFetch(statusEndpoint, { cache: "no-store" }),
      ]);
      const [findingsData, statusData] = await Promise.all([findingsResponse.json(), statusResponse.json()]);
      if (!findingsResponse.ok) throw new Error(findingsData.detail || "Could not load CISA KEV findings.");
      if (!statusResponse.ok) throw new Error(statusData.detail || "Could not load feed sync status.");
      setItems(findingsData.items as KevFinding[]);
      setStatus(statusData as FeedStatus);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Could not reach the API. Keep the backend running on port 8000.");
    } finally {
      setLoading(false);
    }
  }, [findingsEndpoint, statusEndpoint]);

  useEffect(() => { const timer = window.setTimeout(() => void loadFeed(), 0); return () => window.clearTimeout(timer); }, [loadFeed]);

  async function syncFeed() {
    setSyncing(true);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch("http://localhost:8000/api/v1/feeds/cisa-kev/sync", { method: "POST" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "CISA KEV sync failed.");
      setNotice(`CISA KEV ${data.catalogVersion} synced: ${data.recordsUpserted.toLocaleString()} records added or updated.`);
      await loadFeed();
    } catch (syncError) {
      setError(syncError instanceof Error ? syncError.message : "CISA KEV sync failed. Check the backend and try again.");
    } finally {
      setSyncing(false);
    }
  }

  const visibleItems = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((item) => `${item.external_id} ${item.title} ${item.metadata.vendorProject ?? ""} ${item.metadata.product ?? ""} ${item.description}`.toLowerCase().includes(needle));
  }, [items, query]);

  return <section className="panel kev-feed" id="feed">
    <div className="panel-heading kev-feed-heading"><div><span className="url-kicker">LIVE PUBLIC FEED</span><h2>CISA Known Exploited Vulnerabilities</h2><p>Records imported from CISA’s KEV catalog and stored in PostgreSQL.</p></div><div className="kev-feed-actions"><button className="select-button" type="button" onClick={() => void loadFeed()} disabled={loading || syncing}>↻ Refresh</button><button className="indicator-submit" type="button" onClick={syncFeed} disabled={syncing}>{syncing ? "Syncing catalog…" : "Sync KEV"}</button></div></div>
    <div className="kev-feed-status"><span><b>Records stored</b>{loading ? "Loading…" : items.length.toLocaleString()}</span><span><b>Last successful sync</b>{status?.lastSyncedAt ? new Date(status.lastSyncedAt).toLocaleString() : "Not synced yet"}</span><span><b>Catalog release</b>{status?.details?.catalogVersion ?? "—"}</span></div>
    <p className="kev-priority-note">“High priority” means the CVE is listed in CISA KEV. The catalog does not provide a CVSS severity score.</p>
    {notice && <p className="indicator-notice" role="status">{notice}</p>}
    {error && <p className="url-error" role="alert">{error}</p>}
    <div className="kev-feed-search"><label htmlFor="kev-search">Search the catalog</label><input id="kev-search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="CVE, vulnerability, vendor, or product" /></div>
    {loading ? <div className="empty-state">Loading saved CISA findings…</div> : visibleItems.length === 0 ? <div className="empty-state">{items.length === 0 ? "No CISA KEV records are stored yet. Click Sync KEV to import the current catalog." : "No records match your search."}</div> : <div className="kev-record-list">{visibleItems.map((item) => <article className="kev-record" key={item.id}>
      <div className="kev-record-heading"><div><a className="kev-cve" href={item.reference_urls[1] ?? `https://nvd.nist.gov/vuln/detail/${item.external_id}`} target="_blank" rel="noreferrer">{item.external_id} ↗</a><h3>{item.title}</h3><p>{item.metadata.vendorProject ?? "Unknown vendor"} · {item.metadata.product ?? "Unknown product"}</p></div><span className="kev-priority">KEV · High priority</span></div>
      <p className="kev-description">{item.description}</p>
      <div className="kev-record-meta"><span>Added to KEV: <b>{item.metadata.dateAdded || "Not provided"}</b></span><span>CISA due date: <b>{item.metadata.dueDate || "Not provided"}</b></span><span>Known ransomware use: <b>{item.metadata.knownRansomwareCampaignUse || "Unknown"}</b></span></div>
      {item.metadata.requiredAction && <p className="kev-required-action"><b>Required action</b>{item.metadata.requiredAction}</p>}
      {item.metadata.cwes && item.metadata.cwes.length > 0 && <small className="kev-cwes">CWE: {item.metadata.cwes.join(", ")}</small>}
      <a className="kev-source-link" href={item.reference_urls[0] ?? "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"} target="_blank" rel="noreferrer">CISA KEV source ↗</a>
    </article>)}</div>}
    <div className="kev-feed-footer">Showing {visibleItems.length.toLocaleString()} of {items.length.toLocaleString()} saved catalog records · Syncing is manual and can be repeated safely.</div>
  </section>;
}

function AssetInventoryWorkspace({ onOpenInvestigations }: { onOpenInvestigations: () => void }) {
  const [items, setItems] = useState<InventoryAsset[]>([]);
  const [name, setName] = useState("");
  const [vendor, setVendor] = useState("");
  const [product, setProduct] = useState("");
  const [version, setVersion] = useState("");
  const [websiteUrl, setWebsiteUrl] = useState("");
  const [environment, setEnvironment] = useState<"production" | "staging" | "development" | "other">("production");
  const [notes, setNotes] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [creatingKey, setCreatingKey] = useState("");
  const [editingId, setEditingId] = useState("");
  const [editDraft, setEditDraft] = useState<AssetDraft | null>(null);
  const endpoint = "http://localhost:8000/api/v1/assets";

  const loadAssets = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiFetch(endpoint, { cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not load the asset inventory.");
      setItems(data.items as InventoryAsset[]);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Could not reach the API. Keep the backend running on port 8000.");
    } finally {
      setLoading(false);
    }
  }, [endpoint]);

  useEffect(() => { const timer = window.setTimeout(() => void loadAssets(), 0); return () => window.clearTimeout(timer); }, [loadAssets]);

  async function saveAsset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: name.trim(), vendor: vendor.trim(), product: product.trim(), version: version.trim(), website_url: websiteUrl.trim(), environment, notes: notes.trim() }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not save this asset.");
      setName("");
      setVendor("");
      setProduct("");
      setVersion("");
      setWebsiteUrl("");
      setNotes("");
      setNotice("Asset saved. Comparing vendor and product with the stored CISA KEV catalog.");
      await loadAssets();
    } catch (saveError) {
      setError(saveError instanceof Error ? saveError.message : "Could not save this asset. Check that the assets table exists.");
    } finally {
      setSaving(false);
    }
  }

  function beginEdit(asset: InventoryAsset) {
    setEditingId(asset.id);
    setEditDraft({ name: asset.name, vendor: asset.vendor, product: asset.product, version: asset.version, website_url: asset.website_url || "", environment: asset.environment, notes: asset.notes });
    setError("");
    setNotice("");
  }

  async function saveAssetEdit(event: FormEvent<HTMLFormElement>, asset: InventoryAsset) {
    event.preventDefault();
    if (!editDraft) return;
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(`${endpoint}/${asset.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(editDraft) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not update this asset.");
      setEditingId("");
      setEditDraft(null);
      setNotice(`Asset updated: ${asset.name}. Matching saved URL/domain indicators refreshed.`);
      await loadAssets();
    } catch (saveError) {
      setError(saveError instanceof Error ? saveError.message : "Could not update this asset.");
    } finally {
      setSaving(false);
    }
  }

  async function createInvestigation(asset: InventoryAsset, match: AssetKevMatch) {
    const key = `${asset.id}:${match.cveId}`;
    setCreatingKey(key);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch("http://localhost:8000/api/v1/investigations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ asset_id: asset.id, cve_id: match.cveId }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not create the investigation.");
      setNotice(data.created ? `Investigation opened for ${asset.name} · ${match.cveId}.` : `An investigation already exists for ${asset.name} · ${match.cveId}.`);
      await loadAssets();
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : "Could not create the investigation.");
    } finally {
      setCreatingKey("");
    }
  }

  const totalMatches = items.reduce((count, item) => count + item.kevMatches.length, 0);

  return <>
    <section className="panel asset-workspace">
      <div className="panel-heading"><div><span className="url-kicker">LOCAL ASSET INVENTORY</span><h2>Add a product or system</h2><p>Compare the vendor and product names with your locally stored CISA KEV catalog.</p></div><button className="select-button" type="button" onClick={() => void loadAssets()} disabled={loading}>↻ Refresh</button></div>
      <form className="asset-form" onSubmit={saveAsset}>
        <label>Asset name<input value={name} onChange={(event) => setName(event.target.value)} required maxLength={160} placeholder="Example: Public web server" /></label>
        <label>Vendor<input value={vendor} onChange={(event) => setVendor(event.target.value)} required maxLength={200} placeholder="Use CISA vendor name when possible" /></label>
        <label>Product<input value={product} onChange={(event) => setProduct(event.target.value)} required maxLength={240} placeholder="Use CISA product name when possible" /></label>
        <label>Version<input value={version} onChange={(event) => setVersion(event.target.value)} maxLength={120} placeholder="Optional; e.g. 2022" /></label>
        <label>Website URL / hostname (optional)<input value={websiteUrl} onChange={(event) => setWebsiteUrl(event.target.value)} maxLength={2048} placeholder="example.org or https://example.org" /></label>
        <label>Environment<select value={environment} onChange={(event) => setEnvironment(event.target.value as typeof environment)}><option value="production">Production</option><option value="staging">Staging</option><option value="development">Development</option><option value="other">Other</option></select></label>
        <label className="asset-notes-field">Notes<input value={notes} onChange={(event) => setNotes(event.target.value)} maxLength={2000} placeholder="Optional owner, location, or context" /></label>
        <button className="indicator-submit" type="submit" disabled={saving}>{saving ? "Saving…" : "Add asset"}</button>
      </form>
      <p className="asset-match-caveat">Saving a website URL does not contact or scan it. Related URL/domain indicators are shown as exact, parent, or subdomain hostname relationships; these are triage clues, not proof of risk. KEV matching still requires vendor and product names to match.</p>
      {notice && <p className="indicator-notice" role="status">{notice}</p>}
      {error && <p className="url-error" role="alert">{error}</p>}
    </section>
    <section className="panel asset-list-panel">
      <div className="panel-heading"><div><h2>Inventory and review candidates</h2><p>{loading ? "Loading from your API…" : `${items.length} assets · ${totalMatches} vendor/product matches`}</p></div></div>
      {loading ? <div className="empty-state">Loading assets…</div> : items.length === 0 ? <div className="empty-state">No assets recorded. Add a product or system above to compare it with KEV.</div> : <div className="asset-list">{items.map((asset) => <article className="asset-card" key={asset.id}>
        <div className="asset-card-heading"><div><h3>{asset.name}</h3><p>{asset.vendor} · {asset.product}{asset.version ? ` · ${asset.version}` : " · version not recorded"}</p></div><div className="asset-card-actions"><span className="asset-environment">{asset.environment}</span><button className="select-button" type="button" onClick={() => editingId === asset.id ? (setEditingId(""), setEditDraft(null)) : beginEdit(asset)}>{editingId === asset.id ? "Cancel edit" : "Edit asset"}</button></div></div>
        {editingId === asset.id && editDraft && <form className="asset-edit-form" onSubmit={(event) => void saveAssetEdit(event, asset)}>
          <label>Asset name<input required maxLength={160} value={editDraft.name} onChange={(event) => setEditDraft({ ...editDraft, name: event.target.value })} /></label>
          <label>Vendor<input required maxLength={200} value={editDraft.vendor} onChange={(event) => setEditDraft({ ...editDraft, vendor: event.target.value })} /></label>
          <label>Product<input required maxLength={240} value={editDraft.product} onChange={(event) => setEditDraft({ ...editDraft, product: event.target.value })} /></label>
          <label>Version<input maxLength={120} value={editDraft.version} onChange={(event) => setEditDraft({ ...editDraft, version: event.target.value })} /></label>
          <label>Website URL / hostname<input maxLength={2048} placeholder="example.org or https://example.org" value={editDraft.website_url} onChange={(event) => setEditDraft({ ...editDraft, website_url: event.target.value })} /></label>
          <label>Environment<select value={editDraft.environment} onChange={(event) => setEditDraft({ ...editDraft, environment: event.target.value })}><option value="production">Production</option><option value="staging">Staging</option><option value="development">Development</option><option value="other">Other</option></select></label>
          <label className="asset-notes-field">Notes<input maxLength={2000} value={editDraft.notes} onChange={(event) => setEditDraft({ ...editDraft, notes: event.target.value })} /></label>
          <button className="indicator-submit" type="submit" disabled={saving}>{saving ? "Saving…" : "Save changes"}</button>
          <p className="asset-match-caveat">No scan runs when you save this form.</p>
        </form>}
        {asset.website_url && <p className="asset-website">Website: <a href={asset.website_url.startsWith("http://") || asset.website_url.startsWith("https://") ? asset.website_url : `https://${asset.website_url}`} target="_blank" rel="noreferrer">{asset.website_url}</a></p>}
        {asset.website_url && <div className="asset-url-indicators"><b>Related saved URL/domain indicators</b>{asset.urlIndicators.length ? <><ul>{asset.urlIndicators.map((indicator) => <li key={indicator.id}><span><strong>{indicator.value}</strong><small>{indicator.kind} · {indicator.source} · {indicator.hostnameRelation === "exact" ? "Exact hostname" : indicator.hostnameRelation === "indicator_subdomain" ? "Indicator is a subdomain of this asset" : "Indicator is a parent domain"}{indicator.assessmentLevel ? ` · ${indicator.assessmentLevel}` : ""}{indicator.checkedAt ? ` · checked ${new Date(indicator.checkedAt).toLocaleString()}` : ""}</small></span><i>{indicator.confidence}% confidence{indicator.reputationStatus ? ` · ${indicator.reputationStatus.replace(/_/g, " ")}` : ""}</i></li>)}</ul><small>Hostname relationship is a triage clue only; it does not confirm that the asset or indicator is malicious.</small></> : <p>No saved URL/domain indicators match this hostname yet.</p>}</div>}
        {asset.notes && <p className="asset-notes">{asset.notes}</p>}
        {asset.kevMatches.length === 0 ? <p className="asset-no-match">No exact vendor and product match in the stored KEV catalog. This does not prove the asset is unaffected.</p> : <div className="asset-matches"><div className="asset-matches-heading"><b>{asset.kevMatches.length} KEV review candidate{asset.kevMatches.length === 1 ? "" : "s"}</b><span>Version applicability must be checked with the vendor.</span></div>{asset.kevMatches.map((match) => <div className="asset-match" key={match.cveId}><div className="asset-match-top"><span><a href={match.nvdUrl ?? `https://nvd.nist.gov/vuln/detail/${match.cveId}`} target="_blank" rel="noreferrer">{match.cveId} ↗</a><b>{match.title}</b><small>{match.vendorProject} · {match.product}</small></span><i>{match.knownRansomwareCampaignUse === "Known" ? "Known ransomware use" : "KEV listed"}</i></div><p>{match.description}</p><div className="asset-match-dates"><span>Added {match.dateAdded || "date unavailable"}</span><span>CISA due date {match.dueDate || "not provided"}</span></div>{match.requiredAction && <p className="asset-required-action"><b>CISA recommended action</b>{match.requiredAction}</p>}<button className="asset-investigation-button" type="button" disabled={creatingKey === `${asset.id}:${match.cveId}`} onClick={() => match.investigationId ? onOpenInvestigations() : void createInvestigation(asset, match)}>{creatingKey === `${asset.id}:${match.cveId}` ? "Opening case…" : match.investigationId ? `Open investigation · ${match.investigationStatus?.replace(/_/g, " ")}` : "Create investigation"}</button></div>)}</div>}
      </article>)}</div>}
    </section>
  </>;
}

function InvestigationsWorkspace() {
  const [items, setItems] = useState<Investigation[]>([]);
  const [drafts, setDrafts] = useState<Record<string, { status: InvestigationStatus; notes: string }>>({});
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState("");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<"all" | InvestigationStatus | UrlInvestigationStatus>("all");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const endpoint = "http://localhost:8000/api/v1/investigations";

  const loadInvestigations = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiFetch(endpoint, { cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not load investigations.");
      const cases = data.items as Investigation[];
      setItems(cases);
      setDrafts(Object.fromEntries(cases.map((item) => [item.id, { status: item.status, notes: item.notes }])));
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Could not reach the API. Keep the backend running on port 8000.");
    } finally {
      setLoading(false);
    }
  }, [endpoint]);

  useEffect(() => { const timer = window.setTimeout(() => void loadInvestigations(), 0); return () => window.clearTimeout(timer); }, [loadInvestigations]);

  async function saveInvestigation(item: Investigation) {
    const draft = drafts[item.id];
    if (!draft) return;
    setSavingId(item.id);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(`${endpoint}/${item.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(draft),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not save investigation updates.");
      setNotice(`Updates saved for ${item.cve_id} · ${item.asset_name}.`);
      await loadInvestigations();
    } catch (saveError) {
      setError(saveError instanceof Error ? saveError.message : "Could not save investigation updates.");
    } finally {
      setSavingId("");
    }
  }

  const visibleCases = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return items.filter((item) => {
      const matchesStatus = statusFilter === "all" || item.status === statusFilter;
      const matchesSearch = !needle || `${item.cve_id} ${item.finding_title} ${item.asset_name} ${item.vendor} ${item.product}`.toLowerCase().includes(needle);
      return matchesStatus && matchesSearch;
    });
  }, [items, search, statusFilter]);
  const openCount = items.filter((item) => item.status !== "closed").length;

  return <>
  <section className="panel investigation-workspace">
    <div className="panel-heading"><div><span className="url-kicker">ANALYST TRIAGE</span><h2>Investigation queue</h2><p>Search URL assessments and CISA KEV review cases from one queue.</p></div><button className="select-button" type="button" onClick={() => void loadInvestigations()} disabled={loading}>↻ Refresh</button></div>
    <div className="investigation-summary"><span><b>{items.length}</b> total cases</span><span><b>{openCount}</b> open</span><span>Case actions are recorded in the local audit log.</span></div>
    {notice && <p className="indicator-notice" role="status">{notice}</p>}
    {error && <p className="url-error" role="alert">{error}</p>}
    <div className="investigation-filters"><label>Search<input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="URL, CVE, asset, vendor, product" /></label><label>Status<select value={statusFilter} onChange={(event) => setStatusFilter(event.target.value as "all" | InvestigationStatus | UrlInvestigationStatus)}><option value="all">All statuses</option><option value="new">New</option><option value="investigating">Investigating</option><option value="applicable">Applicable</option><option value="not_affected">Not affected</option><option value="suspicious">Suspicious</option><option value="no_issue_found">No issue found</option><option value="mitigated">Mitigated</option><option value="closed">Closed</option></select></label></div>
    {loading ? <div className="empty-state">Loading investigation queue…</div> : visibleCases.length === 0 ? <div className="empty-state">{items.length === 0 ? "No investigations yet. Create one from a KEV match in Assets." : "No cases match this search and status filter."}</div> : <div className="investigation-list">{visibleCases.map((item) => {
      const draft = drafts[item.id] ?? { status: item.status, notes: item.notes };
      const changed = draft.status !== item.status || draft.notes !== item.notes;
      return <article className="investigation-card" key={item.id}>
        <div className="investigation-card-heading"><div><span className={`investigation-status ${item.status}`}>{item.status.replace(/_/g, " ")}</span><a href={item.reference_urls[1] ?? `https://nvd.nist.gov/vuln/detail/${item.cve_id}`} target="_blank" rel="noreferrer">{item.cve_id} ↗</a><h3>{item.finding_title}</h3><p>{item.asset_name} · {item.vendor} {item.product}{item.version ? ` · ${item.version}` : ""} · {item.environment}</p></div><span className="investigation-updated">Updated {new Date(item.updated_at).toLocaleString()}</span></div>
        <p className="investigation-description">{item.finding_description}</p>
        {item.finding_metadata.requiredAction && <p className="asset-required-action"><b>CISA recommended action</b>{item.finding_metadata.requiredAction}</p>}
        <div className="investigation-editor"><label>Status<select value={draft.status} onChange={(event) => setDrafts((previous) => ({ ...previous, [item.id]: { ...draft, status: event.target.value as InvestigationStatus } }))}><option value="new">New</option><option value="investigating">Investigating</option><option value="applicable">Applicable</option><option value="not_affected">Not affected</option><option value="mitigated">Mitigated</option><option value="closed">Closed</option></select></label><label>Analyst notes<textarea value={draft.notes} maxLength={5000} onChange={(event) => setDrafts((previous) => ({ ...previous, [item.id]: { ...draft, notes: event.target.value } }))} placeholder="Record evidence reviewed, version checks, and next actions…" /></label><button className="indicator-submit" type="button" disabled={!changed || savingId === item.id} onClick={() => void saveInvestigation(item)}>{savingId === item.id ? "Saving…" : changed ? "Save updates" : "Up to date"}</button></div>
        <p className="investigation-caveat">A KEV match identifies a vendor/product review candidate. Confirm version applicability using the vendor advisory before marking it applicable or not affected.</p>
      </article>;
    })}</div>}
  </section>
  <UrlInvestigationQueue search={search} statusFilter={statusFilter} />
  </>;
}

function UrlInvestigationQueue({ search, statusFilter }: { search: string; statusFilter: "all" | InvestigationStatus | UrlInvestigationStatus }) {
  const [items, setItems] = useState<UrlInvestigation[]>([]);
  const [drafts, setDrafts] = useState<Record<string, { status: UrlInvestigationStatus; notes: string }>>({});
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const endpoint = "http://localhost:8000/api/v1/url-investigations";

  const loadItems = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiFetch(endpoint, { cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not load URL investigations.");
      const cases = data.items as UrlInvestigation[];
      setItems(cases);
      setDrafts(Object.fromEntries(cases.map((item) => [item.id, { status: item.status, notes: item.notes }])));
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Could not reach the API. Keep the backend running on port 8000.");
    } finally {
      setLoading(false);
    }
  }, [endpoint]);

  useEffect(() => { const timer = window.setTimeout(() => void loadItems(), 0); return () => window.clearTimeout(timer); }, [loadItems]);

  async function saveCase(item: UrlInvestigation) {
    const draft = drafts[item.id];
    if (!draft) return;
    setSavingId(item.id);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(`${endpoint}/${item.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify(draft) });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not update this URL investigation.");
      setNotice(`Investigation updated for ${item.indicator_value}.`);
      await loadItems();
    } catch (saveError) {
      setError(saveError instanceof Error ? saveError.message : "Could not update this URL investigation.");
    } finally {
      setSavingId("");
    }
  }

  const openCount = items.filter((item) => item.status !== "closed").length;
  const needle = search.trim().toLowerCase();
  const visibleItems = items.filter((item) => (statusFilter === "all" || item.status === statusFilter) && (!needle || `${item.indicator_value} ${item.indicator_source} ${item.asset_name || ""}`.toLowerCase().includes(needle)));
  return <section className="panel investigation-workspace url-investigation-workspace">
    <div className="panel-heading"><div><span className="url-kicker">URL TRIAGE</span><h2>URL investigations</h2><p>Review saved assessment evidence, optionally linked to an asset.</p></div><button className="select-button" type="button" onClick={() => void loadItems()} disabled={loading}>↻ Refresh</button></div>
    <div className="investigation-summary"><span><b>{items.length}</b> total URL cases</span><span><b>{openCount}</b> open</span><span>Each reassessment is kept as a dated evidence snapshot.</span></div>
    {notice && <p className="indicator-notice" role="status">{notice}</p>}
    {error && <p className="url-error" role="alert">{error}</p>}
    {loading ? <div className="empty-state">Loading URL investigations…</div> : items.length === 0 ? <div className="empty-state">No URL investigations yet. Open a saved URL assessment in Indicators and choose Create investigation.</div> : visibleItems.length === 0 ? <div className="empty-state">No URL cases match the shared search and status filters.</div> : <div className="investigation-list">{visibleItems.map((item) => {
      const draft = drafts[item.id] ?? { status: item.status, notes: item.notes };
      const changed = draft.status !== item.status || draft.notes !== item.notes;
      const snapshots = item.evidenceHistory?.length ? item.evidenceHistory : [{ id: `${item.id}-initial`, evidence: item.evidence, assessed_at: item.evidence.checkedAt, recorded_at: item.created_at }];
      return <article className="url-investigation-card" key={item.id}>
        <div className="investigation-card-heading"><div><span className={`investigation-status ${item.status}`}>{item.status.replace(/_/g, " ")}</span><h3>{item.indicator_value}</h3><p>Source: {item.indicator_source}{item.asset_name ? ` · Linked asset: ${item.asset_name}` : " · No asset linked"}</p></div><span className="investigation-updated">Updated {new Date(item.updated_at).toLocaleString()}</span></div>
        <div className="url-case-evidence"><b className="url-evidence-heading">Assessment evidence · {snapshots.length} snapshot{snapshots.length === 1 ? "" : "s"}</b>{snapshots.map((snapshot, index) => { const evidence = snapshot.evidence; return <section className="url-evidence-snapshot" key={snapshot.id}><div className="indicator-assessment-summary"><b>{index === snapshots.length - 1 ? "Latest · " : "Earlier · "}{evidence.level}</b><span>Risk score {evidence.score}/100</span><span>Checked {new Date(evidence.checkedAt || snapshot.assessed_at).toLocaleString()}</span></div><div className="url-case-evidence-grid"><section><h4>URL signals</h4>{evidence.signals.length ? <ul>{evidence.signals.map((signal) => <li key={signal.title}><b>{signal.title}</b><small>{signal.detail}</small></li>)}</ul> : <p>No common URL warning patterns were detected.</p>}</section><section><h4>Reputation lookup</h4><p><b>{evidence.reputation.status.replace(/_/g, " ")}</b> · {evidence.reputation.message}</p>{evidence.reputation.threat && <small>Threat: {evidence.reputation.threat}</small>}{evidence.reputation.reference && <a href={evidence.reputation.reference} target="_blank" rel="noreferrer">Open URLhaus report ↗</a>}</section><section><h4>Site observations</h4><p><b>{evidence.siteInspection.status}</b> · {evidence.siteInspection.message}</p>{evidence.siteInspection.server && <small>Server: {evidence.siteInspection.server}</small>}{evidence.siteInspection.technologies?.length ? <small>Technologies: {evidence.siteInspection.technologies.join(", ")}</small> : null}{evidence.siteInspection.findings?.map((finding) => <small key={finding.title}>{finding.title}: {finding.detail}</small>)}<small>{evidence.siteInspection.vulnerabilityNote || "Observations are not confirmed vulnerabilities."}</small></section></div><details className="url-snapshot-details"><summary>DNS, RDAP, redirects, TLS and urlscan.io evidence</summary><p><b>DNS:</b> {evidence.dns?.message ?? "Not included in this saved snapshot."} {evidence.dns?.data && JSON.stringify(evidence.dns.data)}</p><p><b>RDAP:</b> {evidence.registration?.message ?? "Not included in this saved snapshot."} {evidence.registration?.data && JSON.stringify(evidence.registration.data)}</p><p><b>urlscan.io:</b> {evidence.urlscan?.message ?? "Not included in this saved snapshot."}{evidence.urlscan?.data?.sightings?.map((row, rowIndex) => <span key={row.id ?? rowIndex}> {row.report ? <a href={row.report} target="_blank" rel="noreferrer">Open historical report ↗</a> : row.time}</span>)}</p><p><b>Redirects:</b> {evidence.redirects?.message ?? "Not included in this saved snapshot."}{evidence.redirects?.data?.map((hop, hopIndex) => <span key={`${hop.url}-${hopIndex}`}> {hop.status} {hop.url} {hop.location ? `→ ${hop.location}` : ""}</span>)}</p><p><b>TLS certificate:</b> {evidence.certificate?.message ?? "Not included in this saved snapshot."} {evidence.certificate?.data && `${evidence.certificate.data.subject}; issuer ${evidence.certificate.data.issuer}; valid ${evidence.certificate.data.validFrom} to ${evidence.certificate.data.validTo}`}</p></details></section>; })}</div>
        <div className="investigation-editor"><label>Status<select value={draft.status} onChange={(event) => setDrafts((previous) => ({ ...previous, [item.id]: { ...draft, status: event.target.value as UrlInvestigationStatus } }))}><option value="new">New</option><option value="investigating">Investigating</option><option value="suspicious">Suspicious</option><option value="no_issue_found">No issue found</option><option value="mitigated">Mitigated</option><option value="closed">Closed</option></select></label><label>Analyst notes<textarea value={draft.notes} maxLength={5000} onChange={(event) => setDrafts((previous) => ({ ...previous, [item.id]: { ...draft, notes: event.target.value } }))} placeholder="Record what you reviewed and the next action…" /></label><button className="indicator-submit" type="button" disabled={!changed || savingId === item.id} onClick={() => void saveCase(item)}>{savingId === item.id ? "Saving…" : changed ? "Save updates" : "Up to date"}</button></div>
        <div className="url-case-history"><b>Case history</b>{item.history.length ? item.history.map((event, index) => <p key={event.id ?? `${event.action}-${index}`}><span>{event.action.replace(/_/g, " ")}</span><time>{new Date(event.created_at).toLocaleString()}</time>{event.details && typeof event.details.fromStatus === "string" && <small>{event.details.fromStatus} → {String(event.details.toStatus)}</small>}</p>) : <p>No history recorded yet.</p>}</div>
        <p className="investigation-caveat">The saved evidence is a point-in-time snapshot. It does not prove the URL or site is safe or exploitable.</p>
      </article>;
    })}</div>}
  </section>;
}

function IndicatorsWorkspace({ onOpenInvestigations }: { onOpenInvestigations: () => void }) {
  const [items, setItems] = useState<Indicator[]>([]);
  const [value, setValue] = useState("");
  const [kind, setKind] = useState<Indicator["kind"]>("domain");
  const [source, setSource] = useState("analyst");
  const [confidence, setConfidence] = useState(50);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [search, setSearch] = useState("");
  const [kindFilter, setKindFilter] = useState<"all" | Indicator["kind"]>("all");
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [assets, setAssets] = useState<AssetOption[]>([]);
  const [urlCases, setUrlCases] = useState<UrlInvestigation[]>([]);
  const [linkedAssetId, setLinkedAssetId] = useState("");
  const [creatingCaseId, setCreatingCaseId] = useState("");
  const endpoint = "http://localhost:8000/api/v1/indicators";

  const loadIndicators = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await apiFetch(endpoint, { cache: "no-store" });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not load indicators.");
      setItems(data.items as Indicator[]);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : "Could not reach the API. Keep the backend running on port 8000.");
    } finally {
      setLoading(false);
    }
  }, [endpoint]);

  useEffect(() => { const timer = window.setTimeout(() => void loadIndicators(), 0); return () => window.clearTimeout(timer); }, [loadIndicators]);

  useEffect(() => {
    apiFetch("http://localhost:8000/api/v1/assets", { cache: "no-store" })
      .then((response) => response.ok ? response.json() : Promise.reject(new Error("Could not load assets")))
      .then((data) => setAssets(data.items as AssetOption[]))
      .catch(() => setAssets([]));
  }, []);

  const loadUrlCases = useCallback(async () => {
    try {
      const response = await apiFetch("http://localhost:8000/api/v1/url-investigations", { cache: "no-store" });
      if (!response.ok) return;
      const data = await response.json();
      setUrlCases(data.items as UrlInvestigation[]);
    } catch {
      setUrlCases([]);
    }
  }, []);

  useEffect(() => { const timer = window.setTimeout(() => void loadUrlCases(), 0); return () => window.clearTimeout(timer); }, [loadUrlCases]);

  const filteredItems = useMemo(() => {
    const query = search.trim().toLowerCase();
    return items.filter((item) => {
      const matchesKind = kindFilter === "all" || item.kind === kindFilter;
      const matchesSearch = !query || `${item.value} ${item.kind} ${item.source}`.toLowerCase().includes(query);
      return matchesKind && matchesSearch;
    });
  }, [items, search, kindFilter]);

  async function saveIndicator(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSaving(true);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value: value.trim(), kind, source: source.trim() || "analyst", confidence }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not save this indicator.");
      setNotice("Indicator saved to PostgreSQL.");
      setValue("");
      await loadIndicators();
    } catch (saveError) {
      setError(saveError instanceof Error ? saveError.message : "Could not save this indicator. Check that the backend is running.");
    } finally {
      setSaving(false);
    }
  }

  async function createUrlInvestigation(item: Indicator) {
    const existing = urlCases.find((current) => current.indicator_id === item.id);
    setCreatingCaseId(item.id);
    setError("");
    setNotice("");
    try {
      const response = await apiFetch(existing ? `http://localhost:8000/api/v1/url-investigations/${existing.id}/evidence` : "http://localhost:8000/api/v1/url-investigations", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        ...(existing ? {} : { body: JSON.stringify({ indicator_id: item.id, ...(linkedAssetId ? { asset_id: linkedAssetId } : {}) }) }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Could not create this investigation.");
      setNotice(data.created ? "URL investigation created with a snapshot of this assessment." : data.evidenceAdded ? "The new assessment was added to the investigation evidence history." : "This assessment is already included in the investigation history.");
      await loadUrlCases();
      onOpenInvestigations();
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : "Could not create this URL investigation.");
    } finally {
      setCreatingCaseId("");
    }
  }

  return <>
    <section className="panel indicator-workspace">
      <div className="panel-heading"><div><span className="url-kicker">DATABASE CONNECTED</span><h2>Indicator register</h2><p>Add and review indicators stored in your local PostgreSQL database.</p></div><button className="select-button" type="button" onClick={() => { void loadIndicators(); void loadUrlCases(); }} disabled={loading}>↻ Refresh</button></div>
      <form className="indicator-form" onSubmit={saveIndicator}>
        <label>Indicator value<input value={value} onChange={(event) => setValue(event.target.value)} required minLength={3} maxLength={512} placeholder="example.com or an authorized indicator" /></label>
        <label>Type<select value={kind} onChange={(event) => setKind(event.target.value as Indicator["kind"])}><option value="domain">Domain</option><option value="url">URL</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option><option value="sha256">SHA-256</option><option value="sha1">SHA-1</option><option value="md5">MD5</option></select></label>
        <label>Source<input value={source} onChange={(event) => setSource(event.target.value)} maxLength={120} placeholder="analyst" /></label>
        <label>Confidence (0–100)<input type="number" min={0} max={100} value={confidence} onChange={(event) => setConfidence(Number(event.target.value))} /></label>
        <button className="indicator-submit" type="submit" disabled={saving}>{saving ? "Saving…" : "Add indicator"}</button>
      </form>
      <p className="indicator-help">Only add indicators you’re authorized to store. Adding an indicator records it; it does not scan or contact the value.</p>
      {notice && <p className="indicator-notice" role="status">{notice}</p>}
      {error && <p className="url-error" role="alert">{error}</p>}
    </section>
    <section className="panel indicator-list-panel">
      <div className="panel-heading"><div><h2>Stored indicators</h2><p>{loading ? "Loading from your API…" : `${filteredItems.length} of ${items.length} shown · newest first`}</p></div></div>
      {!loading && items.length > 0 && <div className="indicator-filters"><label>Search<input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search value or source" /></label><label>Type<select value={kindFilter} onChange={(event) => setKindFilter(event.target.value as "all" | Indicator["kind"])}><option value="all">All types</option><option value="domain">Domain</option><option value="url">URL</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option><option value="sha256">SHA-256</option><option value="sha1">SHA-1</option><option value="md5">MD5</option></select></label></div>}
      {loading ? <div className="empty-state">Loading indicators…</div> : items.length === 0 ? <div className="empty-state">No indicators saved yet. Add one above or use the API docs.</div> : filteredItems.length === 0 ? <div className="empty-state">No indicators match this search and type filter.</div> : <>
        <div className="indicator-table-head"><span>VALUE</span><span>TYPE</span><span>SOURCE</span><span>CONFIDENCE</span><span>ADDED</span></div>
        {filteredItems.map((item) => { const assessment = item.metadata?.urlAssessment; const expanded = expandedId === item.id; const existingCase = urlCases.find((current) => current.indicator_id === item.id); const snapshots = existingCase?.evidenceHistory ?? []; const latestCheckedAt = snapshots.length ? snapshots[snapshots.length - 1].evidence.checkedAt : existingCase?.evidence.checkedAt; const hasNewAssessment = Boolean(existingCase && assessment && assessment.checkedAt !== latestCheckedAt); return <div className="indicator-entry" key={item.id}><div className="indicator-row"><span className="indicator-value"><b title={item.value}>{item.value}</b>{assessment && <small>{assessment.level} · Score {assessment.score}/100 · {assessment.signals.length} URL signals</small>}<button className="indicator-detail-toggle" type="button" aria-expanded={expanded} onClick={() => { setExpandedId(expanded ? null : item.id); setLinkedAssetId(""); }}>{expanded ? "Hide details" : "View details"}</button></span><span>{item.kind}</span><span>{item.source}</span><span>{item.confidence}%</span><time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time></div>{expanded && <IndicatorDetails item={item} assets={assets} existingCase={existingCase} hasNewAssessment={hasNewAssessment} linkedAssetId={linkedAssetId} onLinkedAssetChange={setLinkedAssetId} creating={creatingCaseId === item.id} onCreateInvestigation={() => void createUrlInvestigation(item)} onClose={() => setExpandedId(null)} />}</div>; })}
      </>}
    </section>
  </>;
}

function IndicatorDetails({ item, assets, existingCase, hasNewAssessment, linkedAssetId, onLinkedAssetChange, creating, onCreateInvestigation, onClose }: { item: Indicator; assets: AssetOption[]; existingCase?: UrlInvestigation; hasNewAssessment: boolean; linkedAssetId: string; onLinkedAssetChange: (value: string) => void; creating: boolean; onCreateInvestigation: () => void; onClose: () => void }) {
  const assessment = item.metadata?.urlAssessment;
  return <section className="indicator-details" aria-label={`Details for ${item.value}`}>
    <div className="indicator-details-heading"><div><span className="url-kicker">INDICATOR DETAILS</span><h3>{item.value}</h3></div><button type="button" onClick={onClose}>Close</button></div>
    <div className="indicator-details-meta"><span><b>Type</b>{item.kind}</span><span><b>Source</b>{item.source}</span><span><b>Confidence</b>{item.confidence}%</span><span><b>Added</b>{new Date(item.created_at).toLocaleString()}</span></div>
    {!assessment ? <p className="indicator-detail-empty">No URL assessment was saved for this indicator.</p> : <>
      <div className="indicator-assessment-summary"><b>{assessment.level}</b><span>Risk score {assessment.score}/100</span><span>Checked {new Date(assessment.checkedAt).toLocaleString()}</span><span>{assessment.method}</span></div>
      <div className="indicator-details-grid">
        <section><h4>URL structure signals</h4>{assessment.signals.length ? <ul>{assessment.signals.map((signal) => <li key={signal.title}><b>{signal.title}</b><small>{signal.detail} (+{signal.points})</small></li>)}</ul> : <p>No common URL warning patterns were detected.</p>}</section>
        <section><h4>URLhaus reputation</h4><p><b>{assessment.reputation.status.replace(/_/g, " ")}</b> · {assessment.reputation.message}</p>{assessment.reputation.threat && <small>Threat: {assessment.reputation.threat}</small>}{assessment.reputation.reference && <a href={assessment.reputation.reference} target="_blank" rel="noreferrer">Open URLhaus report ↗</a>}</section>
        <section><h4>Site technology &amp; security posture</h4><p><b>{assessment.siteInspection.status}</b> · {assessment.siteInspection.message}</p>{assessment.siteInspection.server && <small>Server: {assessment.siteInspection.server}</small>}{assessment.siteInspection.technologies && assessment.siteInspection.technologies.length > 0 && <small>Technologies: {assessment.siteInspection.technologies.join(", ")}</small>}{assessment.siteInspection.findings?.map((finding) => <small key={finding.title}>{finding.title}: {finding.detail}</small>)}{assessment.siteInspection.vulnerabilityNote && <small>{assessment.siteInspection.vulnerabilityNote}</small>}</section>
      </div>
      {item.kind === "url" && <div className="url-case-create">{!existingCase && <label>Link an asset (optional)<select value={linkedAssetId} onChange={(event) => onLinkedAssetChange(event.target.value)}><option value="">No asset linked</option>{assets.map((asset) => <option key={asset.id} value={asset.id}>{asset.name} · {asset.vendor} {asset.product}</option>)}</select></label>}<button className="indicator-submit" type="button" disabled={creating || Boolean(existingCase && !hasNewAssessment)} onClick={onCreateInvestigation}>{creating ? "Saving evidence…" : existingCase ? hasNewAssessment ? "Add new assessment to investigation" : "Assessment already in investigation" : "Create investigation"}</button></div>}
      <p className="indicator-details-caveat">This record contains passive observations from the saved assessment. It does not confirm exploitable vulnerabilities.</p>
    </>}
  </section>;
}


