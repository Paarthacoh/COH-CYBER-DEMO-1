# Sentinel Intel

A local threat-intelligence workspace with PostgreSQL-backed indicators, URL assessments, a manually synced CISA KEV catalog, asset review, and analyst investigations.

## Stack

- `frontend`: Next.js App Router, TypeScript, React
- `backend`: FastAPI REST API
- `mcp_server`: FastMCP utilities for local indicator processing and bounded, explicitly authorized website inspection
- `database`: PostgreSQL schema for accounts, workspace memberships, indicators, assets, findings, investigations, and audit events
- Redis is intentionally deferred.

## Start the frontend

In PowerShell, from this folder:

```powershell
npm install
npm run dev
```

Open `http://localhost:3000`.

## Prepare PostgreSQL

Create an empty database named `sentinel_intel` using pgAdmin or `createdb`, then apply the schema with your PostgreSQL 18 client:

```powershell
& "C:\Program Files\PostgreSQL\18\bin\psql.exe" -U postgres -d sentinel_intel -f .\database\schema.sql
```

When the project schema gains a new table, rerun this command from the project root. The schema uses `IF NOT EXISTS` for table creation, so existing records are preserved.

Copy `backend\.env.example` to `backend\.env`, then set `DATABASE_URL` to your local PostgreSQL username and password. Keep `.env` private.

## Start the API

```powershell
cd .\backend
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

API docs: `http://localhost:8000/docs`.

## Sign-in and workspace access

Open the web app at `http://localhost:3000`. Create an account the first time. The first account becomes the owner of the existing `Sentinel Intel` workspace, so current records are kept in place. New registrations create separate workspaces. An owner or admin can add another already-registered account under **Settings**; that account can then switch between workspaces. Owners and admins can remove other members; removing a membership also revokes that member's sessions for this workspace. Roles are owner, admin, analyst, and viewer. Viewers can read workspace data but cannot change it. Sessions use an HTTP-only, same-site cookie and expire after seven days. Signed-in users can change their password under **Settings**, which ends their other sessions.

Accounts and workspace memberships are stored locally in PostgreSQL. For a single-user local setup, register one account and continue using it. Keep the PostgreSQL password only in `backend\.env`; never commit that file.

Password recovery by email is not included because no verified email delivery service is configured. Keep the password in a password manager. Do not expose the app publicly until registration/invitation and account recovery are configured for your deployment.

## Start the MCP utility server

In a second PowerShell window:

```powershell
cd .\mcp_server
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python server.py
```

The MCP server exposes local indicator normalization and text fingerprinting plus inspect_url_surface. Call it with authorized=true only when you have permission; it makes one bounded GET to a public website and reports fingerprints and security-header observations. It does not launch attacks or exploit tests.

## Current scope

- Dashboard navigation and client-side filtering over clearly labelled illustrative findings.
- FastAPI health, database health, and indicator read/write routes.
- PostgreSQL schema with indicator, asset, finding, and audit-event storage.
- A manually triggered CISA KEV sync and live overview counts.
- Asset-to-KEV candidate matching by normalized vendor and product names. The catalog match does not establish version applicability.
- Investigation cases linked to asset/KEV pairs, with local review status, analyst notes, and audit events.
- URL investigation cases created from saved URL assessments, with an evidence snapshot, optional asset link, analyst status/notes, and audit history.
- Follow-up URL assessments can be appended to an existing case as dated evidence snapshots for comparison.
- MCP tools that process only the values an analyst submits.
- A searchable investigation queue for both URL assessment cases and CISA KEV asset cases.
- Account sign-in, workspace membership, workspace switching, and owner/admin/analyst/viewer roles. Viewer write requests are rejected by the API.
- Workspace-scoped asset, indicator, and investigation data. The CISA KEV catalog is shared reference data across workspaces.
- URL indicator matching against an asset website by exact host, parent domain, or subdomain, with the relationship shown as a triage clue rather than a verdict.
- Automated backend unit/API access checks plus frontend lint/build checks in GitHub Actions.
- No LLM analysis. The site inspector is limited to one explicitly authorized request and does not perform exploit checks or confirm CVEs.

## Run automated checks

From the project root:

```powershell
Push-Location .\backend
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
Pop-Location
Push-Location .\mcp_server
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
Pop-Location
npm run lint
npm run build
```

## Back up and restore PostgreSQL

The PowerShell scripts read `DATABASE_URL` from the process environment or `backend\.env`. They use PostgreSQL's custom dump format; database passwords are passed to the PostgreSQL client through the child process environment, not printed in the command line.

From the project root, create a backup:

```powershell
.\database\backup.ps1
```

Backups are written to the ignored `backups` folder. Copy important backups to protected storage on a separate device. To restore, choose a backup file and run:

```powershell
.\database\restore.ps1 -BackupFile .\backups\sentinel-intel-YYYYMMDD-HHMMSS.dump
```

The restore script asks you to type `RESTORE` because it replaces matching database objects. Test recovery on a separate empty database before using a backup for real recovery.

## Production configuration notes

For HTTPS deployments, set `APP_ENV=production` and `SESSION_COOKIE_SECURE=true`; the API refuses production configuration without secure cookies. Store `DATABASE_URL` and the URLhaus key in the host's secret manager, set `CORS_ORIGINS` to the exact HTTPS frontend origin, and do not expose the development server directly to the internet. Public account registration and verified-email recovery are not implemented, so keep this build local or behind a trusted private network until those flows are added.

## Global Threat Activity dashboard

The Threat Activity view can show Cloudflare Radar's aggregated Layer 7 attack trend for the previous seven days and top country-level attack pairs for the previous 24 hours. It does not represent traffic observed against this workspace. Country pairs are percentages in Cloudflare's global dataset; mapped coordinates are approximate country centroids. Results are cached for five minutes and show the provider's update time where available.

To connect the provider, create a Cloudflare API token with **User Details: Read** permission, then add this line to the project-root `.env.local` file:

    CLOUDFLARE_API_TOKEN=your_read_only_token_here

Restart `npm run dev` and select **Threat Activity → Refresh data**. The token is used only by the Next.js server route and is never returned to the browser. Local firewall, WAF, IDS, and honeypot events remain marked **Not connected** until a sensor is deliberately integrated; no simulated events are shown.

## URL reputation lookup

The dashboard includes a local URL-structure heuristic and an optional exact-URL reputation lookup through URLhaus. The URLhaus option is off until an analyst selects it; when selected, the submitted URL is sent to abuse.ch. The app never opens or crawls the target URL.

URLhaus requires a free Auth-Key for API queries. Obtain one from the abuse.ch Authentication Portal at https://auth.abuse.ch/, then create a project-root .env.local file containing the following line:

    URLHAUS_AUTH_KEY=your_key_here

Restart npm run dev after adding the key. The API key stays on the server and is not sent to the browser. A URLhaus no-match result means only that URLhaus did not return an exact record; it is not a safety verdict.

## Site technology and security posture

The URL panel can make one bounded GET request to a public HTTP/HTTPS URL after the analyst confirms they are authorized. Private/local addresses are blocked, DNS is pinned to a checked public address, redirects are not followed, the response is limited to 500 KB and 8 seconds, and response content is inspected in memory only.

The result can show exposed server headers, recognizable framework/CMS fingerprints, missing common security headers, and disclosed server versions. These are observations and hardening prompts, not confirmed vulnerabilities. No exploit payloads, port scans, crawling, or CVE verification are performed. The MCP server also exposes this site-inspection function as inspect_url_surface; it requires the authorized argument and applies the same scope limits.

## AI Analyst chat workspace

The AI Analyst is the default workspace and presents supported lookups as a chat beside an evidence preview. The first phase routes URLs to the existing local structure assessment, domains to DNS A/AAAA resolution plus the structure assessment, IPv4/IPv6 addresses to local scope classification, and CVE IDs to the locally stored CISA KEV catalog. Hash reputation providers and general free-form LLM chat are not connected yet.

Saving an indicator is a separate analyst action and stores evidence in the current PostgreSQL workspace. URLhaus lookups, IP geolocation, and an HTTP request to inspect a submitted site are opt-in. IP geolocation uses the public HTTPS `ipwho.is` endpoint only for public addresses after the analyst enables the location option. The public endpoint is limited to 1,000 requests per day, has no SLA, and does not provide proxy/VPN/Tor security flags. Geolocation is approximate; review the provider's current [API documentation](https://ipwhois.io/documentation) and usage terms before using this free endpoint in a production deployment.


#   C O H - C Y B E R - D E M O - 1  
 #   C O H - C Y B E R - D E M O - 1  
 #   C O H - C Y B E R - D E M O - 1  
 