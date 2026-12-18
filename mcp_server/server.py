"""Read-only MCP utilities plus bounded, explicitly authorized site inspection."""

import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
from urllib.parse import urlsplit

from fastmcp import FastMCP

mcp = FastMCP("Sentinel Intel Analyst Tools")


@mcp.tool
def normalize_indicator(value: str) -> dict[str, str]:
    """Normalize an analyst-provided domain, IP address, or file hash locally."""
    candidate = value.strip()
    if not candidate or len(candidate) > 512:
        return {"status": "invalid", "reason": "Provide a non-empty indicator under 512 characters."}

    try:
        address = ipaddress.ip_address(candidate)
        return {"status": "ok", "kind": f"ipv{address.version}", "value": address.compressed}
    except ValueError:
        pass

    lowered = candidate.lower().rstrip(".")
    if re.fullmatch(r"[a-f0-9]{32}", lowered):
        return {"status": "ok", "kind": "md5", "value": lowered}
    if re.fullmatch(r"[a-f0-9]{40}", lowered):
        return {"status": "ok", "kind": "sha1", "value": lowered}
    if re.fullmatch(r"[a-f0-9]{64}", lowered):
        return {"status": "ok", "kind": "sha256", "value": lowered}
    if re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", lowered):
        return {"status": "ok", "kind": "domain", "value": lowered}
    return {"status": "unsupported", "reason": "Expected a domain, IP address, or MD5/SHA1/SHA256 hash."}


@mcp.tool
def content_fingerprint(text: str) -> dict[str, str]:
    """Create a SHA-256 fingerprint of text supplied by an analyst, without storing it."""
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {"algorithm": "sha256", "fingerprint": digest, "input_length": str(len(text))}



class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_address = address

    def connect(self):
        self.sock = socket.create_connection(
            (self._pinned_address, self.port), self.timeout, self.source_address
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_address = address

    def connect(self):
        raw_socket = socket.create_connection(
            (self._pinned_address, self.port), self.timeout, self.source_address
        )
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def _looks_like_technology(host: str, powered_by: str, html: str, headers: dict[str, str]) -> list[str]:
    technologies: list[str] = []
    if host:
        technologies.append("Web server: " + host)
    if powered_by:
        technologies.append("Application runtime: " + powered_by)
    if headers.get("x-vercel-id"):
        technologies.append("Hosting edge: Vercel (header fingerprint)")
    if headers.get("cf-ray") or "cloudflare" in host.lower():
        technologies.append("Reverse proxy/CDN: Cloudflare (header fingerprint)")
    fingerprints = [
        ("WordPress", r"wp-content|wp-includes|wp-json|wordpress"),
        ("Next.js", r"_next/static|__next_data__|id=.{0,20}__next"),
        ("React", r"react-dom|data-reactroot|__react"),
        ("Nuxt", r"_nuxt/|__nuxt"),
        ("Angular", r"ng-version=|angular"),
        ("Drupal", r"data-drupal-selector|drupalsettings"),
        ("Shopify", r"cdn\.shopify\.com|shopify\.theme"),
        ("Webflow", r"webflow\.js|data-wf-page"),
    ]
    for name, pattern in fingerprints:
        if re.search(pattern, html, re.IGNORECASE):
            technologies.append(name)
    return technologies


@mcp.tool
def inspect_url_surface(url: str, authorized: bool = False) -> dict:
    """Passively inspect one authorized public website with one bounded GET request.

    Set authorized=true only when you have permission to inspect the target. The tool
    blocks private/local addresses, pins DNS to a validated public address, allows only
    standard HTTP(S) ports, does not follow redirects, reads at most 500 KB, and never
    runs exploit or vulnerability probes. It reports visible stack/server fingerprints
    and missing common security headers, not confirmed CVEs.
    """
    if not authorized:
        return {
            "status": "authorization_required",
            "message": "Set authorized=true only if you have permission to inspect this site.",
        }
    if not isinstance(url, str) or not url.strip() or len(url) > 2048:
        return {"status": "invalid", "message": "Provide a URL under 2048 characters."}

    submitted = url.strip()
    candidate = submitted if re.match(r"^https?://", submitted, re.IGNORECASE) else "https://" + submitted
    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError:
        return {"status": "invalid", "message": "Provide a valid HTTP or HTTPS URL."}

    if scheme not in {"http", "https"} or not host or parsed.username or parsed.password:
        return {"status": "invalid", "message": "Only HTTP(S) URLs without embedded credentials are accepted."}
    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        return {"status": "blocked", "message": "Only standard HTTP port 80 and HTTPS port 443 are allowed."}
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return {"status": "blocked", "message": "Local and private network targets are not allowed."}

    try:
        ascii_host = host.encode("idna").decode("ascii")
        resolved = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
        addresses = sorted({record[4][0] for record in resolved})
        if not addresses or any(not ipaddress.ip_address(address).is_global for address in addresses):
            return {"status": "blocked", "message": "The hostname does not resolve only to public IP addresses."}
    except (OSError, UnicodeError, ValueError):
        return {"status": "unavailable", "message": "The hostname could not be safely resolved."}

    pinned_ip = addresses[0]
    connection_type = _PinnedHTTPSConnection if scheme == "https" else _PinnedHTTPConnection
    connection = connection_type(ascii_host, port, pinned_ip, timeout=8)
    path_and_query = parsed.path or "/"
    if parsed.query:
        path_and_query += "?" + parsed.query
    host_header = parsed.netloc
    try:
        connection.request(
            "GET",
            path_and_query,
            headers={
                "Host": host_header,
                "User-Agent": "SentinelIntel-PassiveInspector/0.1",
                "Accept": "text/html,application/xhtml+xml",
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        body = response.read(500_001)
        status_code = response.status
        content_type = response.getheader("Content-Type", "unknown")
        server = response.getheader("Server", "")
        headers = {name.lower(): value for name, value in response.getheaders()}
        if len(body) > 500_000:
            body = body[:500_000]
            body_truncated = True
        else:
            body_truncated = False
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return {"status": "unavailable", "message": "The site could not be reached within the 8-second inspection limit."}
    finally:
        connection.close()

    page_html = body.decode("utf-8", errors="replace") if "html" in content_type.lower() else ""
    technologies = _looks_like_technology(server, headers.get("x-powered-by", ""), page_html, headers)
    findings: list[dict[str, str]] = []
    checks = [
        ("Strict-Transport-Security", scheme == "https", "Review whether browsers should be instructed to use HTTPS for this host."),
        ("Content-Security-Policy", True, "A CSP can reduce the impact of some script-injection issues; confirm a policy that fits the site."),
        ("X-Content-Type-Options", True, "Consider sending nosniff to reduce MIME-type confusion."),
        ("Referrer-Policy", True, "Set an explicit policy to control referrer information sent to other sites."),
        ("Permissions-Policy", True, "Consider restricting browser features the site does not need."),
    ]
    for header, applies, detail in checks:
        if applies and header.lower() not in headers:
            findings.append({"title": "Missing " + header, "detail": detail, "severity": "review"})
    version = re.search(r"\b(?:nginx|apache|iis|express|openresty)[\s/-][\w.-]+", server, re.IGNORECASE)
    if version:
        findings.append({
            "title": "Server version disclosed",
            "detail": "The response reveals " + version.group(0) + ". Confirm it is supported and patched; this observation alone is not a vulnerability.",
            "severity": "info",
        })

    is_redirect = 300 <= status_code < 400
    return {
        "status": "complete",
        "message": (
            "One request completed. Redirects were not followed."
            if is_redirect
            else "One bounded GET completed. Response content was inspected in memory and not stored."
        ),
        "normalized_url": candidate,
        "http_status": status_code,
        "content_type": content_type,
        "server": server or "Not disclosed",
        "technologies": technologies,
        "security_observations": findings,
        "response_truncated": body_truncated,
        "vulnerability_assessment": "No exploit or active vulnerability tests were run. Findings are fingerprints and header observations, not confirmed CVEs.",
    }
if __name__ == "__main__":
    mcp.run()



