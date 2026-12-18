from contextlib import asynccontextmanager
import base64
import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Literal
from urllib.parse import urlsplit
from urllib.error import URLError
from urllib.request import Request as UrlRequest, urlopen
from uuid import UUID

import psycopg
from psycopg.types.json import Jsonb
from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from psycopg.rows import dict_row


class Settings(BaseSettings):
    database_url: str = "postgresql://postgres:change-me@localhost:5432/sentinel_intel"
    app_env: str = "development"
    cors_origins: str = "http://localhost:3000"
    session_cookie_secure: bool = False
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @model_validator(mode="after")
    def production_requires_secure_cookie(self):
        if self.app_env.lower() == "production" and not self.session_cookie_secure:
            raise ValueError("SESSION_COOKIE_SECURE must be true when APP_ENV=production.")
        return self


settings = Settings()

CISA_KEV_JSON_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
MAX_CISA_FEED_BYTES = 20 * 1024 * 1024
CVE_ID_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield


app = FastAPI(
    title="Sentinel Intel API",
    description="Threat intelligence workspace API. Passive, scoped operations only.",
    version="0.1.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",")],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "Authorization"],
)


class IndicatorCreate(BaseModel):
    value: str = Field(min_length=3, max_length=512)
    kind: Literal["domain", "ipv4", "ipv6", "url", "sha256", "sha1", "md5"]
    source: str = Field(default="analyst", max_length=120)
    confidence: int = Field(default=50, ge=0, le=100)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    vendor: str = Field(min_length=1, max_length=200)
    product: str = Field(min_length=1, max_length=240)
    version: str = Field(default="", max_length=120)
    website_url: str = Field(default="", max_length=2048)
    environment: Literal["production", "staging", "development", "other"] = "other"
    notes: str = Field(default="", max_length=2000)

    @field_validator("name", "vendor", "product")
    @classmethod
    def require_nonblank_value(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("This field cannot be blank.")
        return value

    @field_validator("website_url")
    @classmethod
    def validate_website_url(cls, value: str) -> str:
        value = value.strip()
        if not value:
            return ""
        candidate = value if "://" in value else f"https://{value}"
        parsed = urlsplit(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Enter a hostname or an http(s) website URL without login credentials.")
        return value


class AssetUpdate(AssetCreate):
    pass


def normalized_hostname(value: str) -> str | None:
    candidate = value.strip()
    if not candidate:
        return None
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        hostname = urlsplit(candidate).hostname
        return hostname.rstrip(".").lower() if hostname else None
    except ValueError:
        return None


def hostname_relation(asset_value: str, indicator_value: str) -> str | None:
    """Describe a domain relationship without treating it as proof of compromise."""
    asset_host = normalized_hostname(asset_value)
    indicator_host = normalized_hostname(indicator_value)
    if not asset_host or not indicator_host:
        return None
    if asset_host == indicator_host:
        return "exact"
    if indicator_host.endswith("." + asset_host):
        return "indicator_subdomain"
    if asset_host.endswith("." + indicator_host):
        return "indicator_parent_domain"
    return None


class InvestigationCreate(BaseModel):
    asset_id: UUID
    cve_id: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,19}$")


class InvestigationUpdate(BaseModel):
    status: Literal["new", "investigating", "applicable", "not_affected", "mitigated", "closed"]
    notes: str = Field(default="", max_length=5000)


class UrlInvestigationCreate(BaseModel):
    indicator_id: UUID
    asset_id: UUID | None = None


class UrlInvestigationUpdate(BaseModel):
    status: Literal["new", "investigating", "suspicious", "no_issue_found", "mitigated", "closed"]
    notes: str = Field(default="", max_length=5000)


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)
    workspace_name: str = Field(min_length=2, max_length=120)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        email = value.strip().lower()
        if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
            raise ValueError("Enter a valid email address.")
        return email

    @field_validator("workspace_name")
    @classmethod
    def require_workspace_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2:
            raise ValueError("Workspace name must contain at least 2 characters.")
        return value


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)

    @model_validator(mode="after")
    def require_different_password(self):
        if self.current_password == self.new_password:
            raise ValueError("Choose a new password different from the current password.")
        return self


class WorkspaceMemberCreate(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    role: Literal["admin", "analyst", "viewer"] = "analyst"

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()


class AuthContext(BaseModel):
    user_id: UUID
    email: str
    workspace_id: UUID
    workspace_name: str
    role: Literal["owner", "admin", "analyst", "viewer"]


PASSWORD_HASH_ITERATIONS = 600_000
SESSION_COOKIE_NAME = "sentinel_session"
SESSION_MAX_AGE_SECONDS = 7 * 24 * 60 * 60


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(
        PASSWORD_HASH_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii").rstrip("="),
        base64.urlsafe_b64encode(digest).decode("ascii").rstrip("="),
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations, salt_text, digest_text = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        iterations_int = int(iterations)
        salt = base64.urlsafe_b64decode(salt_text + "=" * (-len(salt_text) % 4))
        expected = base64.urlsafe_b64decode(digest_text + "=" * (-len(digest_text) % 4))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations_int)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def session_token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def auth_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {"user": {"id": str(row["user_id"]), "email": row["email"]},
            "workspace": {"id": str(row["workspace_id"]), "name": row["workspace_name"], "role": row["role"]}}


def issue_session(connection: Any, response: Response, user_id: UUID, workspace_id: UUID) -> dict[str, Any]:
    token = secrets.token_urlsafe(32)
    connection.execute(
        "INSERT INTO auth_sessions (token_hash, user_id, workspace_id, expires_at) VALUES (%s, %s, %s, now() + interval '7 days')",
        (session_token_hash(token), user_id, workspace_id),
    )
    row = connection.execute(
        """SELECT u.id AS user_id, u.email, w.id AS workspace_id, w.name AS workspace_name, m.role
           FROM users AS u JOIN workspace_memberships AS m ON m.user_id = u.id
           JOIN workspaces AS w ON w.id = m.workspace_id WHERE u.id = %s AND w.id = %s""",
        (user_id, workspace_id),
    ).fetchone()
    response.set_cookie(SESSION_COOKIE_NAME, token, max_age=SESSION_MAX_AGE_SECONDS,
                        httponly=True, secure=settings.session_cookie_secure, samesite="strict", path="/")
    return auth_payload(row)


def require_user(request: Request) -> AuthContext:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=401, detail="Sign in to continue.")
    try:
        with psycopg.connect(settings.database_url, connect_timeout=3, row_factory=dict_row) as connection:
            row = connection.execute(
                """SELECT u.id AS user_id, u.email, w.id AS workspace_id, w.name AS workspace_name, m.role
                   FROM auth_sessions AS s JOIN users AS u ON u.id = s.user_id
                   JOIN workspace_memberships AS m ON m.user_id = u.id AND m.workspace_id = s.workspace_id
                   JOIN workspaces AS w ON w.id = s.workspace_id
                   WHERE s.token_hash = %s AND s.expires_at > now()""",
                (session_token_hash(token),),
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="Your session has expired. Sign in again.")
        return AuthContext(**row)
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not validate the current session.") from exc


def require_analyst(user: AuthContext = Depends(require_user)) -> AuthContext:
    if user.role == "viewer":
        raise HTTPException(status_code=403, detail="This workspace role is read-only.")
    return user


def require_workspace_admin(user: AuthContext = Depends(require_user)) -> AuthContext:
    if user.role not in {"owner", "admin"}:
        raise HTTPException(status_code=403, detail="Only workspace owners and admins can manage members.")
    return user


@app.get("/api/v1/health")
def health():
    return {"status": "ok", "service": "sentinel-intel-api", "environment": settings.app_env}


@app.get("/api/v1/db-health")
def database_health():
    try:
        with psycopg.connect(settings.database_url, connect_timeout=2) as connection:
            connection.execute("SELECT 1")
        return {"status": "ok", "database": "postgresql"}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Database is unavailable or not configured") from exc


@app.post("/api/v1/auth/register", status_code=201)
def register(item: RegisterRequest, response: Response):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            if connection.execute("SELECT 1 FROM users WHERE email = %s", (item.email,)).fetchone():
                raise HTTPException(status_code=409, detail="An account with this email already exists.")
            first_user = connection.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None
            user_id = connection.execute(
                "INSERT INTO users (email, password_hash) VALUES (%s, %s) RETURNING id",
                (item.email, hash_password(item.password)),
            ).fetchone()["id"]
            if first_user:
                workspace = connection.execute(
                    "UPDATE workspaces SET name = %s WHERE slug = 'default' RETURNING id",
                    (item.workspace_name,),
                ).fetchone()
                role = "owner"
            else:
                slug_base = re.sub(r"[^a-z0-9]+", "-", item.workspace_name.lower()).strip("-")[:40] or "workspace"
                workspace = connection.execute(
                    "INSERT INTO workspaces (name, slug) VALUES (%s, %s) RETURNING id",
                    (item.workspace_name, f"{slug_base}-{secrets.token_hex(4)}"),
                ).fetchone()
                role = "owner"
            connection.execute(
                "INSERT INTO workspace_memberships (user_id, workspace_id, role) VALUES (%s, %s, %s)",
                (user_id, workspace["id"], role),
            )
            payload = issue_session(connection, response, user_id, workspace["id"])
            connection.commit()
        return payload
    except HTTPException:
        raise
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(status_code=409, detail="An account or workspace with these details already exists.") from exc
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not create the account. Check database/schema.sql.") from exc


@app.post("/api/v1/auth/login")
def login(item: LoginRequest, response: Response):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            user = connection.execute(
                "SELECT id, password_hash FROM users WHERE email = %s", (item.email,)
            ).fetchone()
            if user is None or not verify_password(item.password, user["password_hash"]):
                raise HTTPException(status_code=401, detail="Email or password is incorrect.")
            membership = connection.execute(
                """SELECT workspace_id FROM workspace_memberships WHERE user_id = %s
                   ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, created_at ASC LIMIT 1""",
                (user["id"],),
            ).fetchone()
            if membership is None:
                raise HTTPException(status_code=403, detail="This account has no workspace membership.")
            connection.execute("DELETE FROM auth_sessions WHERE expires_at <= now()")
            payload = issue_session(connection, response, user["id"], membership["workspace_id"])
            connection.commit()
        return payload
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not sign in. Check database availability.") from exc


@app.get("/api/v1/auth/me")
def current_user(user: AuthContext = Depends(require_user)):
    return {"user": {"id": str(user.user_id), "email": user.email},
            "workspace": {"id": str(user.workspace_id), "name": user.workspace_name, "role": user.role}}


@app.post("/api/v1/auth/password")
def change_password(item: PasswordChangeRequest, response: Response, user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            account = connection.execute("SELECT password_hash FROM users WHERE id = %s", (user.user_id,)).fetchone()
            if account is None or not verify_password(item.current_password, account["password_hash"]):
                raise HTTPException(status_code=400, detail="Current password is incorrect.")
            connection.execute("UPDATE users SET password_hash = %s WHERE id = %s", (hash_password(item.new_password), user.user_id))
            connection.execute("DELETE FROM auth_sessions WHERE user_id = %s", (user.user_id,))
            issue_session(connection, response, user.user_id, user.workspace_id)
            connection.commit()
        return {"status": "password_changed", "message": "Other sessions were signed out."}
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not change your password.") from exc


@app.post("/api/v1/auth/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if token:
        try:
            with psycopg.connect(settings.database_url, connect_timeout=5) as connection:
                connection.execute("DELETE FROM auth_sessions WHERE token_hash = %s", (session_token_hash(token),))
                connection.commit()
        except psycopg.Error as exc:
            raise HTTPException(status_code=503, detail="Could not end the current session.") from exc
    response.delete_cookie(SESSION_COOKIE_NAME, path="/", httponly=True, secure=settings.session_cookie_secure, samesite="strict")
    return {"status": "signed_out"}


@app.get("/api/v1/auth/workspaces")
def list_user_workspaces(user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            rows = connection.execute(
                """SELECT w.id::text AS id, w.name, m.role FROM workspace_memberships AS m
                   JOIN workspaces AS w ON w.id = m.workspace_id WHERE m.user_id = %s ORDER BY w.name""",
                (user.user_id,),
            ).fetchall()
        return {"items": rows, "count": len(rows)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not load workspace memberships.") from exc


@app.post("/api/v1/auth/workspaces/{workspace_id}/switch")
def switch_workspace(workspace_id: UUID, request: Request, response: Response, user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            membership = connection.execute(
                "SELECT 1 FROM workspace_memberships WHERE user_id = %s AND workspace_id = %s",
                (user.user_id, workspace_id),
            ).fetchone()
            if membership is None:
                raise HTTPException(status_code=404, detail="Workspace membership not found.")
            current_token = request.cookies.get(SESSION_COOKIE_NAME)
            if current_token:
                connection.execute("DELETE FROM auth_sessions WHERE token_hash = %s", (session_token_hash(current_token),))
            payload = issue_session(connection, response, user.user_id, workspace_id)
            connection.commit()
        return payload
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not switch workspaces.") from exc


@app.get("/api/v1/workspace/members")
def list_workspace_members(user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            rows = connection.execute(
                """SELECT u.id::text AS id, u.email, m.role, m.created_at
                   FROM workspace_memberships AS m JOIN users AS u ON u.id = m.user_id
                   WHERE m.workspace_id = %s ORDER BY m.created_at, u.email""",
                (user.workspace_id,),
            ).fetchall()
        return {"items": rows, "count": len(rows)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not load workspace members.") from exc


@app.post("/api/v1/workspace/members", status_code=201)
def add_workspace_member(item: WorkspaceMemberCreate, user: AuthContext = Depends(require_workspace_admin)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            member = connection.execute("SELECT id FROM users WHERE email = %s", (item.email,)).fetchone()
            if member is None:
                raise HTTPException(status_code=404, detail="No account exists for that email yet. Ask them to register first.")
            connection.execute(
                """INSERT INTO workspace_memberships (user_id, workspace_id, role)
                   VALUES (%s, %s, %s) ON CONFLICT (user_id, workspace_id) DO UPDATE SET role = EXCLUDED.role""",
                (member["id"], user.workspace_id, item.role),
            )
            connection.commit()
        return {"status": "member_added", "email": item.email, "role": item.role}
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not add this workspace member.") from exc


@app.delete("/api/v1/workspace/members/{member_id}")
def remove_workspace_member(member_id: UUID, user: AuthContext = Depends(require_workspace_admin)):
    if member_id == user.user_id:
        raise HTTPException(status_code=409, detail="You cannot remove your own membership while signed in.")
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            member = connection.execute(
                "SELECT u.email, m.role FROM workspace_memberships AS m JOIN users AS u ON u.id = m.user_id WHERE m.user_id = %s AND m.workspace_id = %s FOR UPDATE OF m",
                (member_id, user.workspace_id),
            ).fetchone()
            if member is None:
                raise HTTPException(status_code=404, detail="Workspace member not found.")
            if user.role == "admin" and member["role"] in {"owner", "admin"}:
                raise HTTPException(status_code=403, detail="Admins can remove analysts and viewers, but not owners or admins.")
            if member["role"] == "owner":
                owners = connection.execute("SELECT count(*) AS total FROM workspace_memberships WHERE workspace_id = %s AND role = 'owner'", (user.workspace_id,)).fetchone()["total"]
                if owners <= 1:
                    raise HTTPException(status_code=409, detail="The last workspace owner cannot be removed.")
            connection.execute("DELETE FROM workspace_memberships WHERE user_id = %s AND workspace_id = %s", (member_id, user.workspace_id))
            connection.execute(
                "INSERT INTO audit_events (workspace_id, actor, action, target, outcome, details) VALUES (%s, %s, %s, %s, %s, %s)",
                (user.workspace_id, user.email, "workspace_member_removed", member["email"], "success", Jsonb({"role": member["role"]})),
            )
            connection.commit()
        return {"status": "member_removed", "email": member["email"]}
    except HTTPException:
        raise
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not remove this workspace member.") from exc


@app.get("/api/v1/indicators")
def list_indicators(limit: int = Query(default=50, ge=1, le=200), user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=2, row_factory=dict_row) as connection:
            rows = connection.execute(
                "SELECT id, value, kind, source, confidence, created_at, metadata FROM indicators WHERE workspace_id = %s ORDER BY created_at DESC LIMIT %s",
                (user.workspace_id, limit),
            ).fetchall()
        return {"items": rows, "count": len(rows)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not read indicators; apply database/schema.sql first") from exc


@app.post("/api/v1/indicators", status_code=201)
def create_indicator(item: IndicatorCreate, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=2, row_factory=dict_row) as connection:
            row = connection.execute(
                """INSERT INTO indicators (workspace_id, value, kind, source, confidence, metadata)
                   VALUES (%s, %s, %s, %s, %s, %s)
                   ON CONFLICT (workspace_id, value, kind) DO UPDATE SET source = EXCLUDED.source, last_seen = now(),
                     confidence = GREATEST(indicators.confidence, EXCLUDED.confidence),
                     metadata = COALESCE(NULLIF(EXCLUDED.metadata, '{}'::jsonb), indicators.metadata)
                   RETURNING id, value, kind, source, confidence, created_at, metadata""",
                (user.workspace_id, item.value, item.kind, item.source, item.confidence, Jsonb(item.metadata)),
            ).fetchone()
            connection.commit()
        return row
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not save indicator; check database/schema.sql") from exc


@app.get("/api/v1/assets")
def list_assets(user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            assets = connection.execute(
                "SELECT id, name, vendor, product, version, website_url, environment, notes, created_at FROM assets WHERE workspace_id = %s ORDER BY created_at DESC",
                (user.workspace_id,),
            ).fetchall()
            for asset in assets:
                asset["kevMatches"] = []
                asset["urlIndicators"] = []
            indicators = connection.execute(
                "SELECT id, value, kind, source, confidence, created_at, metadata FROM indicators WHERE workspace_id = %s AND kind IN ('url', 'domain') ORDER BY created_at DESC",
                (user.workspace_id,),
            ).fetchall()
            matches = connection.execute(
                """SELECT a.id AS asset_id, k.id AS finding_id, k.external_id, k.title, k.description,
                          k.metadata, k.reference_urls, i.id AS investigation_id, i.status AS investigation_status
                   FROM assets AS a
                   JOIN findings AS k ON k.source = 'CISA KEV'
                     AND regexp_replace(lower(trim(a.vendor)), '[^a-z0-9]+', '', 'g') =
                         regexp_replace(lower(trim(k.metadata->>'vendorProject')), '[^a-z0-9]+', '', 'g')
                     AND regexp_replace(lower(trim(a.product)), '[^a-z0-9]+', '', 'g') =
                         regexp_replace(lower(trim(k.metadata->>'product')), '[^a-z0-9]+', '', 'g')
                   LEFT JOIN investigations AS i ON i.asset_id = a.id AND i.finding_id = k.id
                   WHERE a.workspace_id = %s
                     AND regexp_replace(lower(trim(a.vendor)), '[^a-z0-9]+', '', 'g') <> ''
                     AND regexp_replace(lower(trim(a.product)), '[^a-z0-9]+', '', 'g') <> ''
                   ORDER BY k.metadata->>'dateAdded' DESC, k.external_id ASC""",
                (user.workspace_id,),
            ).fetchall()
        by_id = {asset["id"]: asset for asset in assets}
        for asset in assets:
            for indicator in indicators:
                relation = hostname_relation(asset["website_url"], indicator["value"])
                if relation:
                    metadata = indicator["metadata"] or {}
                    assessment = metadata.get("urlAssessment")
                    reputation = assessment.get("reputation") if isinstance(assessment, dict) else None
                    asset["urlIndicators"].append({
                        "id": indicator["id"], "value": indicator["value"], "kind": indicator["kind"],
                        "source": indicator["source"], "confidence": indicator["confidence"],
                        "created_at": indicator["created_at"], "hostnameRelation": relation,
                        "assessmentLevel": assessment.get("level") if isinstance(assessment, dict) else None,
                        "checkedAt": assessment.get("checkedAt") if isinstance(assessment, dict) else None,
                        "reputationStatus": reputation.get("status") if isinstance(reputation, dict) else None,
                    })
        for row in matches:
            asset = by_id.get(row["asset_id"])
            if asset is None:
                continue
            references = row["reference_urls"] or []
            metadata = row["metadata"] or {}
            asset["kevMatches"].append({
                "cveId": row["external_id"],
                "findingId": str(row["finding_id"]),
                "title": row["title"],
                "description": row["description"],
                "vendorProject": metadata.get("vendorProject", ""),
                "product": metadata.get("product", ""),
                "dateAdded": metadata.get("dateAdded", ""),
                "dueDate": metadata.get("dueDate", ""),
                "requiredAction": metadata.get("requiredAction", ""),
                "knownRansomwareCampaignUse": metadata.get("knownRansomwareCampaignUse", "Unknown"),
                "nvdUrl": references[1] if len(references) > 1 else None,
                "investigationId": str(row["investigation_id"]) if row["investigation_id"] else None,
                "investigationStatus": row["investigation_status"],
            })
        return {"items": assets, "count": len(assets), "matchCount": sum(len(asset["kevMatches"]) for asset in assets)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not load assets or KEV matches. Apply database/schema.sql if the assets table is missing.") from exc


@app.post("/api/v1/assets", status_code=201)
def create_asset(item: AssetCreate, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            row = connection.execute(
                """INSERT INTO assets (workspace_id, name, vendor, product, version, website_url, environment, notes)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   RETURNING id, name, vendor, product, version, website_url, environment, notes, created_at""",
                (user.workspace_id, item.name.strip(), item.vendor.strip(), item.product.strip(), item.version.strip(), item.website_url, item.environment, item.notes.strip()),
            ).fetchone()
            connection.commit()
        return row
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not save asset to PostgreSQL. Apply database/schema.sql if the assets table is missing.") from exc


@app.patch("/api/v1/assets/{asset_id}")
def update_asset(asset_id: UUID, item: AssetUpdate, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            row = connection.execute(
                """UPDATE assets SET name = %s, vendor = %s, product = %s, version = %s,
                          website_url = %s, environment = %s, notes = %s
                   WHERE id = %s AND workspace_id = %s
                   RETURNING id, name, vendor, product, version, website_url, environment, notes, created_at""",
                (item.name, item.vendor, item.product, item.version.strip(), item.website_url, item.environment, item.notes.strip(), asset_id, user.workspace_id),
            ).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="Asset not found.")
            connection.commit()
        return row
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not update this asset in PostgreSQL.") from exc


INVESTIGATION_SELECT = """SELECT i.id::text AS id, i.status, i.notes, i.created_at, i.updated_at,
    a.id::text AS asset_id, a.name AS asset_name, a.vendor, a.product, a.version, a.environment,
    f.id::text AS finding_id, f.external_id AS cve_id, f.title AS finding_title,
    f.description AS finding_description, f.reference_urls, f.metadata AS finding_metadata
    FROM investigations AS i
    JOIN assets AS a ON a.id = i.asset_id
    JOIN findings AS f ON f.id = i.finding_id"""


@app.get("/api/v1/investigations")
def list_investigations(user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            rows = connection.execute(
                INVESTIGATION_SELECT + " WHERE i.workspace_id = %s ORDER BY CASE WHEN i.status = 'closed' THEN 1 ELSE 0 END, i.updated_at DESC",
                (user.workspace_id,),
            ).fetchall()
        return {"items": rows, "count": len(rows)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not load investigations. Apply database/schema.sql if the investigations table is missing.") from exc


@app.post("/api/v1/investigations", status_code=201)
def create_investigation(item: InvestigationCreate, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            candidate = connection.execute(
                """SELECT a.name AS asset_name, f.id AS finding_id
                   FROM assets AS a
                   JOIN findings AS f ON f.source = 'CISA KEV' AND f.external_id = %s
                     AND regexp_replace(lower(trim(a.vendor)), '[^a-z0-9]+', '', 'g') =
                         regexp_replace(lower(trim(f.metadata->>'vendorProject')), '[^a-z0-9]+', '', 'g')
                     AND regexp_replace(lower(trim(a.product)), '[^a-z0-9]+', '', 'g') =
                         regexp_replace(lower(trim(f.metadata->>'product')), '[^a-z0-9]+', '', 'g')
                   WHERE a.id = %s AND a.workspace_id = %s""",
                (item.cve_id, item.asset_id, user.workspace_id),
            ).fetchone()
            if candidate is None:
                raise HTTPException(status_code=404, detail="This asset and CVE are not a stored vendor/product match.")

            inserted = connection.execute(
                """INSERT INTO investigations (workspace_id, asset_id, finding_id, status)
                   VALUES (%s, %s, %s, 'new')
                   ON CONFLICT (asset_id, finding_id) DO NOTHING
                   RETURNING id""",
                (user.workspace_id, item.asset_id, candidate["finding_id"]),
            ).fetchone()
            if inserted:
                connection.execute(
                    "INSERT INTO audit_events (workspace_id, actor, action, target, outcome, details) VALUES (%s, %s, %s, %s, %s, %s)",
                    (user.workspace_id, user.email, "investigation_created", item.cve_id, "success", Jsonb({"assetId": str(item.asset_id)})),
                )
                investigation_id = inserted["id"]
            else:
                existing = connection.execute(
                    "SELECT id FROM investigations WHERE asset_id = %s AND finding_id = %s AND workspace_id = %s",
                    (item.asset_id, candidate["finding_id"], user.workspace_id),
                ).fetchone()
                investigation_id = existing["id"]
            result = connection.execute(INVESTIGATION_SELECT + " WHERE i.id = %s AND i.workspace_id = %s", (investigation_id, user.workspace_id)).fetchone()
            connection.commit()
        return {"created": inserted is not None, "item": result}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not create the investigation in PostgreSQL.") from exc


@app.patch("/api/v1/investigations/{investigation_id}")
def update_investigation(investigation_id: UUID, item: InvestigationUpdate, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            existing = connection.execute(
                "SELECT status, notes FROM investigations WHERE id = %s AND workspace_id = %s",
                (investigation_id, user.workspace_id),
            ).fetchone()
            if existing is None:
                raise HTTPException(status_code=404, detail="Investigation not found.")
            if existing["status"] != item.status or existing["notes"] != item.notes:
                connection.execute(
                    "UPDATE investigations SET status = %s, notes = %s, updated_at = now() WHERE id = %s AND workspace_id = %s",
                    (item.status, item.notes, investigation_id, user.workspace_id),
                )
                connection.execute(
                    "INSERT INTO audit_events (workspace_id, actor, action, target, outcome, details) VALUES (%s, %s, %s, %s, %s, %s)",
                    (user.workspace_id, user.email, "investigation_updated", str(investigation_id), "success", Jsonb({"fromStatus": existing["status"], "toStatus": item.status, "notesChanged": existing["notes"] != item.notes})),
                )
            result = connection.execute(INVESTIGATION_SELECT + " WHERE i.id = %s AND i.workspace_id = %s", (investigation_id, user.workspace_id)).fetchone()
            connection.commit()
        return result
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not update the investigation in PostgreSQL.") from exc


URL_INVESTIGATION_SELECT = """SELECT ui.id::text AS id, ui.indicator_id::text AS indicator_id,
    ui.asset_id::text AS asset_id, ui.status, ui.notes, ui.evidence, ui.created_at, ui.updated_at,
    ind.value AS indicator_value, ind.source AS indicator_source, ind.confidence,
    a.name AS asset_name
    FROM url_investigations AS ui
    JOIN indicators AS ind ON ind.id = ui.indicator_id
    LEFT JOIN assets AS a ON a.id = ui.asset_id"""


@app.get("/api/v1/url-investigations")
def list_url_investigations(user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            items = connection.execute(
                URL_INVESTIGATION_SELECT + " WHERE ui.workspace_id = %s ORDER BY CASE WHEN ui.status = 'closed' THEN 1 ELSE 0 END, ui.updated_at DESC",
                (user.workspace_id,),
            ).fetchall()
            case_ids = [item["id"] for item in items]
            events = connection.execute(
                """SELECT id::text AS id, actor, action, target, outcome, details, created_at
                   FROM audit_events WHERE workspace_id = %s AND target = ANY(%s) ORDER BY created_at ASC""",
                (user.workspace_id, case_ids),
            ).fetchall() if case_ids else []
            evidence_rows = connection.execute(
                """SELECT id::text AS id, investigation_id::text AS investigation_id,
                          evidence, assessed_at, recorded_at
                   FROM url_investigation_evidence
                   WHERE investigation_id::text = ANY(%s)
                   ORDER BY assessed_at ASC""",
                (case_ids,),
            ).fetchall() if case_ids else []
        history: dict[str, list[dict[str, Any]]] = {case_id: [] for case_id in case_ids}
        evidence_history: dict[str, list[dict[str, Any]]] = {case_id: [] for case_id in case_ids}
        for event in events:
            history[event["target"]].append(event)
        for snapshot in evidence_rows:
            evidence_history[snapshot["investigation_id"]].append(snapshot)
        for item in items:
            item["history"] = history[item["id"]]
            item["evidenceHistory"] = evidence_history[item["id"]]
        return {"items": items, "count": len(items)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not load URL investigations. Apply database/schema.sql first.") from exc


@app.post("/api/v1/url-investigations", status_code=201)
def create_url_investigation(item: UrlInvestigationCreate, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            indicator = connection.execute(
                "SELECT id, value, source, kind, metadata FROM indicators WHERE id = %s AND workspace_id = %s",
                (item.indicator_id, user.workspace_id),
            ).fetchone()
            if indicator is None:
                raise HTTPException(status_code=404, detail="Saved indicator not found.")
            if indicator["kind"] != "url":
                raise HTTPException(status_code=422, detail="URL investigations can only be created from URL indicators.")
            metadata = indicator["metadata"] or {}
            evidence = metadata.get("urlAssessment")
            if not isinstance(evidence, dict):
                raise HTTPException(status_code=409, detail="This URL indicator has no saved assessment evidence. Analyze and save it first.")
            if item.asset_id and connection.execute("SELECT 1 FROM assets WHERE id = %s AND workspace_id = %s", (item.asset_id, user.workspace_id)).fetchone() is None:
                raise HTTPException(status_code=404, detail="Linked asset not found.")

            inserted = connection.execute(
                """INSERT INTO url_investigations (workspace_id, indicator_id, asset_id, evidence)
                   VALUES (%s, %s, %s, %s) ON CONFLICT (indicator_id) DO NOTHING RETURNING id""",
                (user.workspace_id, item.indicator_id, item.asset_id, Jsonb(evidence)),
            ).fetchone()
            created = inserted is not None
            evidence_added = False
            case_id = inserted["id"] if created else connection.execute(
                "SELECT id FROM url_investigations WHERE indicator_id = %s AND workspace_id = %s", (item.indicator_id, user.workspace_id)
            ).fetchone()["id"]
            if created:
                connection.execute(
                    """INSERT INTO url_investigation_evidence (investigation_id, evidence, assessed_at)
                       VALUES (%s, %s, COALESCE(NULLIF(%s, '')::timestamptz, now()))
                       ON CONFLICT (investigation_id, assessed_at) DO NOTHING""",
                    (case_id, Jsonb(evidence), evidence.get("checkedAt") if isinstance(evidence.get("checkedAt"), str) else ""),
                )
                connection.execute(
                    """INSERT INTO audit_events (workspace_id, actor, action, target, outcome, details)
                       VALUES (%s, %s, %s, %s, %s, %s)""",
                    (user.workspace_id, user.email, "url_investigation_created", str(case_id), "success", Jsonb({
                        "indicatorId": str(item.indicator_id), "indicatorValue": indicator["value"],
                        "assetId": str(item.asset_id) if item.asset_id else None,
                    })),
                )
            else:
                added = connection.execute(
                    """INSERT INTO url_investigation_evidence (investigation_id, evidence, assessed_at)
                       VALUES (%s, %s, COALESCE(NULLIF(%s, '')::timestamptz, now()))
                       ON CONFLICT (investigation_id, assessed_at) DO NOTHING RETURNING id""",
                    (case_id, Jsonb(evidence), evidence.get("checkedAt") if isinstance(evidence.get("checkedAt"), str) else ""),
                ).fetchone()
                evidence_added = added is not None
                if evidence_added:
                    connection.execute(
                        "UPDATE url_investigations SET evidence = %s, updated_at = now() WHERE id = %s",
                        (Jsonb(evidence), case_id),
                    )
                    connection.execute(
                        """INSERT INTO audit_events (workspace_id, actor, action, target, outcome, details)
                           VALUES (%s, %s, %s, %s, %s, %s)""",
                        (user.workspace_id, user.email, "url_investigation_evidence_added", str(case_id), "success", Jsonb({
                            "indicatorId": str(item.indicator_id), "indicatorValue": indicator["value"],
                            "checkedAt": evidence.get("checkedAt"),
                        })),
                    )
            result = connection.execute(URL_INVESTIGATION_SELECT + " WHERE ui.id = %s AND ui.workspace_id = %s", (case_id, user.workspace_id)).fetchone()
            events = connection.execute(
                """SELECT id::text AS id, actor, action, target, outcome, details, created_at
                   FROM audit_events WHERE workspace_id = %s AND target = %s ORDER BY created_at ASC""",
                (user.workspace_id, str(case_id)),
            ).fetchall()
            evidence_history = connection.execute(
                """SELECT id::text AS id, investigation_id::text AS investigation_id,
                          evidence, assessed_at, recorded_at
                   FROM url_investigation_evidence WHERE investigation_id = %s ORDER BY assessed_at ASC""",
                (case_id,),
            ).fetchall()
            connection.commit()
        result["history"] = events
        result["evidenceHistory"] = evidence_history
        return {"created": created, "evidenceAdded": evidence_added, "item": result}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not create the URL investigation in PostgreSQL.") from exc


@app.post("/api/v1/url-investigations/{investigation_id}/evidence", status_code=201)
def add_url_investigation_evidence(investigation_id: UUID, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            case = connection.execute(
                """SELECT ui.indicator_id::text AS indicator_id, ind.value,
                          ind.metadata->'urlAssessment' AS evidence
                   FROM url_investigations AS ui
                   JOIN indicators AS ind ON ind.id = ui.indicator_id
                   WHERE ui.id = %s AND ui.workspace_id = %s AND ind.workspace_id = %s""",
                (investigation_id, user.workspace_id, user.workspace_id),
            ).fetchone()
            if case is None:
                raise HTTPException(status_code=404, detail="URL investigation not found.")
            evidence = case["evidence"]
            if not isinstance(evidence, dict):
                raise HTTPException(status_code=409, detail="This indicator has no saved assessment. Analyze and save it first.")
            checked_at = evidence.get("checkedAt") if isinstance(evidence.get("checkedAt"), str) else ""
            inserted = connection.execute(
                """INSERT INTO url_investigation_evidence (investigation_id, evidence, assessed_at)
                   VALUES (%s, %s, COALESCE(NULLIF(%s, '')::timestamptz, now()))
                   ON CONFLICT (investigation_id, assessed_at) DO NOTHING RETURNING id::text AS id""",
                (investigation_id, Jsonb(evidence), checked_at),
            ).fetchone()
            if inserted is None:
                raise HTTPException(status_code=409, detail="This assessment is already included in the investigation history.")
            connection.execute(
                "UPDATE url_investigations SET evidence = %s, updated_at = now() WHERE id = %s AND workspace_id = %s",
                (Jsonb(evidence), investigation_id, user.workspace_id),
            )
            connection.execute(
                """INSERT INTO audit_events (workspace_id, actor, action, target, outcome, details)
                   VALUES (%s, %s, %s, %s, %s, %s)""",
                (user.workspace_id, user.email, "url_investigation_evidence_added", str(investigation_id), "success", Jsonb({
                    "indicatorId": case["indicator_id"], "indicatorValue": case["value"], "checkedAt": checked_at or None,
                })),
            )
            result = connection.execute(URL_INVESTIGATION_SELECT + " WHERE ui.id = %s AND ui.workspace_id = %s", (investigation_id, user.workspace_id)).fetchone()
            events = connection.execute(
                """SELECT id::text AS id, actor, action, target, outcome, details, created_at
                   FROM audit_events WHERE workspace_id = %s AND target = %s ORDER BY created_at ASC""",
                (user.workspace_id, str(investigation_id)),
            ).fetchall()
            evidence_history = connection.execute(
                """SELECT id::text AS id, investigation_id::text AS investigation_id,
                          evidence, assessed_at, recorded_at
                   FROM url_investigation_evidence WHERE investigation_id = %s ORDER BY assessed_at ASC""",
                (investigation_id,),
            ).fetchall()
            connection.commit()
        result["history"] = events
        result["evidenceHistory"] = evidence_history
        return result
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not add evidence to the URL investigation.") from exc


@app.patch("/api/v1/url-investigations/{investigation_id}")
def update_url_investigation(investigation_id: UUID, item: UrlInvestigationUpdate, user: AuthContext = Depends(require_analyst)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            existing = connection.execute(
                "SELECT status, notes FROM url_investigations WHERE id = %s AND workspace_id = %s", (investigation_id, user.workspace_id)
            ).fetchone()
            if existing is None:
                raise HTTPException(status_code=404, detail="URL investigation not found.")
            if existing["status"] != item.status or existing["notes"] != item.notes:
                connection.execute(
                    "UPDATE url_investigations SET status = %s, notes = %s, updated_at = now() WHERE id = %s AND workspace_id = %s",
                    (item.status, item.notes, investigation_id, user.workspace_id),
                )
                connection.execute(
                    """INSERT INTO audit_events (workspace_id, actor, action, target, outcome, details)
                       VALUES (%s, %s, %s, %s, %s, %s)""",
                    (user.workspace_id, user.email, "url_investigation_updated", str(investigation_id), "success", Jsonb({
                        "fromStatus": existing["status"], "toStatus": item.status,
                        "notesChanged": existing["notes"] != item.notes,
                    })),
                )
            result = connection.execute(URL_INVESTIGATION_SELECT + " WHERE ui.id = %s AND ui.workspace_id = %s", (investigation_id, user.workspace_id)).fetchone()
            events = connection.execute(
                """SELECT id::text AS id, actor, action, target, outcome, details, created_at
                   FROM audit_events WHERE workspace_id = %s AND target = %s ORDER BY created_at ASC""",
                (user.workspace_id, str(investigation_id)),
            ).fetchall()
            evidence_history = connection.execute(
                """SELECT id::text AS id, investigation_id::text AS investigation_id,
                          evidence, assessed_at, recorded_at
                   FROM url_investigation_evidence WHERE investigation_id = %s ORDER BY assessed_at ASC""",
                (investigation_id,),
            ).fetchall()
            connection.commit()
        result["history"] = events
        result["evidenceHistory"] = evidence_history
        return result
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not update the URL investigation in PostgreSQL.") from exc


def fetch_cisa_kev_records() -> tuple[str, str, list[dict[str, Any]]]:
    request = UrlRequest(
        CISA_KEV_JSON_URL,
        headers={"Accept": "application/json", "User-Agent": "SentinelIntel/0.1"},
    )
    try:
        with urlopen(request, timeout=20) as response:
            raw = response.read(MAX_CISA_FEED_BYTES + 1)
    except (URLError, TimeoutError, OSError) as exc:
        raise HTTPException(status_code=502, detail="Could not retrieve the CISA KEV catalog. Try again later.") from exc

    if len(raw) > MAX_CISA_FEED_BYTES:
        raise HTTPException(status_code=502, detail="The CISA KEV catalog exceeded the allowed response size.")
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=502, detail="CISA returned invalid JSON; no records were imported.") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise HTTPException(status_code=502, detail="CISA returned an unexpected catalog format; no records were imported.")

    catalog_version = payload.get("catalogVersion")
    date_released = payload.get("dateReleased")
    records = payload["vulnerabilities"]
    if not isinstance(catalog_version, str) or not isinstance(date_released, str) or len(records) > 5000:
        raise HTTPException(status_code=502, detail="CISA catalog metadata is invalid; no records were imported.")
    if payload.get("count") != len(records):
        raise HTTPException(status_code=502, detail="CISA catalog count did not match its records; no records were imported.")

    validated: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, dict):
            raise HTTPException(status_code=502, detail="CISA catalog contains an invalid record; no records were imported.")
        cve_id = record.get("cveID")
        if not isinstance(cve_id, str) or not CVE_ID_PATTERN.fullmatch(cve_id):
            raise HTTPException(status_code=502, detail="CISA catalog contains an invalid CVE ID; no records were imported.")

        def field(name: str, default: str, max_length: int = 4000) -> str:
            value = record.get(name)
            return value[:max_length] if isinstance(value, str) else default

        cwes = record.get("cwes")
        validated.append({
            "cve_id": cve_id,
            "vendor": field("vendorProject", "Unknown vendor", 300),
            "product": field("product", "Unknown product", 500),
            "title": field("vulnerabilityName", cve_id, 500),
            "description": field("shortDescription", "No description provided by CISA.", 4000),
            "date_added": field("dateAdded", "", 30),
            "due_date": field("dueDate", "", 30),
            "required_action": field("requiredAction", "Review CISA guidance.", 2000),
            "ransomware_use": field("knownRansomwareCampaignUse", "Unknown", 40),
            "notes": field("notes", "", 2000),
            "cwes": [item[:40] for item in cwes[:20] if isinstance(item, str)] if isinstance(cwes, list) else [],
            "catalog_version": catalog_version[:80],
            "date_released": date_released[:80],
        })
    return catalog_version, date_released, validated


@app.post("/api/v1/feeds/cisa-kev/sync")
def sync_cisa_kev(user: AuthContext = Depends(require_analyst)):
    catalog_version, date_released, records = fetch_cisa_kev_records()
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5) as connection:
            for record in records:
                metadata = {
                    "vendorProject": record["vendor"],
                    "product": record["product"],
                    "dateAdded": record["date_added"],
                    "dueDate": record["due_date"],
                    "requiredAction": record["required_action"],
                    "knownRansomwareCampaignUse": record["ransomware_use"],
                    "notes": record["notes"],
                    "cwes": record["cwes"],
                    "catalogVersion": record["catalog_version"],
                    "dateReleased": record["date_released"],
                    "triagePriority": "high",
                    "priorityBasis": "Listed in CISA KEV; this catalog does not provide a CVSS severity score.",
                }
                connection.execute(
                    """INSERT INTO findings (title, description, severity, source, external_id, reference_urls, metadata)
                       VALUES (%s, %s, 'high', 'CISA KEV', %s, %s, %s)
                       ON CONFLICT (source, external_id) DO UPDATE SET
                         title = EXCLUDED.title,
                         description = EXCLUDED.description,
                         severity = EXCLUDED.severity,
                         observed_at = now(),
                         reference_urls = EXCLUDED.reference_urls,
                         metadata = EXCLUDED.metadata""",
                    (
                        record["title"], record["description"], record["cve_id"],
                        Jsonb([CISA_KEV_CATALOG_URL, f"https://nvd.nist.gov/vuln/detail/{record['cve_id']}"]),
                        Jsonb(metadata),
                    ),
                )
            details = {"catalogVersion": catalog_version, "dateReleased": date_released, "recordsUpserted": len(records)}
            connection.execute(
                "INSERT INTO audit_events (actor, action, target, outcome, details) VALUES (%s, %s, %s, %s, %s)",
                (user.email, "feed_sync", "CISA KEV", "success", Jsonb(details)),
            )
            connection.commit()
        return {"source": "CISA KEV", "catalogVersion": catalog_version, "dateReleased": date_released, "recordsUpserted": len(records)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not store the CISA KEV catalog in PostgreSQL.") from exc


@app.get("/api/v1/feeds/status")
def feed_status(user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            row = connection.execute(
                """SELECT created_at, details FROM audit_events
                   WHERE action = 'feed_sync' AND target = 'CISA KEV' AND outcome = 'success'
                   ORDER BY created_at DESC LIMIT 1"""
            ).fetchone()
        if row is None:
            return {"source": "CISA KEV", "lastSyncedAt": None, "details": None}
        return {"source": "CISA KEV", "lastSyncedAt": row["created_at"], "details": row["details"]}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not read feed sync status from PostgreSQL.") from exc


@app.get("/api/v1/findings")
def list_findings(limit: int = Query(default=2000, ge=1, le=2500), user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            rows = connection.execute(
                """SELECT id, title, description, severity, source, external_id, observed_at, reference_urls, metadata
                   FROM findings WHERE source = 'CISA KEV'
                   ORDER BY metadata->>'dateAdded' DESC, external_id ASC LIMIT %s""",
                (limit,),
            ).fetchall()
        return {"items": rows, "count": len(rows)}
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not read CISA KEV findings from PostgreSQL.") from exc


@app.get("/api/v1/overview")
def overview_data(user: AuthContext = Depends(require_user)):
    try:
        with psycopg.connect(settings.database_url, connect_timeout=5, row_factory=dict_row) as connection:
            stats = connection.execute(
                """SELECT
                     (SELECT count(*) FROM indicators WHERE workspace_id = %s) AS indicators,
                     (SELECT count(*) FROM findings WHERE source = 'CISA KEV') AS kev_findings,
                     (SELECT count(*) FROM findings WHERE source = 'CISA KEV'
                       AND metadata->>'dueDate' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
                       AND metadata->>'dueDate' >= CURRENT_DATE::text
                       AND metadata->>'dueDate' <= (CURRENT_DATE + 30)::text) AS due_within_30_days,
                     (SELECT count(*) FROM findings WHERE source = 'CISA KEV'
                       AND metadata->>'dueDate' ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
                       AND metadata->>'dueDate' < CURRENT_DATE::text) AS overdue,
                     (SELECT count(*) FROM findings WHERE source = 'CISA KEV'
                       AND metadata->>'knownRansomwareCampaignUse' = 'Known') AS known_ransomware_use""",
                (user.workspace_id,),
            ).fetchone()
            recent_findings = connection.execute(
                """SELECT id, title, description, severity, source, external_id, observed_at, reference_urls, metadata
                   FROM findings WHERE source = 'CISA KEV'
                   ORDER BY metadata->>'dateAdded' DESC, external_id ASC LIMIT 6"""
            ).fetchall()
            last_sync = connection.execute(
                """SELECT created_at, details FROM audit_events
                   WHERE action = 'feed_sync' AND target = 'CISA KEV' AND outcome = 'success'
                   ORDER BY created_at DESC LIMIT 1"""
            ).fetchone()
        return {
            "stats": stats,
            "lastSyncedAt": last_sync["created_at"] if last_sync else None,
            "lastSyncDetails": last_sync["details"] if last_sync else None,
            "priorityFindings": recent_findings,
        }
    except psycopg.Error as exc:
        raise HTTPException(status_code=503, detail="Could not load overview data from PostgreSQL.") from exc

