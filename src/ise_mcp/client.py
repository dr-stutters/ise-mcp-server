"""The ISE "app": one ApiClient per REST surface (OpenAPI, ERS, MnT), sharing a rate limiter.

OpenAPI  https://<ise>/api/v1/...            JSON, Basic auth
ERS      https://<ise>:<ers_port>/ers/config/... JSON (Accept/Content-Type required), Basic auth,
         page/size paging (size <= 100), optional CSRF token for writes
MnT      https://<ise>/admin/API/mnt/...      XML, Basic auth, read-only + CoA
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import random
import re
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import httpx

from ise_mcp._core import AuthError, InvalidRequest, NotFound, UpstreamError, ValidationFailed, metrics
from ise_mcp._core.http import ApiClient, BasicAuth, PageNumber, RateLimiter, default_error_detail
from ise_mcp.config import Settings
from ise_mcp.xmlutil import mnt_error_detail, parse_xml

log = logging.getLogger(__name__)

ERS_JSON = {"Accept": "application/json", "Content-Type": "application/json"}
SURFACES = ("openapi", "ers", "mnt")
# ERS resources with GET .../name/{name} but no name filter: look them up directly.
ERS_NAME_PATH = {"authorizationprofile", "allowedprotocols"}  # no name filter on 3.5 (400)
SAFE_MNT_PATH = re.compile(r"^[A-Za-z0-9_\-/.:@%+]+$")
SAFE_RESOURCE = re.compile(r"^[a-z]+$")
SPONSOR_AUTH_HINT = (
    "ISE refused the sponsor account for the guest API: check the password, that the user (internal or "
    "AD, through the sponsor portal's identity source sequence) is a member of a sponsor group, and that "
    "the group has 'Access Cisco ISE guest accounts using the programmatic interface (Guest REST API)' "
    "(Work Centers > Guest Access > Portals & Components > Sponsor Groups)."
)

# ISE's policy API intermittently returns HTTP 500 with a Hibernate/JDBC message under concurrency
# ("could not prepare statement", "two open Sessions", JDBC/transaction errors). The request never ran,
# so retrying a read or an idempotent write is safe. Core only retries 502/503/504, so ISE adds this.
ISE_DB_TRANSIENT = re.compile(
    r"could not prepare statement|two open Sessions|could not (execute|extract|open)|"
    r"JDBCException|CannotCreateTransaction|TransactionException|HibernateException|"
    r"deadlock|Lock wait timeout|database is (locked|not available)|ORA-\d|Connection is not available|"
    r"SQLException|NSFEntityRetrievalException",
    re.I,
)
# ISE 3.5's policy and TrustSec API also answers a GET with a bare HTTP 500 "Bad Request. Please see
# logs for more details." under the same contention (#176): a plain rerun of the read succeeds. Only a
# 500 carrying exactly this text counts; a 400 with it is a real bad request.
ISE_GENERIC_500 = re.compile(r"Bad Request\. Please see logs for more details", re.I)
POST_DB_HINT = (
    " ISE hit a transient database error before the change ran: nothing was created or changed, "
    "a rerun is safe."
)
# Methods safe to replay on a transient DB 500: reads and ISE's full-object idempotent writes. POST
# (create) is excluded so a retry can't make a duplicate; the exception is ISE's pre-create resource
# search failing with SQLException (#196), which happens before any insert.
RETRYABLE_DB_METHODS = frozenset({"GET", "PUT", "DELETE"})
# ISE 3.5's first create right after a delete can answer HTTP 400 with this pre-create search failure
# ("Failed to search the Resources" + SQLException). Only that combination is retried once on POST.
ISE_PRESEARCH_FAILURE = re.compile(r"Failed to search the Resources", re.I)
ISE_SQL_EXCEPTION = re.compile(r"SQLException", re.I)


def _db_backoff(attempt: int) -> float:
    base: float = min(4.0, 0.5 * 2**attempt)
    jitter: float = random.random() * 0.25  # noqa: S311 - jitter, not crypto
    return base + jitter


def is_db_transient(e: UpstreamError) -> bool:
    """ISE's transient database/contention error: Hibernate/JDBC/SQL wording on any status, or the
    generic 3.5 'Bad Request. Please see logs' text on an HTTP 500."""
    text = str(e)
    return bool(ISE_DB_TRANSIENT.search(text)) or (
        e.status_code == 500 and bool(ISE_GENERIC_500.search(text))
    )


def is_pre_create_search_failure(e: UpstreamError) -> bool:
    """ISE's pre-create resource search failed with SQLException: HTTP 400 carrying both
    'Failed to search the Resources' and SQLException. The insert never ran, so one retry is safe."""
    text = str(e)
    return (
        e.status_code == 400
        and bool(ISE_PRESEARCH_FAILURE.search(text))
        and bool(ISE_SQL_EXCEPTION.search(text))
    )


class IseApiClient(ApiClient):
    """An ApiClient that also retries ISE's transient policy-API 500 (Hibernate/JDBC/SQL, or 3.5's
    generic 'Bad Request. Please see logs') on reads and idempotent writes, with backoff. A POST is
    not replayed, except one retry when ISE's pre-create resource search fails with SQLException
    (#196); its other DB-worded errors say a rerun is safe when nothing was created. Everything else
    is the core client's behaviour."""

    db_retries: int = 3

    async def request(self, method: str, path: str, **kw: Any) -> Any:
        upper = method.upper()
        retryable = upper in RETRYABLE_DB_METHODS
        post_retry_available = upper == "POST"
        attempt = 0
        while True:
            attempt += 1
            try:
                return await super().request(method, path, **kw)
            except UpstreamError as e:
                transient = is_db_transient(e)
                if retryable and transient and attempt < self.db_retries:
                    log.warning(
                        "ISE transient DB error on %s %s; retry %d/%d",
                        method,
                        path,
                        attempt,
                        self.db_retries - 1,
                    )
                    metrics.record_retry(self.product, "ise_db")
                    await asyncio.sleep(_db_backoff(attempt))
                    continue
                if post_retry_available and transient and is_pre_create_search_failure(e):
                    post_retry_available = False
                    log.warning("ISE pre-create resource search failed on %s %s; retry 1/1", method, path)
                    metrics.record_retry(self.product, "ise_db")
                    await asyncio.sleep(_db_backoff(1))
                    continue
                if (
                    not retryable
                    and ISE_DB_TRANSIENT.search(str(e))
                    and POST_DB_HINT not in str(e)
                ):
                    e.args = (f"{e}{POST_DB_HINT}", *e.args[1:])
                raise


def ers_error_detail(body: Any) -> str | None:
    """ERS errors look like {"ERSResponse": {"messages": [{"title": "..."}]}}."""
    if isinstance(body, dict) and isinstance(body.get("ERSResponse"), dict):
        msgs = body["ERSResponse"].get("messages") or []
        titles = [str(m.get("title")) for m in msgs if isinstance(m, dict) and m.get("title")]
        if titles:
            return " | ".join(titles)[:500]
    return default_error_detail(body)


def openapi_error_detail(body: Any) -> str | None:
    """OpenAPI errors: {"message": ...} or {"response": {"message": ...}} or a list of messages."""
    return default_error_detail(body)


def with_port(url: str, port: int) -> str:
    """`url` with its port replaced (443 on https leaves the URL as is)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    default = 443 if parts.scheme == "https" else 80
    netloc = host if port == default else f"{host}:{port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def unwrap(data: Any) -> Any:
    """ERS wraps single objects in their type name ({"NetworkDevice": {...}}); drop that layer."""
    if isinstance(data, dict) and len(data) == 1:
        (value,) = data.values()
        if isinstance(value, dict):
            return value
    return data


class IseApp:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.settings = settings
        user, password = settings.require_credentials("ISE_")
        self.username = user
        limiter = RateLimiter(settings.rate_limit, settings.max_concurrency or 5)
        common: dict[str, Any] = {
            "product": "ISE",
            "env_prefix": "ISE_",
            "auth": BasicAuth(user, password),
            "verify": settings.verify,
            "timeout": settings.timeout,
            "retries": settings.retries,
            "limiter": limiter,
            "transport": transport,
        }
        self.openapi = IseApiClient(settings.url, error_detail=openapi_error_detail, **common)
        self.ers_url = with_port(settings.url, settings.ers_port)
        self.ers = IseApiClient(self.ers_url, headers=ERS_JSON, error_detail=ers_error_detail, **common)
        self.mnt = ApiClient(
            settings.url, headers={"Accept": "application/xml"}, error_detail=mnt_error_detail, **common
        )
        self.ers_pager = PageNumber(items="SearchResult.resources", total="SearchResult.total", max_size=100)
        # Guest accounts (ERS guestuser) are managed as a sponsor, not as the ERS admin (I31).
        self.sponsor_username = settings.sponsor_username or None
        self.sponsor: IseApiClient | None = None
        if self.sponsor_username and settings.sponsor_password:
            sponsor_auth = BasicAuth(self.sponsor_username, settings.sponsor_password.get_secret_value())
            self.sponsor = IseApiClient(
                self.ers_url,
                headers=ERS_JSON,
                error_detail=ers_error_detail,
                **{**common, "auth": sponsor_auth},
            )
        self._csrf: str | None = None
        self._sponsor_csrf: str | None = None
        self._failure_reasons: dict[str, dict[str, Any]] | None = None
        self._version: str | None = None

    async def aclose(self) -> None:
        clients = [self.openapi, self.ers, self.mnt] + ([self.sponsor] if self.sponsor else [])
        await asyncio.gather(*(c.aclose() for c in clients))

    # --- ERS ---------------------------------------------------------------------------------

    async def ers_request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
        expect: Any = "json",
        timeout: float | None = None,  # noqa: ASYNC109 - per-request HTTP timeout
    ) -> Any:
        """An ERS call that transparently handles CSRF protection: when ISE answers a write with 403
        and mentions CSRF, fetch a token (X-CSRF-Token: fetch) and retry once. `timeout` overrides the
        HTTP timeout for slow writes (e.g. SXP objects take 30-60 s on ISE 3.5)."""
        out = await self._csrf_call(
            self.ers, "_csrf", method, path, params=params, json=json, expect=expect, timeout=timeout
        )
        if method.upper() != "GET":
            # Any ERS write can rename or remove objects that the cached name->id maps hold.
            self.__dict__.pop("_name_maps", None)
        return out

    def require_sponsor(self) -> IseApiClient:
        if self.sponsor is None:
            raise AuthError(
                "Guest accounts are managed as a sponsor, not as the ERS admin: set ISE_SPONSOR_USERNAME "
                "and ISE_SPONSOR_PASSWORD to a user in a sponsor group with 'Access Cisco ISE guest "
                "accounts using the programmatic interface' (see docs/deploying.md, Guest sponsor)."
            )
        return self.sponsor

    async def sponsor_request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
        expect: Any = "json",
        timeout: float | None = None,  # noqa: ASYNC109 - per-request HTTP timeout
        retry: bool | None = None,
    ) -> Any:
        """An ERS call (guestuser) made with the sponsor account, CSRF handled like ers_request.
        `timeout` overrides the HTTP timeout (a guest notification waits on ISE's SMTP connect);
        `retry=False` stops core retrying a PUT that timed out (it may have sent the email)."""
        client = self.require_sponsor()
        try:
            return await self._csrf_call(
                client,
                "_sponsor_csrf",
                method,
                path,
                params=params,
                json=json,
                expect=expect,
                timeout=timeout,
                retry=retry,
            )
        except AuthError as e:
            raise self.sponsor_refused(e) from None

    def sponsor_refused(self, e: AuthError) -> AuthError:
        """Core's 401 text names ISE_USERNAME/PASSWORD; a sponsor call needs the sponsor's hint."""
        return AuthError(
            f"ISE refused sponsor {self.sponsor_username!r} (HTTP {e.status_code}). {SPONSOR_AUTH_HINT}",
            e.status_code,
        )

    async def _csrf_call(
        self,
        client: ApiClient,
        token_attr: str,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None,
        json: Any,
        expect: Any,
        timeout: float | None,  # noqa: ASYNC109 - per-request HTTP timeout
        retry: bool | None = None,
    ) -> Any:
        token = getattr(self, token_attr)
        headers = {"X-CSRF-Token": token} if token and method.upper() != "GET" else None
        try:
            return await client.request(
                method,
                path,
                params=params,
                json=json,
                headers=headers,
                expect=expect,
                timeout=timeout,
                retry=retry,
            )
        except AuthError as e:
            if method.upper() == "GET" or "csrf" not in str(e).lower():
                raise
            await self._fetch_csrf(client, token_attr)
            return await client.request(
                method,
                path,
                params=params,
                json=json,
                headers={"X-CSRF-Token": getattr(self, token_attr) or ""},
                expect=expect,
                timeout=timeout,
                retry=retry,
            )

    async def _fetch_csrf(self, client: ApiClient | None = None, token_attr: str = "_csrf") -> None:
        resource = "guestuser" if token_attr == "_sponsor_csrf" else "networkdevice"
        resp = await (client or self.ers).request(
            "GET",
            f"/ers/config/{resource}/versioninfo",
            headers={"X-CSRF-Token": "fetch"},
            expect="response",
        )
        token = resp.headers.get("X-CSRF-Token")
        if not token:
            raise AuthError(
                "ISE refused the ERS write with a CSRF error and did not issue a CSRF token. Check the "
                "ERS settings (Administration > Settings > API Settings)."
            )
        setattr(self, token_attr, token)

    @staticmethod
    def _res(resource: str) -> str:
        if not SAFE_RESOURCE.match(resource):
            raise InvalidRequest(f"Invalid ERS resource {resource!r}")
        return resource

    async def ers_get(self, resource: str, obj_id: str) -> dict[str, Any]:
        self._res(resource)
        data = await self.ers_request("GET", f"/ers/config/{resource}/{quote(obj_id, safe='')}")
        out: dict[str, Any] = unwrap(data)
        return out

    async def ers_find(self, resource: str, name: str) -> dict[str, Any] | None:
        """Exact-name lookup ({"id", "name", ...}); None if not found. Uses the ERS name filter, or for
        resources that don't support it (e.g. authorizationprofile) a scan of the collection."""
        path = f"/ers/config/{self._res(resource)}"
        if resource in ERS_NAME_PATH:
            # No name filter on these, and listing them is slow (authz profiles: ~3.5 s for 100 on 3.5).
            try:
                obj = unwrap(await self.ers_request("GET", f"{path}/name/{quote(name, safe='')}"))
            except NotFound:
                obj = None  # fall through: the scan below also matches a name differing only in case
            if isinstance(obj, dict) and obj.get("id"):
                return obj
        try:
            page = await self.ers_pager.fetch_page(self.ers, path, {"filter": f"name.EQ.{name}"}, limit=5)
            items = page.items
        except ValidationFailed as e:
            if "filter" not in str(e).lower():
                raise
            items = (await self.ers_pager.fetch_page(self.ers, path, limit=5000)).items
        for r in items:
            if isinstance(r, dict) and r.get("name") == name:
                return r
        lowered = [r for r in items if isinstance(r, dict) and str(r.get("name", "")).lower() == name.lower()]
        return lowered[0] if len(lowered) == 1 else None

    async def ers_create(
        self,
        resource: str,
        body: dict[str, Any],
        *,
        timeout: float | None = None,  # noqa: ASYNC109 - per-request HTTP timeout
    ) -> dict[str, Any]:
        """POST and return {"id": ..., "location": ...} from the Location header."""
        resp: httpx.Response = await self.ers_request(
            "POST", f"/ers/config/{self._res(resource)}", json=body, expect="response", timeout=timeout
        )
        loc = resp.headers.get("Location", "")
        out: dict[str, Any] = {"id": loc.rstrip("/").rsplit("/", 1)[-1] if loc else None}
        if resp.content:
            with contextlib.suppress(ValueError):
                out["response"] = resp.json()
        return out

    # --- MnT ---------------------------------------------------------------------------------

    async def mnt_get(self, path: str, *, missing_ok: bool = True) -> Any:
        """GET an MnT resource and parse the XML. MnT reports "no session for X" as HTTP 500 with
        cpm-code 34110; that becomes None when `missing_ok`."""
        resp = await self._mnt_raw(path)
        text = resp.text
        if resp.status_code >= 400:
            if missing_ok and resp.status_code == 500 and "34110" in text:
                return None
            if resp.status_code == 404:
                raise NotFound(f"MnT has no resource at {path}", 404)
            raise self.mnt.error_from_response(resp)
        if not text.strip():
            return None
        try:
            _, data = parse_xml(text)
        except ValueError as e:
            raise UpstreamError(f"ISE MnT returned unparseable XML for {path}: {e}") from e
        return data

    async def mnt_delete(self, path: str) -> Any:
        """DELETE an MnT resource (Session/Delete/...) and parse any XML reply. Not retried: a delete
        that timed out may still have happened, so the caller re-reads instead."""
        resp = await self._mnt_raw(path, method="DELETE")
        text = resp.text
        if resp.status_code >= 400:
            if resp.status_code == 404:
                raise NotFound(f"MnT has no resource at {path}", 404)
            raise self.mnt.error_from_response(resp)
        if not text.strip():
            return None
        try:
            _, data = parse_xml(text)
        except ValueError:
            return text.strip()[:500]
        return data

    async def _mnt_raw(self, path: str, *, method: str = "GET") -> httpx.Response:
        """Authenticated request that returns the response even for 4xx/5xx (MnT error bodies are XML)."""
        if not SAFE_MNT_PATH.match(path) or ".." in path:
            raise InvalidRequest(f"Invalid MnT path {path!r}")
        return await self.mnt.request(  # type: ignore[no-any-return]
            method,
            "/admin/API/mnt/" + path.lstrip("/"),
            expect="response",
            ok_status=range(400, 600),
            retry=False if method != "GET" else None,
        )

    async def failure_reasons(self) -> dict[str, dict[str, Any]]:
        """All MnT failure reasons keyed by numeric code (cached for the server's lifetime)."""
        if self._failure_reasons is None:
            data = await self.mnt_get("FailureReasons", missing_ok=False)
            reasons: dict[str, dict[str, Any]] = {}
            items = data.get("failureReason") if isinstance(data, dict) else None
            for r in items if isinstance(items, list) else [items] if items else []:
                if not isinstance(r, dict):
                    continue
                code_text = str(r.get("code") or "")
                code = str(r.get("id") or code_text.split(" ", 1)[0])
                reasons[code] = {
                    "code": code,
                    "reason": code_text.split(" ", 1)[1] if " " in code_text else code_text,
                    "cause": r.get("cause"),
                    "resolution": r.get("resolution"),
                }
            self._failure_reasons = reasons
        return self._failure_reasons

    # --- status ------------------------------------------------------------------------------

    async def _probe(self, name: str) -> dict[str, Any]:
        timeout = self.settings.probe_timeout
        try:
            if name == "openapi":
                data = await self.openapi.request(
                    "GET", "/api/v1/deployment/node", timeout=timeout, retry=False
                )
                nodes = data.get("response", []) if isinstance(data, dict) else []
                return {
                    "ok": True,
                    "nodes": [
                        {
                            "hostname": n.get("hostname"),
                            "roles": n.get("roles"),
                            "services": n.get("services"),
                            "status": n.get("nodeStatus"),
                        }
                        for n in nodes
                        if isinstance(n, dict)
                    ],
                }
            if name == "ers":
                data = await self.ers.request(
                    "GET", "/ers/config/op/systemconfig/iseversion", timeout=timeout, retry=False
                )
                values = {
                    str(v.get("name")): v.get("value")
                    for v in (data.get("OperationResult", {}).get("resultValue") or [])
                    if isinstance(v, dict)
                }
                return {
                    "ok": True,
                    "url": self.ers_url,
                    "version": values.get("version"),
                    "patches": values.get("patch information"),
                }
            resp = await self.mnt.request(
                "GET", "/admin/API/mnt/Version", timeout=timeout, retry=False, expect="text"
            )
            _, info = parse_xml(resp)
            return {
                "ok": True,
                "version": info.get("version") if isinstance(info, dict) else None,
                "node_type": info.get("type_of_node") if isinstance(info, dict) else None,
            }
        except (UpstreamError, ValueError, AttributeError, TypeError) as e:
            out: dict[str, Any] = {"ok": False, "error": str(e)[:300]}
            if name == "ers":
                out["url"] = self.ers_url
                out["hint"] = (
                    "ERS tools (NADs, internal users, groups, SGTs, authz profiles, dACLs, ANC) won't work. "
                    "Enable ERS (Administration > System > Settings > API Settings) and check ISE_ERS_PORT "
                    "(443 on ISE 3.1+, 9060 on older releases or when 443 is not enabled for ERS)."
                )
            return out

    def deployment_summary(self, nodes: list[dict[str, Any]]) -> dict[str, Any]:
        """Classify a deployment's personas and the surface each node serves (I19): which node is the
        PAN (OpenAPI/ERS target), the primary/secondary Monitoring nodes (MnT, with failover), and the
        PSNs (Session) that CoA is routed to. Works for a standalone node too (it holds every persona)."""

        def roles_of(n: dict[str, Any]) -> list[str]:
            return [str(r) for r in n.get("roles") or []]

        def by_role(substr: str) -> str | None:
            return next(
                (str(n.get("hostname")) for n in nodes if any(substr in r for r in roles_of(n))), None
            )

        standalone = any("Standalone" in r for n in nodes for r in roles_of(n))
        pan = by_role("PrimaryAdmin") or (str(nodes[0].get("hostname")) if standalone and nodes else None)
        mnt_primary = by_role("PrimaryMonitoring")
        mnt_secondary = by_role("SecondaryMonitoring")
        psns = [str(n.get("hostname")) for n in nodes if "Session" in (n.get("services") or [])]
        notes = [
            "OpenAPI and ERS target the node at ISE_URL; point it at the Primary Admin node (PAN). A "
            "node that serves ERS only on 9060, or a second deployment, is reached as a separate core "
            "instance (ISE_INSTANCES; see core docs/PRODUCTION.md).",
            "CoA/ANC are routed to the PSN that owns each session (its acs_server) through MnT.",
        ]
        if not standalone and len(nodes) > 1 and not mnt_secondary:
            notes.append("No secondary Monitoring node: MnT queries and CoA have no failover.")
        unreachable = [
            str(n.get("hostname"))
            for n in nodes
            if str(n.get("status") or "").lower() not in ("connected", "")
        ]
        return {
            "mode": "standalone" if standalone else "distributed",
            "node_count": len(nodes),
            "config_node_pan": pan,
            "monitoring": {"primary": mnt_primary, "secondary": mnt_secondary},
            "psns": psns,
            "ers_port": self.settings.ers_port,
            "unreachable_nodes": unreachable or None,
            "notes": notes,
        }

    async def status(self) -> dict[str, Any]:
        results = await asyncio.gather(*(self._probe(s) for s in SURFACES))
        surfaces = dict(zip(SURFACES, results, strict=True))
        if not any(r["ok"] for r in results):
            first = next(iter(r["error"] for r in results))
            raise UpstreamError(f"No ISE API surface answered. {first}")
        version = surfaces["ers"].get("version") or surfaces["mnt"].get("version")
        if version:
            self._version = str(version)
        out: dict[str, Any] = {
            "version": version,
            "api_user": self.username,
        }
        if surfaces["ers"].get("patches"):
            out["patches"] = surfaces["ers"]["patches"]
        if surfaces["openapi"].get("nodes"):
            nodes = surfaces["openapi"].pop("nodes")
            out["nodes"] = nodes
            out["deployment"] = self.deployment_summary(nodes)
        out["surfaces"] = surfaces
        out["guest_sponsor"] = await self.sponsor_status()
        out["backup_key"] = self.backup_key_status()
        down = [s for s, r in surfaces.items() if not r["ok"]]
        if down:
            out["warning"] = f"Surface(s) not answering: {', '.join(down)}; tools using them will fail."
        return out

    def backup_key_status(self) -> dict[str, Any]:
        """Whether ise_create_backup's key is set and meets ISE's rules (length and broken rules only)."""
        from ise_mcp.tools.backup import backup_key_status  # here: the tools import this module

        key = self.settings.backup_encryption_key
        return backup_key_status(key.get_secret_value() if key is not None else None)

    async def sponsor_status(self) -> dict[str, Any]:
        """Whether the guest-account tools can run: the sponsor account (password never shown) and
        whether ERS accepts it for guestuser."""
        if self.sponsor is None:
            return {
                "configured": False,
                "detail": "Guest-account tools need ISE_SPONSOR_USERNAME / ISE_SPONSOR_PASSWORD "
                "(guest types, sponsor groups and portals work without them)",
            }
        out: dict[str, Any] = {
            "configured": True,
            "username": self.sponsor_username,
            "password_set": True,
            "portal": self.settings.sponsor_portal or "auto (the only sponsor portal)",
        }
        try:
            await self.sponsor.request(
                "GET",
                "/ers/config/guestuser",
                params={"size": 1},
                timeout=self.settings.probe_timeout,
                retry=False,
            )
            out["ok"] = True
        except UpstreamError as e:
            out["ok"] = False
            out["error"] = str(e)[:300]
            if isinstance(e, AuthError):
                out["hint"] = SPONSOR_AUTH_HINT
        return out

    async def version(self) -> str:
        if self._version is None:
            try:
                data = await self.mnt_get("Version", missing_ok=False)
                if not isinstance(data, dict) or not data.get("version"):
                    return "unknown"
                self._version = str(data["version"])
            except UpstreamError:
                return "unknown"
        return self._version
