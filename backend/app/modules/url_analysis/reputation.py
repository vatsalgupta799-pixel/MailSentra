"""URL & Domain Reputation Architecture (Module 8).

Strictly separates static URL heuristics from threat-intelligence reputation lookups.
Preserves OfflineReputationProvider and UNKNOWN semantics while providing an
SSRF-safe, circuit-broken, asynchronous feed-synchronization architecture for
optional external providers (OpenPhish, URLhaus, PhishTank, Spamhaus DBL, SURBL, Tranco).
External feeds are disabled by default until explicitly configured.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import socket
import threading
import time
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse
from app.modules.identity.domain_utils import is_subdomain_of, normalize_domain


APPROVED_FEED_HOSTS: Set[str] = {
    "openphish.com",
    "raw.githubusercontent.com",
    "urlhaus-api.abuse.ch",
    "urlhaus.abuse.ch",
    "data.phishtank.com",
    "tranco-list.eu",
    "dbl.spamhaus.org",
    "surbl.org",
}


@dataclass(frozen=True)
class DomainReputationVerdict:
    domain: str
    status: str  # "KNOWN_MALICIOUS", "KNOWN_BENIGN", or "UNKNOWN"
    source: str
    detail: str
    observed_at: Optional[str] = None


@dataclass(frozen=True)
class ThreatIntelFeedConfig:
    provider_name: str
    feed_url: str
    enabled: bool = False
    requires_commercial_license: bool = False
    timeout_seconds: float = 10.0
    max_response_bytes: int = 10 * 1024 * 1024  # 10MB
    ttl_seconds: int = 3600


@dataclass
class ProviderHealth:
    provider_name: str
    enabled: bool
    status: str = "DISABLED"  # "DISABLED", "HEALTHY", "DEGRADED", "CIRCUIT_OPEN"
    last_sync_utc: Optional[str] = None
    last_error: Optional[str] = None
    consecutive_failures: int = 0
    cached_entries: int = 0


class CircuitBreaker:
    """Thread-safe failure-threshold circuit breaker for external threat-intel feeds."""

    def __init__(self, failure_threshold: int = 3, recovery_seconds: int = 300):
        self.failure_threshold = failure_threshold
        self.recovery_seconds = recovery_seconds
        self._lock = threading.Lock()
        self._failures = 0
        self._opened_at: Optional[float] = None

    def allow_request(self) -> bool:
        with self._lock:
            if self._opened_at is None:
                return True
            if (time.monotonic() - self._opened_at) >= self.recovery_seconds:
                return True  # Half-open probe allowed
            return False

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._opened_at = None

    def record_failure(self) -> None:
        with self._lock:
            self._failures += 1
            if self._failures >= self.failure_threshold and self._opened_at is None:
                self._opened_at = time.monotonic()

    @property
    def is_open(self) -> bool:
        with self._lock:
            return self._opened_at is not None and (time.monotonic() - self._opened_at) < self.recovery_seconds


def _is_forbidden_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def validate_feed_url(
    url: str,
    allowed_hosts: Optional[Set[str]] = None,
    resolve_dns: bool = False,
) -> Tuple[bool, str]:
    """Validates a threat-intelligence feed URL against SSRF and insecure-scheme rules."""
    if not url or not isinstance(url, str):
        return False, "Empty feed URL."
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        return False, "Threat-intelligence feed URLs must use HTTPS."
    host = (parsed.hostname or "").lower().strip(".")
    if not host:
        return False, "Feed URL missing hostname."
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith((".local", ".internal", ".invalid")):
        return False, f"Private/local hostname '{host}' is forbidden for external feeds."
    try:
        if _is_forbidden_ip(host):
            return False, f"Non-public IP '{host}' is forbidden for external feeds."
    except ValueError:
        pass  # Hostname is a domain name

    allowlist = allowed_hosts if allowed_hosts is not None else APPROVED_FEED_HOSTS
    if not any(host == allowed or host.endswith(f".{allowed}") for allowed in allowlist):
        return False, f"Hostname '{host}' is not in the approved threat-intelligence provider allowlist."

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            for _, _, _, _, sockaddr in infos:
                resolved_ip = sockaddr[0].split("%")[0]
                if _is_forbidden_ip(resolved_ip):
                    return False, f"DNS resolution for '{host}' returned forbidden IP '{resolved_ip}'."
        except socket.gaierror as exc:
            return False, f"DNS resolution failed for '{host}': {exc}"

    return True, "OK"


class OfflineReputationProvider:
    """Configurable offline domain reputation lookup without external network calls."""

    def __init__(
        self,
        known_malicious_domains: Optional[Set[str]] = None,
        known_benign_domains: Optional[Set[str]] = None,
    ):
        self.known_malicious_domains = {normalize_domain(d) for d in (known_malicious_domains or set()) if d}
        self.known_benign_domains = {normalize_domain(d) for d in (known_benign_domains or set()) if d}

    def lookup_domain(self, domain: str) -> DomainReputationVerdict:
        norm = normalize_domain(domain)
        if not norm:
            return DomainReputationVerdict(domain="", status="UNKNOWN", source="offline_reputation", detail="Empty domain")

        for mal in self.known_malicious_domains:
            if norm == mal or is_subdomain_of(norm, mal):
                return DomainReputationVerdict(
                    domain=norm,
                    status="KNOWN_MALICIOUS",
                    source="offline_reputation_feed",
                    detail=f"Domain '{norm}' matches configured malicious threat-intelligence entry '{mal}'.",
                )

        for ben in self.known_benign_domains:
            if norm == ben or is_subdomain_of(norm, ben):
                return DomainReputationVerdict(
                    domain=norm,
                    status="KNOWN_BENIGN",
                    source="offline_reputation_feed",
                    detail=f"Domain '{norm}' matches configured benign reference entry '{ben}'.",
                )

        return DomainReputationVerdict(
            domain=norm,
            status="UNKNOWN",
            source="offline_reputation_unavailable",
            detail="No offline threat-intelligence record available; relying on static URL heuristics.",
        )


class ThreatIntelFeedManager(OfflineReputationProvider):
    """Out-of-band cached threat-intelligence manager preserving OfflineReputationProvider semantics.

    External feeds remain disabled unless explicitly enabled and configured.
    """

    def __init__(
        self,
        feeds: Optional[List[ThreatIntelFeedConfig]] = None,
        known_malicious_domains: Optional[Set[str]] = None,
        known_benign_domains: Optional[Set[str]] = None,
    ):
        super().__init__(
            known_malicious_domains=known_malicious_domains,
            known_benign_domains=known_benign_domains,
        )
        self.feeds: Dict[str, ThreatIntelFeedConfig] = {f.provider_name: f for f in (feeds or [])}
        self.breakers: Dict[str, CircuitBreaker] = {name: CircuitBreaker() for name in self.feeds}
        self.health: Dict[str, ProviderHealth] = {
            name: ProviderHealth(
                provider_name=name,
                enabled=cfg.enabled,
                status="HEALTHY" if cfg.enabled else "DISABLED",
            )
            for name, cfg in self.feeds.items()
        }
        self._cached_malicious: Dict[str, Tuple[str, float, float]] = {}  # domain -> (source, expires_at, observed_ts)

    def ingest_feed_entries(self, provider_name: str, domains: Set[str], ttl_seconds: int = 3600) -> int:
        """Caches deduplicated domain entries from a validated feed sync."""
        now = time.monotonic()
        expires = now + ttl_seconds
        count = 0
        for raw in domains:
            norm = normalize_domain(raw)
            if norm and "." in norm:
                self._cached_malicious[norm] = (provider_name, expires, now)
                count += 1
        if provider_name in self.health:
            h = self.health[provider_name]
            h.last_sync_utc = datetime.now(timezone.utc).isoformat()
            h.last_error = None
            h.consecutive_failures = 0
            h.cached_entries = count
            h.status = "HEALTHY"
        if provider_name in self.breakers:
            self.breakers[provider_name].record_success()
        return count

    def record_sync_failure(self, provider_name: str, error: str) -> None:
        if provider_name in self.breakers:
            self.breakers[provider_name].record_failure()
        if provider_name in self.health:
            h = self.health[provider_name]
            h.consecutive_failures += 1
            h.last_error = error[:300]
            h.status = "CIRCUIT_OPEN" if self.breakers[provider_name].is_open else "DEGRADED"

    def lookup_domain(self, domain: str) -> DomainReputationVerdict:
        norm = normalize_domain(domain)
        if norm:
            now = time.monotonic()
            entry = self._cached_malicious.get(norm)
            if entry and entry[1] > now:
                return DomainReputationVerdict(
                    domain=norm,
                    status="KNOWN_MALICIOUS",
                    source=f"threat_intel:{entry[0]}",
                    detail=f"Domain '{norm}' matched cached threat-intelligence feed '{entry[0]}'.",
                    observed_at=self.health.get(entry[0], ProviderHealth(entry[0], True)).last_sync_utc,
                )
        return super().lookup_domain(domain)

    async def fetch_and_sync_feed(
        self,
        provider_name: str,
        http_client=None,
    ) -> int:
        """Fetches and caches an external feed with connection-time SSRF, redirect, size, and timeout guards."""
        import httpx

        cfg = self.feeds.get(provider_name)
        if not cfg or not cfg.enabled:
            return 0
        breaker = self.breakers.get(provider_name)
        if breaker and not breaker.allow_request():
            return 0

        # Connection-time URL & DNS resolution validation (defends against DNS rebinding)
        ok, reason = validate_feed_url(cfg.feed_url, resolve_dns=True)
        if not ok:
            self.record_sync_failure(provider_name, f"SSRF validation blocked: {reason}")
            raise ValueError(reason)

        owns_client = http_client is None
        client = http_client or httpx.AsyncClient(timeout=cfg.timeout_seconds, follow_redirects=False)
        try:
            async with client.stream("GET", cfg.feed_url) as resp:
                if 300 <= resp.status_code < 400:
                    raise ValueError(f"Redirect-based SSRF blocked (HTTP {resp.status_code}).")
                resp.raise_for_status()
                chunks: List[bytes] = []
                total_bytes = 0
                async for chunk in resp.aiter_bytes():
                    total_bytes += len(chunk)
                    if total_bytes > cfg.max_response_bytes:
                        raise ValueError(
                            f"Feed response exceeded max_response_bytes ({cfg.max_response_bytes})."
                        )
                    chunks.append(chunk)
                raw_text = b"".join(chunks).decode("utf-8", errors="ignore")
        except Exception as exc:
            self.record_sync_failure(provider_name, str(exc))
            raise
        finally:
            if owns_client:
                await client.aclose()

        domains: Set[str] = set()
        for line in raw_text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "://" in line:
                host = (urlparse(line).hostname or "").strip()
                if host:
                    domains.add(host)
            else:
                domains.add(line.split(",")[0].strip())

        return self.ingest_feed_entries(provider_name, domains, ttl_seconds=cfg.ttl_seconds)
