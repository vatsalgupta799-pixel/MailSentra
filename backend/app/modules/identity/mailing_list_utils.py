"""Shared helper for detecting corroborated RFC 2919 / RFC 2369 mailing-list context.

Security hardening (Phase 2 P0 & Phase 3/4 fail-closed trust boundary):
- Never trusts a single uncorroborated List-Id or Precedence header.
- Requires at least two independent mailing-list infrastructure headers.
- NEVER trusts raw inbound Authentication-Results or ARC-Authentication-Results
  headers inside uploaded .eml payloads.
- Requires independently verified AuthProtocolsResult evidence (cryptographic DKIM/SPF
  pass or ParsedAuthResultsHeader with is_trusted=True) aligned with the list domain.
- Never exempts high-risk TLDs or protected commercial brand domains from mismatch checks.
"""

import re
from typing import Optional, Set, Tuple
from app.modules.contracts import AuthProtocolsResult, ParsedEmail, ProtocolStatus
from app.modules.identity.domain_utils import is_subdomain_of, normalize_domain

_MAILING_LIST_HEADERS = {
    "list-id",
    "list-post",
    "list-unsubscribe",
    "list-subscribe",
    "list-help",
    "list-archive",
    "mailing-list",
    "x-mailman-version",
    "x-beenthere",
}

_HIGH_RISK_LIST_TLDS = {".xyz", ".top", ".tk", ".zip", ".click", ".gq", ".ml", ".cf"}

_PROTECTED_BRAND_STEMS = {
    "paypal", "ebay", "amazon", "microsoft", "apple", "chase", "wellsfargo",
    "bankofamerica", "citibank", "citi", "google", "netflix", "linkedin",
    "dhl", "fedex", "ups", "docusign", "slack", "adobe", "zoom", "stripe", "coinbase",
}

_DOMAIN_IN_HEADER_RE = re.compile(r"(?:@|<|\b)([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)")


def _extract_verified_auth_domains(auth_result: Optional[AuthProtocolsResult]) -> Set[str]:
    """Extracts authenticated domains ONLY from verified AuthProtocolsResult, never from raw EML headers."""
    if auth_result is None:
        return set()

    auth_domains: Set[str] = set()

    # 1. Direct cryptographic DKIM / live SPF pass evaluated by AuthProtocolsAnalyzer
    if auth_result.dkim_status == ProtocolStatus.PASS and auth_result.dkim_domain:
        dom = normalize_domain(auth_result.dkim_domain)
        if dom and "." in dom:
            auth_domains.add(dom)

    for sig in auth_result.dkim_signatures or []:
        if getattr(sig, "status", None) == ProtocolStatus.PASS and getattr(sig, "domain", None):
            dom = normalize_domain(sig.domain)
            if dom and "." in dom:
                auth_domains.add(dom)

    if auth_result.spf_status == ProtocolStatus.PASS and auth_result.spf_domain:
        dom = normalize_domain(auth_result.spf_domain)
        if dom and "." in dom:
            auth_domains.add(dom)

    # 2. Trusted upstream MTA Authentication-Results (strictly is_trusted=True via TrustEvaluator)
    for hdr in auth_result.parsed_auth_results or []:
        if not getattr(hdr, "is_trusted", False):
            continue
        for item in getattr(hdr, "results", []) or []:
            method = str(getattr(item, "method", "")).lower()
            if method not in {"dkim", "spf", "dmarc", "arc"}:
                continue
            if getattr(item, "status", None) != ProtocolStatus.PASS:
                continue
            props = getattr(item, "properties", {}) or {}
            candidates = [
                getattr(item, "property_value", None),
                props.get("header.d"),
                props.get("header.i"),
                props.get("smtp.mailfrom"),
                props.get("smtp.helo"),
                props.get("header.from"),
            ]
            for cand in candidates:
                if not cand:
                    continue
                val = str(cand).strip()
                if "@" in val:
                    val = val.split("@", 1)[1]
                dom = normalize_domain(val)
                if dom and "." in dom:
                    auth_domains.add(dom)

    return auth_domains


def extract_mailing_list_context(
    parsed_email: ParsedEmail,
    auth_result: Optional[AuthProtocolsResult] = None,
) -> Tuple[bool, Set[str]]:
    """Detects corroborated RFC mailing-list headers backed by trusted authentication.

    Returns:
        (is_verified_mailing_list, list_domains)
    """
    headers = parsed_email.headers or []
    lower_headers: dict[str, list[str]] = {}
    if isinstance(headers, dict):
        for k, v in headers.items():
            key = str(k).lower()
            vals = v if isinstance(v, list) else [v]
            lower_headers.setdefault(key, []).extend(str(x) for x in vals)
    else:
        for entry in headers:
            name = getattr(entry, "name", None) or (entry.get("name") if isinstance(entry, dict) else None)
            val = getattr(entry, "value", None) or (entry.get("value") if isinstance(entry, dict) else "")
            if name:
                lower_headers.setdefault(str(name).lower(), []).append(str(val))

    # Never grant mailing-list envelope exemption when From claims a protected commercial brand
    if parsed_email.from_sender and parsed_email.from_sender.domain:
        from_dom = normalize_domain(parsed_email.from_sender.domain)
        from_stem = from_dom.split(".")[0] if from_dom else ""
        if from_stem in _PROTECTED_BRAND_STEMS:
            return False, set()

    present_signals = [h for h in _MAILING_LIST_HEADERS if h in lower_headers]
    if "precedence" in lower_headers:
        prec_text = " ".join(str(x).lower() for x in lower_headers["precedence"])
        if any(tok in prec_text for tok in ("list", "bulk")):
            present_signals.append("precedence")

    # Require >= 2 independent mailing-list headers to corroborate list infrastructure
    if len(set(present_signals)) < 2:
        return False, set()

    list_domains: Set[str] = set()
    for hdr_key in (
        "list-id",
        "list-post",
        "list-unsubscribe",
        "mailing-list",
        "x-beenthere",
        "sender",
        "x-loop",
    ):
        val = lower_headers.get(hdr_key)
        if not val:
            continue
        vals = val if isinstance(val, list) else [val]
        for item in vals:
            for match in _DOMAIN_IN_HEADER_RE.findall(str(item)):
                norm = normalize_domain(match)
                if norm and "." in norm and not any(norm.endswith(tld) for tld in _HIGH_RISK_LIST_TLDS):
                    list_domains.add(norm)
                    parts = norm.split(".")
                    if len(parts) >= 3:
                        list_domains.add(".".join(parts[-2:]))

    if not list_domains:
        return False, set()

    # Fail-closed trust boundary: require verified authentication from AuthProtocolsResult
    # (never raw unverified Authentication-Results headers inside uploaded EMLs).
    auth_domains = _extract_verified_auth_domains(auth_result)
    if not auth_domains:
        return False, set()

    aligned_auth = any(domain_matches_mailing_list(auth_dom, list_domains) for auth_dom in auth_domains)
    if not aligned_auth:
        return False, set()

    return True, list_domains


def domain_matches_mailing_list(domain: str, list_domains: Set[str]) -> bool:
    """Returns True if domain matches or shares an organizational domain with list_domains."""
    norm = normalize_domain(domain)
    if not norm:
        return False
    if any(norm.endswith(tld) for tld in _HIGH_RISK_LIST_TLDS):
        return False
    for ld in list_domains:
        if norm == ld or is_subdomain_of(norm, ld) or is_subdomain_of(ld, norm):
            return True
    return False
