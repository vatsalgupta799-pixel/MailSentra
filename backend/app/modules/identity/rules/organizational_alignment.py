"""Organizational identity mismatch detection rule.

Compares organizational claims extracted from the email (display name, subject,
body, and attachment filenames) against the sender domain, configurable
OrganizationProfile definitions, approved external partner domains, and
recipient institutional domains.
"""

import re
from typing import List, Set, Tuple
import tldextract

from app.modules.contracts import ImpersonationFinding, ParsedEmail
from app.modules.identity.config import IdentityAnalysisConfig, OrganizationProfile
from app.modules.identity.domain_utils import is_subdomain_of, normalize_domain


_CONSUMER_WEBMAIL_DOMAINS: Set[str] = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "yahoo.co.in",
    "ymail.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "aol.com",
    "zoho.com",
}

_GENERIC_MAIL_SUBDOMAINS: Set[str] = {
    "mail",
    "stu",
    "student",
    "students",
    "alumni",
    "faculty",
    "staff",
    "corp",
    "portal",
    "webmail",
    "mx",
}

_AUTHORITY_FRAMING_PATTERNS: Tuple[str, ...] = (
    r"\bofficial\s+notice\b",
    r"\bfinal\s+(?:official\s+)?(?:notice|updated\s+list)\b",
    r"\benrollment\s+notice\b",
    r"\bacademic\s+internship\b",
    r"\bmerit\s+list\b",
    r"\bplacement\s+cell\b",
    r"\bcareer\s+services\b",
    r"\binternship\s+cell\b",
    r"\bdear\s+student\b",
    r"\bstudents\s+of\b",
    r"\bwith\s+noc\b",
    r"\bcredentials\b",
    r"\bregistrar\b",
    r"\bdean\b",
    r"\bhr\s+department\b",
    r"\bpayroll\b",
    r"\bit\s+helpdesk\b",
)

_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def _domain_matches_any(domain: str, candidate_domains: List[str]) -> bool:
    for cand in candidate_domains:
        norm_cand = normalize_domain(cand)
        if not norm_cand:
            continue
        if domain == norm_cand or is_subdomain_of(domain, norm_cand):
            return True
    return False


def _contains_identifier(text: str, identifier: str) -> bool:
    clean = identifier.strip().lower()
    if not clean:
        return False
    pattern = r"(?<![a-z0-9])" + re.escape(clean) + r"(?![a-z0-9])"
    return bool(re.search(pattern, text))


def _has_authority_framing(text: str) -> bool:
    return any(re.search(pat, text) for pat in _AUTHORITY_FRAMING_PATTERNS)


def _extract_recipient_org_candidates(parsed_email: ParsedEmail) -> List[Tuple[str, str]]:
    """Extracts (institutional_stem, registrable_domain) from non-consumer recipient addresses."""
    candidates: List[Tuple[str, str]] = []
    seen_domains: Set[str] = set()
    recipients = list(parsed_email.to_recipients or []) + list(parsed_email.cc_recipients or [])

    for recip in recipients:
        if not recip or not recip.domain:
            continue
        dom = normalize_domain(recip.domain)
        if not dom or dom in _CONSUMER_WEBMAIL_DOMAINS:
            continue
        ext = _TLD_EXTRACTOR(dom)
        if not ext.domain or not ext.suffix:
            continue
        reg_domain = f"{ext.domain}.{ext.suffix}".lower()
        if reg_domain in seen_domains or reg_domain in _CONSUMER_WEBMAIL_DOMAINS:
            continue
        seen_domains.add(reg_domain)

        stem = ext.domain.lower()
        if len(stem) >= 3 and stem not in _GENERIC_MAIL_SUBDOMAINS:
            candidates.append((stem, reg_domain))

    return candidates


def check_organizational_alignment(
    parsed_email: ParsedEmail,
    config: IdentityAnalysisConfig,
) -> List[ImpersonationFinding]:
    """Detects unexplained organizational identity mismatches between claimed org and sender domain."""
    if not parsed_email.from_sender or not parsed_email.from_sender.domain:
        return []

    from_domain = normalize_domain(parsed_email.from_sender.domain)
    if not from_domain:
        return []

    display_name = (parsed_email.from_sender.display_name or "").lower()
    subject = (parsed_email.subject or "").lower()
    body_text = (parsed_email.body_extracted_text or "")[:3000].lower()
    attachment_names = " ".join(
        (a.filename or "").lower() for a in (parsed_email.attachments or [])
    )
    combined_text = f"{display_name}\n{subject}\n{attachment_names}\n{body_text}"
    authority_framed = _has_authority_framing(combined_text)

    findings: List[ImpersonationFinding] = []
    matched_orgs: Set[str] = set()

    # Build effective profiles from explicit OrganizationProfile list + legacy org config
    profiles: List[OrganizationProfile] = list(config.organization_profiles)
    if config.organization_names and config.protected_domains:
        for org_name in config.organization_names:
            clean_name = org_name.strip()
            if clean_name:
                profiles.append(
                    OrganizationProfile(
                        organization_name=clean_name,
                        organization_identifiers=[clean_name.lower()],
                        official_domains=list(config.protected_domains),
                        approved_partner_domains=[],
                    )
                )

    # 1. Evaluate against configured OrganizationProfiles
    for profile in profiles:
        org_key = profile.organization_name.strip().lower()
        if not org_key or org_key in matched_orgs:
            continue

        # Check if email claims to represent this organization
        claimed_by_identifier = any(
            _contains_identifier(combined_text, ident)
            for ident in profile.organization_identifiers
        )
        # Also check if email targets an official domain with authority framing
        recipient_domains = [
            normalize_domain(r.domain)
            for r in (list(parsed_email.to_recipients or []) + list(parsed_email.cc_recipients or []))
            if r and r.domain
        ]
        targets_org_mailbox = any(
            _domain_matches_any(rd, profile.official_domains)
            for rd in recipient_domains
        )

        if not (claimed_by_identifier or (targets_org_mailbox and authority_framed)):
            continue

        # Check if sender domain is official or an approved external partner
        if _domain_matches_any(from_domain, profile.official_domains):
            continue
        if _domain_matches_any(from_domain, profile.approved_partner_domains):
            continue

        matched_orgs.add(org_key)
        findings.append(
            ImpersonationFinding(
                indicator="ORGANIZATIONAL_IDENTITY_MISMATCH",
                target_name=profile.organization_name[: config.max_input_length],
                similarity_score=0.0,
                description=(
                    f"Email claims or implies official communication for '{profile.organization_name}' "
                    f"while originating from unapproved external domain '{from_domain}'. "
                    f"External origin does not prove fraud, and passing DKIM/DMARC on '{from_domain}' "
                    f"does not establish authorization to represent '{profile.organization_name}'."
                ),
                is_vip=False,
            )
        )

    # 2. Dynamic recipient-organization claim check (when no explicit profile matched)
    if not matched_orgs and authority_framed:
        for stem, reg_domain in _extract_recipient_org_candidates(parsed_email):
            if _domain_matches_any(from_domain, [reg_domain]):
                continue
            # Check if any configured approved partner covers this sender
            if any(
                _domain_matches_any(from_domain, p.approved_partner_domains)
                for p in profiles
                if _domain_matches_any(reg_domain, p.official_domains)
            ):
                continue

            if _contains_identifier(combined_text, stem):
                org_label = stem.upper()
                matched_orgs.add(stem)
                findings.append(
                    ImpersonationFinding(
                        indicator="ORGANIZATIONAL_IDENTITY_MISMATCH",
                        target_name=org_label[: config.max_input_length],
                        similarity_score=0.0,
                        description=(
                            f"Email sent to '{reg_domain}' uses official/institutional framing referencing "
                            f"'{org_label}' while originating from external domain '{from_domain}'. "
                            f"External origin does not prove fraud, and passing DKIM/DMARC on '{from_domain}' "
                            f"does not establish legitimacy to represent '{org_label}'."
                        ),
                        is_vip=False,
                    )
                )

    return findings
