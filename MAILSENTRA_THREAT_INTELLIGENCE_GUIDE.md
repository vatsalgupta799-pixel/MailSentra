# MailSentra — Threat Intelligence Integration Guide (Module 8)

## 1. Overview
`OfflineReputationProvider` and `ThreatIntelFeedManager` (`backend/app/modules/url_analysis/reputation.py`) separate static URL heuristics from external threat-intelligence lookups.

- **Default Mode:** External feeds are **disabled by default** (`THREAT_INTEL_ENABLED=false`).
- **Semantics:** `UNKNOWN` never implies `CLEAN`; feed outages never suppress static URL/identity/attachment detections.

## 2. Supported Optional Providers
- **OpenPhish / URLhaus / PhishTank / Tranco:** Subject to each provider's acceptable-use and API-key terms.
- **Spamhaus DBL / SURBL:** Subject to commercial licensing before enabling in production.

## 3. SSRF & Reliability Controls
- `validate_feed_url()` enforces `https://` only, blocks private/loopback/link-local/reserved IPs and `.local`/`.internal`/`.invalid` hosts, and restricts endpoints to `APPROVED_FEED_HOSTS`.
- Never fetch URLs extracted from uploaded emails.
- `CircuitBreaker` trips to `CIRCUIT_OPEN` after 3 consecutive sync failures and recovers via half-open probe after `recovery_seconds`.
