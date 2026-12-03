"""Attachment Forensic Analyzer (Module 6).

Implements comprehensive, safe static attachment forensic inspection conforming to BaseDetectionModule.
Never executes code, launches external processes, or contacts network endpoints.
"""

import hashlib
import logging
import os
import re
from typing import List, Optional, Tuple

from app.modules.base import BaseDetectionModule
from app.modules.contracts import (
    AttachmentAnalysisResult,
    AttachmentFinding,
    AttachmentMetadata,
    ParsedEmail,
    RawEmailPayload,
)
from app.modules.attachment_analysis.archive_analyzer import inspect_zip_archive
from app.modules.attachment_analysis.config import AttachmentAnalysisConfig
from app.modules.attachment_analysis.macro_detector import detect_document_active_content
from app.modules.attachment_analysis.magic_bytes import identify_format_and_mime

logger = logging.getLogger(__name__)


class AttachmentAnalyzer(BaseDetectionModule):
    """Module 6: Static Attachment Forensic Analysis Engine."""

    def __init__(self, config: Optional[AttachmentAnalysisConfig] = None):
        self.config = config or AttachmentAnalysisConfig()

    @property
    def module_name(self) -> str:
        return "attachment_analysis"

    @property
    def version(self) -> str:
        return "1.0.0"

    async def analyze(
        self,
        parsed_email: ParsedEmail,
        raw_payload: Optional[RawEmailPayload] = None,
        config: Optional[AttachmentAnalysisConfig] = None,
    ) -> AttachmentAnalysisResult:
        """Asynchronous analysis entrypoint for scan pipeline integration."""
        return self.analyze_sync(parsed_email, raw_payload=raw_payload, config=config)

    def analyze_sync(
        self,
        parsed_email: ParsedEmail,
        raw_payload: Optional[RawEmailPayload] = None,
        config: Optional[AttachmentAnalysisConfig] = None,
    ) -> AttachmentAnalysisResult:
        """Synchronously analyzes all attachments present in a ParsedEmail."""
        cfg = config or self.config
        attachments = parsed_email.attachments or []
        findings: List[AttachmentFinding] = []
        suspicious_count = 0
        malicious_count = 0
        highest_severity = "SAFE"

        for att in attachments:
            try:
                finding = self.analyze_single_attachment(att, config=cfg)
                findings.append(finding)
                if finding.severity == "MALICIOUS":
                    malicious_count += 1
                    highest_severity = "MALICIOUS"
                elif finding.severity == "SUSPICIOUS":
                    suspicious_count += 1
                    if highest_severity != "MALICIOUS":
                        highest_severity = "SUSPICIOUS"
            except Exception as e:
                logger.error(f"Error analyzing attachment '{att.filename}': {str(e)}", exc_info=True)
                # Failure isolation: return an error finding without crashing scan
                err_finding = AttachmentFinding(
                    filename=att.filename,
                    declared_type=att.content_type,
                    detected_mime="unknown",
                    sha256_hash=att.sha256_hash or "",
                    severity="SUSPICIOUS",
                    details=f"Analysis encountered an internal error: {str(e)}",
                    analysis_status="FAILED",
                    error_message=str(e),
                )
                findings.append(err_finding)
                suspicious_count += 1
                if highest_severity != "MALICIOUS":
                    highest_severity = "SUSPICIOUS"

        return AttachmentAnalysisResult(
            total_attachments=len(attachments),
            suspicious_count=suspicious_count,
            malicious_count=malicious_count,
            highest_severity=highest_severity,
            analysis_status="COMPLETED",
            findings=findings,
        )

    def analyze_single_attachment(
        self,
        att: AttachmentMetadata,
        config: Optional[AttachmentAnalysisConfig] = None,
    ) -> AttachmentFinding:
        """Analyzes a single AttachmentMetadata entity and its payload bytes."""
        cfg = config or self.config
        filename = att.filename or "unnamed_attachment.bin"
        declared_mime = att.content_type or "application/octet-stream"
        payload_bytes = getattr(att, "raw_payload", None) or b""
        is_truncated = getattr(att, "is_truncated", False)

        # Reconcile effective analysis size: never allow declared size to shrink actual payload
        actual_len = getattr(att, "actual_payload_size", None)
        if actual_len is None:
            actual_len = len(payload_bytes)
        declared_size = getattr(att, "declared_size_bytes", None)
        if declared_size is None:
            declared_size = att.size_bytes

        # Effective size used for oversized bounding decision
        effective_size = max(att.size_bytes, actual_len)
        if declared_size is not None:
            effective_size = max(effective_size, declared_size)

        # 1. SHA-256 Checksum Calculation & Verification
        # If payload was truncated, att.sha256_hash holds the authentic full payload hash
        if is_truncated and att.sha256_hash:
            actual_sha256 = att.sha256_hash
        elif att.sha256_hash:
            actual_sha256 = att.sha256_hash
        elif payload_bytes:
            actual_sha256 = hashlib.sha256(payload_bytes).hexdigest()
        else:
            actual_sha256 = ""

        finding = AttachmentFinding(
            filename=filename,
            declared_type=declared_mime,
            detected_mime="application/octet-stream",
            sha256_hash=actual_sha256 or "",
            severity="SAFE",
            details="",
            analysis_status="COMPLETED",
            is_truncated=is_truncated,
        )

        details_messages: List[str] = []

        # 2. Oversized Attachment Protection
        if effective_size > cfg.max_attachment_size_bytes:
            details_messages.append(
                f"Attachment size ({effective_size} bytes) exceeds analysis limit ({cfg.max_attachment_size_bytes} bytes)."
            )
            finding.severity = "SUSPICIOUS"
            finding.analysis_status = "SKIPPED_OVERSIZED"
            finding.details = "; ".join(details_messages)
            return finding

        # 3. Filename & Double Extension Analysis
        clean_fn = filename.strip()
        name_parts = clean_fn.split(".")
        ext = name_parts[-1].lower() if len(name_parts) > 1 else ""

        # 3a. File Magic-Byte & Format Identification (checked BEFORE signature exemption)
        detected_mime, format_name, is_binary_exec = identify_format_and_mime(payload_bytes, filename=clean_fn)
        finding.detected_mime = detected_mime
        finding.detected_format = format_name

        # 3b. Legitimate PGP / S-MIME Digital Signature Verification
        # Never trust extension or MIME alone: verify not binary executable, no RTLO/double-ext,
        # and structurally validate PGP armor or ASN.1 DER / PEM PKCS#7 SignedData.
        decl_lower = declared_mime.lower().split(";")[0].strip()
        is_sig_mime = decl_lower in {
            "application/pgp-signature",
            "application/pkcs7-signature",
            "application/x-pkcs7-signature",
        }
        is_parser_fallback_bin = ext == "bin" and (
            clean_fn.lower().startswith("attachment_") or clean_fn.lower().startswith("unnamed_attachment")
        )

        def _is_valid_pgp_signature(data: bytes) -> bool:
            return (
                b"-----BEGIN PGP SIGNATURE-----" in data
                and b"-----END PGP SIGNATURE-----" in data
                and b"<script" not in data.lower()
            )

        def _is_valid_pkcs7_der(der_data: bytes) -> bool:
            if not der_data or len(der_data) < 16 or len(der_data) > 10 * 1024 * 1024:
                return False
            # ASN.1 DER ContentInfo: SEQUENCE (0x30) + valid definite length + PKCS#7 signedData OID (1.2.840.113549.1.7.2)
            if der_data[0] != 0x30:
                return False
            first_len = der_data[1]
            if first_len < 0x80:
                total_len = 2 + first_len
            else:
                num_len_bytes = first_len & 0x7F
                if num_len_bytes == 0 or num_len_bytes > 4 or len(der_data) < 2 + num_len_bytes:
                    return False
                body_len = int.from_bytes(der_data[2 : 2 + num_len_bytes], "big")
                total_len = 2 + num_len_bytes + body_len
            if total_len != len(der_data):
                return False
            pkcs7_signed_data_oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
            return pkcs7_signed_data_oid in der_data[:64]

        def _is_valid_pkcs7_signature(data: bytes) -> bool:
            if not data or len(data) < 16 or len(data) > 10 * 1024 * 1024:
                return False
            if b"<script" in data.lower():
                return False
            # PEM-armored PKCS#7: decode base64 body and validate underlying ASN.1 DER structure
            begin_marker = b"-----BEGIN PKCS7-----"
            end_marker = b"-----END PKCS7-----"
            if begin_marker in data and end_marker in data:
                try:
                    import base64

                    start_idx = data.index(begin_marker) + len(begin_marker)
                    end_idx = data.index(end_marker, start_idx)
                    b64_body = b"".join(data[start_idx:end_idx].split())
                    if not b64_body:
                        return False
                    decoded = base64.b64decode(b64_body, validate=True)
                    return _is_valid_pkcs7_der(decoded)
                except Exception:
                    return False
            return _is_valid_pkcs7_der(data)

        is_valid_sig_payload = (
            _is_valid_pgp_signature(payload_bytes)
            if decl_lower == "application/pgp-signature"
            else _is_valid_pkcs7_signature(payload_bytes)
        )

        if (
            is_sig_mime
            and not is_binary_exec
            and len(name_parts) <= 2
            and "\u202e" not in clean_fn
            and (ext in {"asc", "sig", "p7s"} or is_parser_fallback_bin)
            and is_valid_sig_payload
        ):
            finding.is_executable_or_script = False
            finding.magic_byte_mismatch = False
            finding.severity = "SAFE"
            finding.details = f"Legitimate digital signature part ({decl_lower}); structurally validated."
            return finding

        if is_sig_mime or ext == "p7s":
            if b"<script" in payload_bytes.lower() or b"<html" in payload_bytes.lower():
                finding.is_executable_or_script = True
                finding.severity = "MALICIOUS"
                details_messages.append(
                    f"Active script/HTML payload disguised as cryptographic signature ({decl_lower or ext})"
                )
            elif finding.severity != "MALICIOUS":
                finding.severity = "SUSPICIOUS"
                details_messages.append(
                    f"Invalid or malformed cryptographic signature container ({decl_lower or ext}); failed structural validation"
                )

        # Detect Right-to-Left Override (RTLO) character \u202E
        if "\u202e" in clean_fn:
            finding.severity = "MALICIOUS"
            details_messages.append("Evasive Unicode Right-to-Left Override (RTLO) detected in filename")

        # Check double extension
        if len(name_parts) > 2:
            second_last = name_parts[-2].lower().strip()
            if second_last in cfg.masked_document_extensions:
                finding.is_double_extension = True
                details_messages.append(f"Suspicious double extension: apparent '{second_last}' masked as '{ext}'")
                if ext in cfg.dangerous_executable_extensions or ext in cfg.dangerous_script_extensions:
                    finding.severity = "MALICIOUS"
                else:
                    if finding.severity != "MALICIOUS":
                        finding.severity = "SUSPICIOUS"

        # 4. Dangerous File Extension Identification
        if ext in cfg.dangerous_executable_extensions:
            finding.is_executable_or_script = True
            finding.severity = "MALICIOUS"
            details_messages.append(f"High-risk executable file extension '.{ext}' detected")
        elif ext in cfg.dangerous_script_extensions:
            finding.is_executable_or_script = True
            if finding.severity != "MALICIOUS":
                finding.severity = "SUSPICIOUS"
            details_messages.append(f"Script file extension '.{ext}' detected")
        elif ext in cfg.container_extensions:
            if finding.severity != "MALICIOUS":
                finding.severity = "SUSPICIOUS"
            details_messages.append(f"Disk image / shortcut extension '.{ext}' detected")
        elif ext in cfg.macro_enabled_extensions:
            finding.has_macros = True
            if finding.severity != "MALICIOUS":
                finding.severity = "SUSPICIOUS"
            details_messages.append(f"Macro-enabled document extension '.{ext}' detected")

        # 5. Binary Executable Confirmation (magic-byte result already computed in step 3a)
        if is_binary_exec:
            finding.is_executable_or_script = True
            finding.severity = "MALICIOUS"
            details_messages.append(f"Executable binary header identified: {format_name}")

        # 6. MIME Type vs Format Mismatch Detection
        decl_lower = declared_mime.lower().split(";")[0].strip()
        det_lower = detected_mime.lower().split(";")[0].strip()

        # Check for executable disguised as document or image
        if is_binary_exec and not ("executable" in decl_lower or "dosexec" in decl_lower or "octet-stream" in decl_lower):
            finding.magic_byte_mismatch = True
            finding.severity = "MALICIOUS"
            details_messages.append(
                f"Severe MIME mismatch: declared as '{declared_mime}' but actual binary format is '{format_name}'"
            )
        elif decl_lower != det_lower and det_lower != "application/octet-stream" and decl_lower != "application/octet-stream":
            # Significant divergence (e.g. declared application/pdf but actual image/jpeg)
            if not (decl_lower.startswith("text/") and det_lower.startswith("text/")):
                finding.magic_byte_mismatch = True
                details_messages.append(f"MIME mismatch: declared '{declared_mime}' differs from detected '{detected_mime}'")
                if finding.severity == "SAFE":
                    finding.severity = "SUSPICIOUS"

        # 7. Document Active Content & Macro Scanning
        has_macros, macro_details, macro_severity = detect_document_active_content(payload_bytes, filename=clean_fn)
        if has_macros:
            finding.has_macros = True
            details_messages.extend(macro_details)
            if macro_severity == "MALICIOUS":
                finding.severity = "MALICIOUS"
            elif finding.severity != "MALICIOUS":
                finding.severity = "SUSPICIOUS"

        # 8. Archive Inspection (ZIP / Containers)
        if payload_bytes.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")) and ext not in {"docx", "xlsx", "pptx"}:
            finding.is_archive = True
            if is_truncated:
                finding.severity = "SUSPICIOUS"
                details_messages.append("Truncated archive buffer cannot be safely decompressed or verified as complete")
            else:
                archive_res = inspect_zip_archive(payload_bytes, config=cfg)
                finding.extracted_archive_names = archive_res.entry_names
                finding.is_encrypted_archive = archive_res.is_encrypted
                finding.archive_has_traversal = archive_res.has_traversal

                if archive_res.has_traversal:
                    finding.severity = "MALICIOUS"
                elif archive_res.is_decompression_bomb:
                    finding.severity = "MALICIOUS"
                elif archive_res.dangerous_entries:
                    if any(e.lower().endswith(tuple(cfg.dangerous_executable_extensions)) for e in archive_res.dangerous_entries):
                        finding.severity = "MALICIOUS"
                    elif finding.severity != "MALICIOUS":
                        finding.severity = "SUSPICIOUS"
                elif archive_res.is_encrypted:
                    if finding.severity != "MALICIOUS":
                        finding.severity = "SUSPICIOUS"
                elif archive_res.severity != "SAFE":
                    if finding.severity != "MALICIOUS":
                        finding.severity = archive_res.severity

                if archive_res.findings:
                    details_messages.extend(archive_res.findings)
                if archive_res.error:
                    details_messages.append(archive_res.error)
                    if finding.severity == "SAFE":
                        finding.severity = "SUSPICIOUS"

        finding.details = "; ".join(details_messages) if details_messages else "Clean attachment; no structural anomalies detected."
        return finding
