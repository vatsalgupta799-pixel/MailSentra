import React, { useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import { ScanDetail, RiskTier } from '../types';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  ChevronDown,
  CheckCircle2,
  HelpCircle,
  MinusCircle,
  UserCheck,
  Building2,
  Lock,
  Link2,
  Paperclip,
  Info,
  LifeBuoy,
} from 'lucide-react';
import {
  AnimatedCounter,
  collapseVariants,
  staggerContainerVariants,
  staggerItemVariants,
  SOC_EASE,
} from './motion/SocMotion';

interface ExplainableVerdictPanelProps {
  scan: ScanDetail;
}

interface StructuredFinding {
  id: string;
  category:
    | 'Organizational Identity'
    | 'Sender & Header Identity'
    | 'Email Authentication'
    | 'URL & Domain'
    | 'Attachment Forensics'
    | 'Content & Social Engineering';
  title: string;
  module: string;
  severity: 'MALICIOUS' | 'SUSPICIOUS' | 'INFO';
  explanation: string;
  evidence: string;
  whyItMatters: string;
  recommendedAction: string;
}

function buildStructuredFindings(scan: ScanDetail): StructuredFinding[] {
  const tel = scan.telemetry || {};
  const list: StructuredFinding[] = [];

  // 1. Identity & Organizational Identity findings
  const idFindings: any[] = tel.identity_analysis?.findings || [];
  idFindings.forEach((f, idx) => {
    const ind = String(f.indicator || 'IDENTITY_ANOMALY');
    if (ind === 'ORGANIZATIONAL_IDENTITY_MISMATCH') {
      list.push({
        id: `org-${idx}`,
        category: 'Organizational Identity',
        title: `Organizational Identity Mismatch (${f.target_name || 'Target Organization'})`,
        module: 'SenderIdentityAnalyzer (Rule 5: organizational_alignment)',
        severity: 'SUSPICIOUS',
        explanation: f.description || 'Email claims official organizational authority from an unapproved external domain.',
        evidence: `Claimed Organization: ${f.target_name || 'N/A'} | Sender: ${scan.sender || 'Unknown'}`,
        whyItMatters:
          'Attackers frequently send institutional notices from unrelated external domains. Even if DKIM/DMARC pass on the sender domain, that does not prove authorization to represent the claimed organization.',
        recommendedAction: 'Verify the claimed organization or institution through an independently trusted directory or official portal.',
      });
    } else if (ind === 'EMPTY_RETURN_PATH') {
      // Non-punitive informational note; handled in checks section
    } else {
      const isMal = Boolean(f.is_vip) || ind.includes('VIP_IMPERSONATION') || ind.includes('ROLE_IMPERSONATION');
      const isListRewriteCandidate = ind === 'FROM_RETURN_PATH_MISMATCH' || ind === 'SENDER_FROM_MISMATCH';
      list.push({
        id: `id-${idx}`,
        category: 'Sender & Header Identity',
        title: ind.replace(/_/g, ' '),
        module: 'SenderIdentityAnalyzer',
        severity: isMal ? 'MALICIOUS' : 'SUSPICIOUS',
        explanation: f.description || 'Sender identity or RFC 5322 header discrepancy detected.',
        evidence: `Target: ${f.target_name || scan.sender || 'Header anomaly'}`,
        whyItMatters: isListRewriteCandidate
          ? 'Envelope Return-Path or Sender mismatches can indicate deliberate spoofing, or legitimate mailing-list rewriting when SPF/DKIM/DMARC are NOT_EVALUATED without trusted receiving-MTA evidence.'
          : 'Spoofed display names, Reply-To mismatches, or structural header defects are common techniques to deceive recipients about who actually sent the message.',
        recommendedAction: isListRewriteCandidate
          ? 'Check Email Authentication status and confirm whether the message arrived via an authenticated mailing list or trusted receiving MTA.'
          : 'Verify the sender through an independently trusted channel before replying or acting.',
      });
    }
  });

  // 2. Authentication Protocol findings (SPF, DKIM, DMARC)
  const auth = tel.auth_protocols || {};
  const spf = String(auth.spf_status || 'NOT_EVALUATED');
  const dkim = String(auth.dkim_status || 'NOT_EVALUATED');
  const dmarc = String(auth.dmarc_status || 'NOT_EVALUATED');
  const dmarcDisp = auth.dmarc_enforcement?.disposition;

  if (dmarc === 'FAIL' || dmarcDisp === 'REJECT' || dmarcDisp === 'QUARANTINE') {
    list.push({
      id: 'auth-dmarc-fail',
      category: 'Email Authentication',
      title: `DMARC Policy Failure (${dmarcDisp || dmarc})`,
      module: 'AuthProtocolsAnalyzer',
      severity: dmarcDisp === 'REJECT' || dmarcDisp === 'QUARANTINE' ? 'MALICIOUS' : 'SUSPICIOUS',
      explanation: `DMARC evaluation failed${dmarcDisp ? ` with policy disposition '${dmarcDisp}'` : ''}.`,
      evidence: `SPF: ${spf} | DKIM: ${dkim} | DMARC: ${dmarc}`,
      whyItMatters: 'The sending infrastructure failed alignment or cryptographic verification required by the domain owner.',
      recommendedAction: 'Treat the authentication failure as supporting risk evidence and verify the sender independently.',
    });
  } else if (spf === 'SOFTFAIL' || spf === 'FAIL') {
    list.push({
      id: 'auth-spf-warn',
      category: 'Email Authentication',
      title: `SPF ${spf === 'SOFTFAIL' ? 'SoftFail (~all)' : 'Fail (-all)'}`,
      module: 'AuthProtocolsAnalyzer',
      severity: 'INFO',
      explanation: `SPF check returned '${spf}'. This indicates an unverified or forwarded relay, not proof of maliciousness by itself.`,
      evidence: `SPF: ${spf} | DKIM: ${dkim} | DMARC: ${dmarc}`,
      whyItMatters: 'Legitimate forwarding can occasionally trigger SPF SoftFail, but combined with identity mismatches it increases risk.',
      recommendedAction: 'Treat SPF results as supporting context alongside sender identity and content checks.',
    });
  }

  // 3. URL & Domain findings
  const urlFindings: any[] = tel.url_analysis?.findings || [];
  urlFindings.forEach((u, idx) => {
    const sev = String(u.severity || 'SAFE').toUpperCase();
    if (sev === 'SAFE') return;
    list.push({
      id: `url-${idx}`,
      category: 'URL & Domain',
      title: `Flagged URL (${sev})`,
      module: 'UrlAnalyzer',
      severity: sev === 'MALICIOUS' ? 'MALICIOUS' : 'SUSPICIOUS',
      explanation: u.reason || 'Suspicious hyperlink characteristics detected.',
      evidence: u.url || 'Extracted URL',
      whyItMatters: 'Deceptive or obfuscated links are used to harvest credentials or deliver malicious payloads.',
      recommendedAction: 'Do not visit or click the flagged URL.',
    });
  });

  // 4. Attachment findings
  const attFindings: any[] = tel.attachment_analysis?.findings || [];
  attFindings.forEach((a, idx) => {
    const sev = String(a.severity || 'SAFE').toUpperCase();
    if (sev === 'SAFE') return;
    list.push({
      id: `att-${idx}`,
      category: 'Attachment Forensics',
      title: `Flagged Attachment: ${a.filename || 'Attachment'} (${sev})`,
      module: 'AttachmentAnalyzer',
      severity: sev === 'MALICIOUS' ? 'MALICIOUS' : 'SUSPICIOUS',
      explanation: a.details || 'Potentially dangerous file signature or extension anomaly detected.',
      evidence: `File: ${a.filename} | Declared: ${a.declared_type} | Detected MIME: ${a.detected_mime}`,
      whyItMatters: 'Disguised executables or macro-enabled documents can compromise endpoints if opened.',
      recommendedAction: 'Do not open, preview, or execute the flagged attachment.',
    });
  });

  // 6. Content & Social Engineering
  const contentFindings = Array.isArray(tel.content_analysis?.findings)
    ? tel.content_analysis.findings
    : [];
  contentFindings.forEach((cf: any, idx: number) => {
    const rawSev = String(cf?.severity || 'MEDIUM').toUpperCase();
    const severity: StructuredFinding['severity'] =
      rawSev === 'CRITICAL' || rawSev === 'HIGH' || rawSev === 'MALICIOUS'
        ? 'MALICIOUS'
        : rawSev === 'INFO' || rawSev === 'LOW'
          ? 'INFO'
          : 'SUSPICIOUS';
    list.push({
      id: `content-${idx}-${cf?.indicator || 'finding'}`,
      category: 'Content & Social Engineering',
      module: 'ContentSocialEngineeringAnalyzer',
      severity,
      title: String(cf?.indicator || 'Suspicious Content Pattern').replace(/_/g, ' '),
      explanation: cf?.description || 'Contextual social engineering or BEC pattern observed in email content.',
      evidence: String(cf?.indicator || 'BEC_MULTI_AXIS_SOCIAL_ENGINEERING'),
      whyItMatters: 'Attackers use executive authority, secrecy, and urgency to bypass standard financial or data verification controls.',
      recommendedAction: 'Verify the request out-of-band via a known internal phone number or directory before acting.',
    });
  });

  return list;
}

function buildChecksStatus(scan: ScanDetail) {
  const tel = scan.telemetry || {};
  const passed: string[] = [];
  const detected: string[] = [];
  const inconclusive: string[] = [];
  const notPerformed: string[] = [];

  // Identity
  const idStatus = tel.identity_analysis?.analysis_status;
  const idFindings = (tel.identity_analysis?.findings || []).filter(
    (f: any) => f.indicator !== 'EMPTY_RETURN_PATH'
  );
  if (idStatus === 'FAILED') {
    notPerformed.push('Sender Identity & Organizational Alignment (Subsystem failed)');
  } else if (idFindings.length > 0) {
    detected.push(`Sender / Organizational Identity (${idFindings.length} finding(s))`);
  } else if (idStatus === 'COMPLETED') {
    passed.push('Sender Identity & Organizational Alignment (No anomalies detected)');
  } else {
    notPerformed.push('Sender Identity Analysis (Not evaluated)');
  }

  // Auth protocols
  const auth = tel.auth_protocols || {};
  const spf = String(auth.spf_status || 'NOT_EVALUATED');
  const dkim = String(auth.dkim_status || 'NOT_EVALUATED');
  const dmarc = String(auth.dmarc_status || 'NOT_EVALUATED');

  const classifyProto = (name: string, val: string) => {
    if (val === 'PASS') passed.push(`${name}: PASS`);
    else if (val === 'FAIL') detected.push(`${name}: FAIL`);
    else if (['SOFTFAIL', 'INDETERMINATE', 'PERMERROR', 'TEMPERROR', 'NEUTRAL'].includes(val)) {
      inconclusive.push(`${name}: ${val}`);
    } else {
      notPerformed.push(`${name}: ${val}`);
    }
  };
  classifyProto('SPF', spf);
  classifyProto('DKIM', dkim);
  classifyProto('DMARC', dmarc);

  // URLs
  const urlStatus = tel.url_analysis?.analysis_status;
  const urlHigh = tel.url_analysis?.highest_severity;
  if (urlStatus === 'FAILED') {
    notPerformed.push('URL Security Analysis (Subsystem failed)');
  } else if (urlHigh === 'MALICIOUS' || urlHigh === 'SUSPICIOUS') {
    detected.push(`URL Security Analysis (${urlHigh})`);
  } else if (urlStatus === 'COMPLETED') {
    passed.push(`URL Security Analysis (${tel.url_analysis?.total_urls_scanned ?? 0} URL(s) checked, none flagged)`);
  } else {
    notPerformed.push('URL Security Analysis (Not evaluated)');
  }

  // Attachments
  const attStatus = tel.attachment_analysis?.analysis_status;
  const attHigh = tel.attachment_analysis?.highest_severity;
  if (attStatus === 'FAILED') {
    notPerformed.push('Attachment Forensics (Subsystem failed)');
  } else if (attHigh === 'MALICIOUS' || attHigh === 'SUSPICIOUS') {
    detected.push(`Attachment Forensics (${attHigh})`);
  } else if (attStatus === 'COMPLETED') {
    passed.push(`Attachment Forensics (${tel.attachment_analysis?.total_attachments ?? 0} attachment(s) checked, none flagged)`);
  } else {
    notPerformed.push('Attachment Forensics (Not evaluated)');
  }

  // Deferred / unsupported capabilities from RiskEngine
  const unsupported: string[] = tel.risk_assessment?.unsupported_capabilities || [];
  unsupported.forEach((cap) => notPerformed.push(cap));

  return { passed, detected, inconclusive, notPerformed };
}

function getVerdictExplanation(tier: RiskTier, findings: StructuredFinding[]): string {
  if (tier === 'CLEAN') {
    return 'No configured threat indicators were detected across sender identity, URLs, or attachments. Continue normal email precautions—a CLEAN verdict is not a guarantee of complete safety.';
  }
  if (tier === 'SUSPICIOUS') {
    const titles = findings.map((f) => f.title).slice(0, 3).join('; ');
    return `This email was classified as SUSPICIOUS because MailSentra detected anomaly indicators (${titles || 'identity or protocol discrepancies'}) that require human verification before trusting or acting on the message.`;
  }
  const strong = findings
    .filter((f) => f.severity === 'MALICIOUS')
    .map((f) => f.title)
    .slice(0, 3)
    .join('; ');
  return `This email was classified as MALICIOUS due to high-confidence threat indicators (${strong || 'corroborated malicious artifacts or policy failures'}). Do not interact with its links or attachments.`;
}

export const ExplainableVerdictPanel: React.FC<ExplainableVerdictPanelProps> = ({ scan }) => {
  const [expandedFindingIds, setExpandedFindingIds] = useState<Set<string>>(new Set());
  const findings = buildStructuredFindings(scan);
  const checks = buildChecksStatus(scan);
  const signals: string[] = scan.telemetry?.risk_assessment?.contributing_signals || [];

  const toggleExpand = (id: string) => {
    setExpandedFindingIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  // Context-aware analyst recommendations
  const contextActions = Array.from(new Set(findings.map((f) => f.recommendedAction)));
  if (contextActions.length === 0) {
    contextActions.push('No specific threat indicators were detected; continue normal email precautions.');
  }

  const tierStyles =
    scan.risk_tier === 'MALICIOUS'
      ? {
          border: 'border-rose-500/40',
          bg: 'bg-rose-950/25',
          badge: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
          text: 'text-rose-300',
          icon: <ShieldAlert className="w-5 h-5 text-rose-400" />,
        }
      : scan.risk_tier === 'SUSPICIOUS'
      ? {
          border: 'border-amber-500/40',
          bg: 'bg-amber-950/25',
          badge: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
          text: 'text-amber-300',
          icon: <AlertTriangle className="w-5 h-5 text-amber-400" />,
        }
      : {
          border: 'border-emerald-500/40',
          bg: 'bg-emerald-950/20',
          badge: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
          text: 'text-emerald-300',
          icon: <ShieldCheck className="w-5 h-5 text-emerald-400" />,
        };

  return (
    <motion.div
      variants={staggerContainerVariants}
      initial="hidden"
      animate="visible"
      className="space-y-6"
    >
      {/* 1. Explainable Verdict Overview */}
      <motion.div
        variants={staggerItemVariants}
        className={`soc-glass rounded-2xl p-5 border ${tierStyles.border} space-y-5`}
      >
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="flex items-center space-x-3">
            {tierStyles.icon}
            <div>
              <h2 className="text-base font-bold text-white">Why This Verdict?</h2>
              <p className="text-xs text-slate-400">
                Traceable explanation from MailSentra RiskEngine &amp; active detection modules
              </p>
            </div>
          </div>
          <div className="flex items-center space-x-3">
            <span className="text-xs font-mono text-slate-300">
              Risk Score:{' '}
              <strong className="text-white">
                <AnimatedCounter value={scan.risk_score} decimals={1} />
              </strong>{' '}
              / 100
            </span>
            <motion.span
              initial={{ scale: 0.9, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ duration: 0.22, ease: SOC_EASE }}
              className={`px-2.5 py-1 rounded-lg border text-xs font-mono font-bold ${tierStyles.badge}`}
            >
              {scan.risk_tier}
            </motion.span>
          </div>
        </div>

        {/* Human-readable explanation */}
        <div className={`p-4 rounded-xl border ${tierStyles.border} ${tierStyles.bg} text-xs leading-relaxed ${tierStyles.text}`}>
          {getVerdictExplanation(scan.risk_tier, findings)}
        </div>

        {/* Categorized Findings */}
        <div className="space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Detection Findings ({findings.length})
          </h3>
          {findings.length === 0 ? (
            <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 text-xs text-slate-400">
              No suspicious or malicious findings were triggered by the active detection modules.
            </div>
          ) : (
            <div className="space-y-2.5">
              {findings.map((f) => {
                const isOpen = expandedFindingIds.has(f.id);
                const CatIcon =
                  f.category === 'Organizational Identity'
                    ? Building2
                    : f.category === 'Sender & Header Identity'
                    ? UserCheck
                    : f.category === 'Email Authentication'
                    ? Lock
                    : f.category === 'URL & Domain'
                    ? Link2
                    : Paperclip;
                const sevClass =
                  f.severity === 'MALICIOUS'
                    ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                    : f.severity === 'SUSPICIOUS'
                    ? 'bg-amber-500/20 text-amber-300 border-amber-500/40'
                    : 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40';

                return (
                  <motion.div
                    key={f.id}
                    layout="position"
                    className="rounded-xl bg-slate-950/75 border border-slate-800 overflow-hidden"
                  >
                    <motion.button
                      type="button"
                      whileTap={{ scale: 0.995 }}
                      onClick={() => toggleExpand(f.id)}
                      className="w-full p-3.5 flex items-center justify-between gap-3 text-left hover:bg-slate-900/60 transition-colors"
                    >
                      <div className="flex items-center space-x-3 min-w-0">
                        <CatIcon className="w-4 h-4 text-cyan-400 flex-shrink-0" />
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-white truncate">{f.title}</div>
                          <div className="text-[11px] font-mono text-slate-400 truncate">
                            {f.category} • {f.module}
                          </div>
                        </div>
                      </div>
                      <div className="flex items-center space-x-2 flex-shrink-0">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${sevClass}`}>
                          {f.severity}
                        </span>
                        <motion.span
                          animate={{ rotate: isOpen ? 180 : 0 }}
                          transition={{ duration: 0.2, ease: SOC_EASE }}
                          className="inline-flex"
                        >
                          <ChevronDown className="w-4 h-4 text-slate-400" />
                        </motion.span>
                      </div>
                    </motion.button>

                    <AnimatePresence initial={false}>
                      {isOpen && (
                        <motion.div
                          key="content"
                          variants={collapseVariants}
                          initial="collapsed"
                          animate="expanded"
                          exit="collapsed"
                          className="border-t border-slate-800/80"
                        >
                          <div className="px-4 pb-4 pt-2 space-y-2 text-xs text-slate-300">
                            <div>
                              <span className="text-slate-400 font-semibold">Explanation: </span>
                              <span>{f.explanation}</span>
                            </div>
                            <div>
                              <span className="text-slate-400 font-semibold">Observed Evidence: </span>
                              <span className="font-mono text-cyan-300 break-all">{f.evidence}</span>
                            </div>
                            <div>
                              <span className="text-slate-400 font-semibold">Why It Matters: </span>
                              <span>{f.whyItMatters}</span>
                            </div>
                          </div>
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </motion.div>
                );
              })}
            </div>
          )}
        </div>

        {/* RiskEngine Contributing Signals (only what backend actually emitted) */}
        {signals.length > 0 && (
          <div className="space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
              RiskEngine Contributing Signals ({signals.length})
            </h3>
            <ul className="space-y-1.5 text-xs font-mono text-slate-300 bg-slate-950/70 p-3.5 rounded-xl border border-slate-800">
              {signals.map((sig, i) => (
                <li key={i} className="break-words">• {sig}</li>
              ))}
            </ul>
          </div>
        )}

        {/* Passed, Inconclusive, and Not Performed Checks */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="p-3.5 rounded-xl bg-slate-950/60 border border-emerald-500/20 space-y-1.5">
            <div className="flex items-center space-x-1.5 font-semibold text-emerald-400">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Passed Checks ({checks.passed.length})</span>
            </div>
            <ul className="space-y-1 text-[11px] text-slate-300">
              {checks.passed.length === 0 ? <li>None recorded</li> : checks.passed.map((c, i) => <li key={i}>• {c}</li>)}
            </ul>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950/60 border border-amber-500/20 space-y-1.5">
            <div className="flex items-center space-x-1.5 font-semibold text-amber-400">
              <HelpCircle className="w-3.5 h-3.5" />
              <span>Inconclusive ({checks.inconclusive.length})</span>
            </div>
            <ul className="space-y-1 text-[11px] text-slate-300">
              {checks.inconclusive.length === 0 ? <li>None</li> : checks.inconclusive.map((c, i) => <li key={i}>• {c}</li>)}
            </ul>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950/60 border border-slate-700/60 space-y-1.5">
            <div className="flex items-center space-x-1.5 font-semibold text-slate-400">
              <MinusCircle className="w-3.5 h-3.5" />
              <span>Not Performed ({checks.notPerformed.length})</span>
            </div>
            <ul className="space-y-1 text-[11px] text-slate-400">
              {checks.notPerformed.length === 0 ? <li>None</li> : checks.notPerformed.map((c, i) => <li key={i}>• {c}</li>)}
            </ul>
          </div>
        </div>

        {/* Context-Aware Analyst Actions */}
        <div className="p-3.5 rounded-xl bg-slate-950/60 border border-cyan-500/20 space-y-1.5">
          <div className="flex items-center space-x-1.5 text-xs font-semibold text-cyan-300">
            <Info className="w-3.5 h-3.5" />
            <span>Recommended Analyst Actions</span>
          </div>
          <ul className="space-y-1 text-xs text-slate-300">
            {contextActions.map((act, idx) => (
              <li key={idx}>• {act}</li>
            ))}
          </ul>
        </div>
      </motion.div>

      {/* 2. Dedicated "What Should You Do?" User Guidance Panel */}
      <motion.div
        variants={staggerItemVariants}
        className={`soc-glass rounded-2xl p-5 border ${tierStyles.border} space-y-4`}
      >
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center space-x-2.5">
            <LifeBuoy className={`w-5 h-5 ${tierStyles.text}`} />
            <div>
              <h2 className="text-base font-bold text-white">What Should You Do?</h2>
              <p className="text-xs text-slate-400">
                Practical safety steps for recipients based on this email&apos;s {scan.risk_tier} verdict
              </p>
            </div>
          </div>
          <span className={`px-2.5 py-0.5 rounded border text-[10px] font-mono font-bold ${tierStyles.badge}`}>
            {scan.risk_tier} GUIDANCE
          </span>
        </div>

        {/* Immediate Precautions */}
        <div className={`p-4 rounded-xl border ${tierStyles.border} ${tierStyles.bg} space-y-2`}>
          <h3 className={`text-xs font-bold uppercase tracking-wider ${tierStyles.text}`}>
            Immediate Precautions
          </h3>
          {scan.risk_tier === 'CLEAN' && (
            <ul className="space-y-1.5 text-xs text-slate-200 list-disc list-inside">
              <li>No configured threat indicators were detected.</li>
              <li>You may proceed with normal email precautions.</li>
              <li>Verify unexpected requests for money, credentials, or sensitive information independently.</li>
              <li>A CLEAN verdict does not guarantee that an email is completely safe.</li>
            </ul>
          )}
          {scan.risk_tier === 'SUSPICIOUS' && (
            <ol className="space-y-1.5 text-xs text-slate-200 list-decimal list-inside">
              <li>Do not click links or open attachments until the email is verified.</li>
              <li>Verify the sender using an independently trusted contact method.</li>
              <li>Check whether the message was expected and whether its context makes sense.</li>
              <li>Do not share passwords, OTPs, financial details, or sensitive information.</li>
              <li>Report the email to the organization&apos;s IT/security team through its approved process.</li>
              <li>Wait for verification before taking the requested action.</li>
            </ol>
          )}
          {scan.risk_tier === 'MALICIOUS' && (
            <ol className="space-y-1.5 text-xs text-slate-200 list-decimal list-inside">
              <li>Do not click links, open attachments, reply, or provide information.</li>
              <li>Report the email immediately to the IT/security team.</li>
              <li>Use the organization&apos;s approved phishing-reporting procedure.</li>
              <li>Quarantine or delete the email according to organizational policy.</li>
              <li>Do not forward the email casually to other people.</li>
              <li>If a link was clicked or an attachment was opened, inform IT/security immediately.</li>
              <li>If credentials were entered, change them using a trusted device and contact IT/security for account review.</li>
              <li>If financial information was submitted, contact the relevant bank or financial institution through its official channel.</li>
            </ol>
          )}
        </div>

        {/* Already Interacted Subsection */}
        <div className="p-4 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2.5">
          <h3 className="text-xs font-bold uppercase tracking-wider text-cyan-300">
            Already Interacted With This Email?
          </h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs text-slate-300">
            <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
              <strong className="text-white block mb-0.5">Clicked a link:</strong>
              Stop interacting with the page, close it, and report the incident to IT/security.
            </div>
            <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
              <strong className="text-white block mb-0.5">Opened an attachment:</strong>
              Stop interacting with the file and notify IT/security. Do not attempt to execute or investigate it yourself.
            </div>
            <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
              <strong className="text-white block mb-0.5">Entered a password or OTP:</strong>
              Contact IT/security immediately and change affected credentials through a trusted device and official website.
            </div>
            <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
              <strong className="text-white block mb-0.5">Shared financial information:</strong>
              Contact the relevant financial institution immediately through its official channel.
            </div>
            <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 md:col-span-2">
              <strong className="text-white block mb-0.5">Only received the email:</strong>
              Do not interact with it; report and quarantine it according to organizational policy.
            </div>
          </div>
        </div>
      </motion.div>
    </motion.div>
  );
};
