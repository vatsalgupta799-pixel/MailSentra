import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as THREE from 'three';
import { motion, AnimatePresence } from 'motion/react';
import api from '../services/api';
import { ScanIncident, ScanDetail } from '../types';
import {
  Network,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Info,
  Link2,
  Paperclip,
  Mail,
  Search,
  Globe,
  Server,
  Hash,
  RefreshCw,
} from 'lucide-react';
import { buttonTapProps, SOC_EASE } from '../components/motion/SocMotion';

interface ThreatIntelProps {
  forceFallback?: boolean;
  onSelectScan?: (scanId: number) => void;
}

interface GraphNode {
  id: string;
  label: string;
  kind: 'sender' | 'recipient' | 'domain' | 'org' | 'url' | 'attachment';
  relationType: 'observed' | 'inferred';
  color: number;
}

type IocType = 'DOMAIN' | 'URL' | 'IP' | 'HASH' | 'INFERRED';

interface CorrelatedIoc {
  key: string;
  value: string;
  type: IocType;
  relation: 'observed' | 'inferred';
  context: string;
  scanRefs: { id: number; tier: string; score: number; subject: string }[];
  maxScore: number;
}

export const ThreatIntel: React.FC<ThreatIntelProps> = ({ forceFallback = false, onSelectScan }) => {
  const [scans, setScans] = useState<ScanIncident[]>([]);
  const [detailsMap, setDetailsMap] = useState<Record<number, ScanDetail>>({});
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [iocSearch, setIocSearch] = useState('');
  const [iocTypeFilter, setIocTypeFilter] = useState<string>('ALL');
  const [repeatedOnly, setRepeatedOnly] = useState(false);
  const mountRef = useRef<HTMLDivElement | null>(null);

  const loadThreatIntel = async () => {
    setLoading(true);
    try {
      const res = await api.get<ScanIncident[]>('/scans?limit=25');
      const list = [...(res.data || [])].sort((a, b) => a.id - b.id);
      setScans(list);
      if (list.length > 0 && !selectedId) {
        const preferred = list.find((s) => s.risk_tier !== 'CLEAN' && s.risk_tier !== 'PENDING') || list[0];
        setSelectedId(preferred.id);
      }

      // Fetch full ScanDetail telemetry for cross-scan IOC correlation
      const settled = await Promise.allSettled(
        list.slice(0, 25).map((s) => api.get<ScanDetail>(`/scans/${s.id}`))
      );
      const map: Record<number, ScanDetail> = {};
      settled.forEach((r) => {
        if (r.status === 'fulfilled' && r.value?.data) {
          map[r.value.data.id] = r.value.data;
        }
      });
      setDetailsMap(map);
      setError(null);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to load scans for Threat Intelligence correlation.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadThreatIntel();
  }, []);

  const detail = selectedId ? detailsMap[selectedId] || null : null;

  // Cross-scan IOC inventory & frequency correlation from real ScanDetail telemetry
  const correlatedIocs: CorrelatedIoc[] = useMemo(() => {
    const map = new Map<string, CorrelatedIoc>();

    const addIoc = (
      type: IocType,
      value: string,
      relation: 'observed' | 'inferred',
      context: string,
      scan: ScanDetail
    ) => {
      const cleanVal = value.trim();
      if (!cleanVal) return;
      const key = `${type}:${cleanVal.toLowerCase()}`;
      const existing = map.get(key) || {
        key,
        value: cleanVal,
        type,
        relation,
        context,
        scanRefs: [],
        maxScore: 0,
      };
      if (!existing.scanRefs.some((r) => r.id === scan.id)) {
        existing.scanRefs.push({
          id: scan.id,
          tier: scan.risk_tier,
          score: scan.risk_score,
          subject: scan.subject || 'Untitled',
        });
        existing.maxScore = Math.max(existing.maxScore, scan.risk_score);
      }
      map.set(key, existing);
    };

    Object.values(detailsMap).forEach((s) => {
      const tel = s.telemetry || {};

      // Observed sender domains
      const fromDom = tel.from_sender?.domain || (s.sender && s.sender.includes('@') ? s.sender.split('@')[1] : '');
      if (fromDom) addIoc('DOMAIN', fromDom, 'observed', 'From header domain', s);

      const replyDom = tel.reply_to?.domain;
      if (replyDom && replyDom !== fromDom) addIoc('DOMAIN', replyDom, 'observed', 'Reply-To domain', s);

      if (typeof tel.return_path === 'string' && tel.return_path.includes('@')) {
        const rpDom = tel.return_path.split('@')[1]?.replace(/[<>]/g, '');
        if (rpDom) addIoc('DOMAIN', rpDom, 'observed', 'Return-Path envelope domain', s);
      }

      // Observed URLs
      (tel.urls || []).forEach((u: any) => {
        const defanged = u.defanged_url || u.normalized_url || u.original_url;
        if (defanged) addIoc('URL', defanged, 'observed', u.source_location || 'Email body', s);
      });

      // Observed IP addresses from Received hops
      (tel.received_hops || []).forEach((hop: any) => {
        if (hop.ip && hop.ip !== 'none') {
          addIoc('IP', String(hop.ip), 'observed', `Received hop #${hop.hop_number ?? '?'}`, s);
        }
      });

      // Observed Attachment SHA-256 hashes
      (tel.attachments || []).forEach((att: any) => {
        if (att.sha256_hash) {
          addIoc('HASH', att.sha256_hash, 'observed', `Attachment: ${att.filename || 'unnamed'}`, s);
        }
      });

      // Inferred analytical indicators
      (tel.identity_analysis?.findings || []).forEach((f: any) => {
        if (f.indicator && f.indicator !== 'EMPTY_RETURN_PATH') {
          const label = f.target_name ? `${f.indicator} (${f.target_name})` : f.indicator;
          addIoc('INFERRED', label, 'inferred', 'SenderIdentityAnalyzer', s);
        }
      });
    });

    return Array.from(map.values()).sort(
      (a, b) => b.scanRefs.length - a.scanRefs.length || b.maxScore - a.maxScore
    );
  }, [detailsMap]);

  const filteredIocs = useMemo(() => {
    const q = iocSearch.trim().toLowerCase();
    return correlatedIocs.filter((item) => {
      const matchesType = iocTypeFilter === 'ALL' || item.type === iocTypeFilter;
      const matchesRep = !repeatedOnly || item.scanRefs.length > 1;
      const matchesQ =
        !q ||
        item.value.toLowerCase().includes(q) ||
        item.context.toLowerCase().includes(q) ||
        item.scanRefs.some((r) => `#${r.id}`.includes(q) || r.subject.toLowerCase().includes(q));
      return matchesType && matchesRep && matchesQ;
    });
  }, [correlatedIocs, iocSearch, iocTypeFilter, repeatedOnly]);

  const repeatedCount = useMemo(
    () => correlatedIocs.filter((i) => i.scanRefs.length > 1).length,
    [correlatedIocs]
  );
  const inferredCount = useMemo(
    () => correlatedIocs.filter((i) => i.relation === 'inferred').length,
    [correlatedIocs]
  );

  // Build graph nodes strictly from selected ScanDetail telemetry
  const nodes: GraphNode[] = useMemo(() => {
    if (!detail) return [];
    const tel = detail.telemetry || {};
    const list: GraphNode[] = [];

    const senderAddr = detail.sender || tel.from_sender?.address || 'Unknown Sender';
    list.push({ id: 'sender', label: senderAddr, kind: 'sender', relationType: 'observed', color: 0x38bdf8 });

    const senderDomain = tel.from_sender?.domain || (senderAddr.includes('@') ? senderAddr.split('@')[1] : '');
    if (senderDomain) {
      list.push({ id: 'domain', label: senderDomain, kind: 'domain', relationType: 'observed', color: 0x818cf8 });
    }

    const recipients = tel.to_recipients || [];
    if (recipients.length > 0) {
      list.push({
        id: 'recipient',
        label: recipients[0].address || recipients[0].raw || 'Recipient',
        kind: 'recipient',
        relationType: 'observed',
        color: 0x10b981,
      });
    }

    (tel.identity_analysis?.findings || []).forEach((f: any, idx: number) => {
      if (f.indicator === 'ORGANIZATIONAL_IDENTITY_MISMATCH' || f.indicator?.includes('IMPERSONATION') || f.indicator?.includes('MISMATCH')) {
        list.push({
          id: `org-${idx}`,
          label: `${f.indicator}${f.target_name ? `: ${f.target_name}` : ''}`,
          kind: 'org',
          relationType: 'inferred',
          color: 0xf59e0b,
        });
      }
    });

    (tel.urls || []).slice(0, 4).forEach((u: any, idx: number) => {
      const urlFindings = tel.url_analysis?.findings || [];
      const matched = urlFindings.find((f: any) => f.url === u.original_url || f.url === u.normalized_url);
      const sev = matched?.severity || 'SAFE';
      list.push({
        id: `url-${idx}`,
        label: u.defanged_url || u.original_url || 'URL',
        kind: 'url',
        relationType: 'observed',
        color: sev === 'MALICIOUS' ? 0xf43f5e : sev === 'SUSPICIOUS' ? 0xf59e0b : 0x22d3ee,
      });
    });

    (tel.attachments || []).slice(0, 3).forEach((a: any, idx: number) => {
      list.push({
        id: `att-${idx}`,
        label: a.filename || 'Attachment',
        kind: 'attachment',
        relationType: 'observed',
        color: 0x34d399,
      });
    });

    return list;
  }, [detail]);

  useEffect(() => {
    if (forceFallback || !mountRef.current || nodes.length === 0) return;

    const container = mountRef.current;
    const width = container.clientWidth || 520;
    const height = container.clientHeight || 300;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    } catch {
      return;
    }

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 100);
    camera.position.set(0, 0.4, 6.4);

    scene.add(new THREE.AmbientLight(0xcbd5e1, 0.9));
    const point = new THREE.PointLight(0x38bdf8, 1.8, 20);
    point.position.set(3, 3, 4);
    scene.add(point);

    const group = new THREE.Group();
    scene.add(group);

    const centerMesh = new THREE.Mesh(
      new THREE.SphereGeometry(0.42, 24, 24),
      new THREE.MeshPhongMaterial({ color: 0x0ea5e9, emissive: 0x0369a1 })
    );
    group.add(centerMesh);

    const total = nodes.length;
    nodes.forEach((n, idx) => {
      const angle = (idx / Math.max(total, 1)) * Math.PI * 2;
      const radius = 2.2;
      const x = Math.cos(angle) * radius;
      const y = Math.sin(angle * 1.5) * 0.65;
      const z = Math.sin(angle) * radius;

      const mesh = new THREE.Mesh(
        new THREE.SphereGeometry(0.22, 18, 18),
        new THREE.MeshPhongMaterial({ color: n.color, emissive: n.color, emissiveIntensity: 0.35 })
      );
      mesh.position.set(x, y, z);
      group.add(mesh);

      const lineGeo = new THREE.BufferGeometry().setFromPoints([
        new THREE.Vector3(0, 0, 0),
        new THREE.Vector3(x, y, z),
      ]);
      const lineMat =
        n.relationType === 'inferred'
          ? new THREE.LineDashedMaterial({ color: n.color, dashSize: 0.15, gapSize: 0.1, transparent: true, opacity: 0.75 })
          : new THREE.LineBasicMaterial({ color: n.color, transparent: true, opacity: 0.65 });
      const line = new THREE.Line(lineGeo, lineMat);
      if (n.relationType === 'inferred') line.computeLineDistances();
      group.add(line);
    });

    const prefersReduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    let animId = 0;
    const animate = () => {
      animId = requestAnimationFrame(animate);
      if (!prefersReduced) {
        group.rotation.y += 0.003;
      }
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(animId);
      renderer.dispose();
    };
  }, [nodes, detail, forceFallback]);

  return (
    <div className="space-y-5 font-sans max-w-[1600px] mx-auto">
      {/* Header */}
      <div className="soc-glass rounded-xl p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2">
            <Network className="w-4 h-4 text-sky-400" />
            <h1 className="text-lg font-semibold text-slate-100 tracking-tight">
              Threat Intelligence &amp; IOC Correlation
            </h1>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Cross-scan indicator inventory extracted exclusively from persisted email headers, URLs, attachments, and RiskEngine telemetry
          </p>
        </div>

        <div className="flex items-center space-x-2">
          <span className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-400">
            Local Telemetry Only (No External Feeds)
          </span>
          <motion.button
            type="button"
            onClick={loadThreatIntel}
            disabled={loading}
            {...buttonTapProps}
            className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            <span>Refresh</span>
          </motion.button>
        </div>
      </div>

      <AnimatePresence>
        {error && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.18, ease: SOC_EASE }}
            className="p-3.5 bg-rose-950/40 border border-rose-800/70 rounded-xl text-xs text-rose-200"
          >
            {error}
          </motion.div>
        )}
      </AnimatePresence>

      {/* Summary Metrics */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="soc-glass rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Scans Correlated</div>
          <div className="text-xl font-bold font-mono text-slate-100 mt-0.5">{Object.keys(detailsMap).length}</div>
        </div>
        <div className="soc-glass rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Unique Indicators</div>
          <div className="text-xl font-bold font-mono text-sky-300 mt-0.5">{correlatedIocs.length}</div>
        </div>
        <div className="soc-glass rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Repeated Cross-Scan IOCs</div>
          <div className="text-xl font-bold font-mono text-amber-300 mt-0.5">{repeatedCount}</div>
        </div>
        <div className="soc-glass rounded-xl p-3.5">
          <div className="text-[11px] text-slate-400">Inferred Analytical Signals</div>
          <div className="text-xl font-bold font-mono text-slate-200 mt-0.5">{inferredCount}</div>
        </div>
      </div>

      {/* IOC Inventory & Cross-Scan Correlation Table */}
      <div className="soc-glass rounded-xl p-4 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
            Observed &amp; Inferred Indicator Inventory ({filteredIocs.length})
          </h2>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
              <input
                type="text"
                value={iocSearch}
                onChange={(e) => setIocSearch(e.target.value)}
                placeholder="Search domain, URL, IP, hash, or scan #..."
                className="bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-sky-500 w-64"
              />
            </div>

            <select
              value={iocTypeFilter}
              onChange={(e) => setIocTypeFilter(e.target.value)}
              aria-label="Filter IOC type"
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300 focus:outline-none focus:border-sky-500"
            >
              <option value="ALL">All Indicator Types</option>
              <option value="DOMAIN">Sender Domains</option>
              <option value="URL">Extracted URLs</option>
              <option value="IP">IP Addresses</option>
              <option value="HASH">Attachment SHA-256</option>
              <option value="INFERRED">Inferred Findings</option>
            </select>

            <button
              type="button"
              onClick={() => setRepeatedOnly((v) => !v)}
              className={`px-2.5 py-1.5 rounded-lg text-xs font-mono border transition-colors ${
                repeatedOnly
                  ? 'bg-amber-500/15 border-amber-500/40 text-amber-300'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Repeated Only ({repeatedCount})
            </button>
          </div>
        </div>

        <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
          {filteredIocs.length === 0 ? (
            <div className="p-8 text-center text-xs text-slate-500">
              {loading ? 'Indexing persisted scan telemetry...' : 'No indicators match the active filter criteria.'}
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 font-mono text-[10px] uppercase sticky top-0">
                <tr>
                  <th className="p-2.5">Type</th>
                  <th className="p-2.5">Indicator Value</th>
                  <th className="p-2.5">Relation</th>
                  <th className="p-2.5">Freq</th>
                  <th className="p-2.5">Max Risk</th>
                  <th className="p-2.5">Related Scans</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredIocs.map((ioc) => (
                  <tr key={ioc.key} className="hover:bg-slate-900/60 transition-colors">
                    <td className="p-2.5 font-mono text-[10px]">
                      <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-300">
                        {ioc.type === 'DOMAIN' ? (
                          <Globe className="w-3 h-3 text-sky-400" />
                        ) : ioc.type === 'URL' ? (
                          <Link2 className="w-3 h-3 text-cyan-400" />
                        ) : ioc.type === 'IP' ? (
                          <Server className="w-3 h-3 text-indigo-400" />
                        ) : ioc.type === 'HASH' ? (
                          <Hash className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <AlertTriangle className="w-3 h-3 text-amber-400" />
                        )}
                        <span>{ioc.type}</span>
                      </span>
                    </td>
                    <td className="p-2.5 max-w-[340px]">
                      <div className="font-mono text-slate-100 truncate" title={ioc.value}>
                        {ioc.value}
                      </div>
                      <div className="text-[10px] text-slate-500">{ioc.context}</div>
                    </td>
                    <td className="p-2.5">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase ${
                          ioc.relation === 'inferred'
                            ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                            : 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                        }`}
                      >
                        {ioc.relation}
                      </span>
                    </td>
                    <td className="p-2.5 font-mono font-semibold text-slate-200">
                      {ioc.scanRefs.length}
                    </td>
                    <td className="p-2.5 font-mono font-semibold">
                      <span
                        className={
                          ioc.maxScore >= 70
                            ? 'text-rose-400'
                            : ioc.maxScore >= 30
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                        }
                      >
                        {ioc.maxScore.toFixed(1)}
                      </span>
                    </td>
                    <td className="p-2.5">
                      <div className="flex flex-wrap gap-1">
                        {ioc.scanRefs.slice(0, 5).map((r) => (
                          <button
                            key={r.id}
                            type="button"
                            onClick={() => {
                              setSelectedId(r.id);
                              onSelectScan?.(r.id);
                            }}
                            title={`Open Scan #${r.id}: ${r.subject} (${r.tier})`}
                            className="px-1.5 py-0.5 rounded bg-slate-800 hover:bg-sky-600/30 border border-slate-700 hover:border-sky-500/40 text-[10px] font-mono text-sky-300 transition-colors"
                          >
                            #{r.id}
                          </button>
                        ))}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Selected Scan Relationship Graph & Entity Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 soc-glass rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Scan Entity Relationship Graph
            </h2>
            <select
              value={selectedId ?? ''}
              onChange={(e) => setSelectedId(Number(e.target.value))}
              aria-label="Select scan for relationship graph"
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-white font-mono focus:outline-none focus:border-sky-500 max-w-xs"
            >
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  #{s.id} [{s.risk_tier}] — {(s.subject || 'Untitled').slice(0, 36)}
                </option>
              ))}
            </select>
          </div>

          <div className="h-[300px] rounded-lg bg-slate-950 border border-slate-800 relative overflow-hidden">
            {!loading && nodes.length > 0 && !forceFallback ? (
              <div ref={mountRef} className="w-full h-full" />
            ) : (
              <div className="w-full h-full flex flex-col items-center justify-center soc-cyber-grid p-6 text-center">
                <Network className="w-10 h-10 text-sky-400/70 mb-2" />
                <p className="text-xs text-slate-300 font-mono">
                  {loading ? 'Loading entity graph...' : '2D Tactical Relationship View Active'}
                </p>
              </div>
            )}
            <div className="absolute bottom-2.5 left-2.5 flex items-center space-x-4 px-2.5 py-1 rounded bg-slate-950/90 border border-slate-800 text-[10px] font-mono text-slate-300">
              <span>── Solid: Observed Evidence</span>
              <span>- - Dashed: Inferred Signal</span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-5 soc-glass rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Selected Scan Entities
            </h2>
            {detail && onSelectScan && (
              <motion.button
                onClick={() => onSelectScan(detail.id)}
                {...buttonTapProps}
                className="text-xs text-sky-400 hover:text-sky-300 underline"
              >
                Open Full Scan #{detail.id}
              </motion.button>
            )}
          </div>

          <div className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 text-[11px] text-slate-300 flex items-start space-x-2">
            <Info className="w-4 h-4 text-sky-400 flex-shrink-0 mt-0.5" />
            <span>
              Observed entities come from RFC 5322 headers, URLs, and attachments. External threat-feed reputation is not configured.
            </span>
          </div>

          <div className="space-y-1.5 max-h-[195px] overflow-y-auto pr-1">
            {nodes.map((n) => (
              <div
                key={n.id}
                className="p-2 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between gap-2 text-xs"
              >
                <div className="flex items-center space-x-2 min-w-0">
                  {n.kind === 'url' ? (
                    <Link2 className="w-3.5 h-3.5 text-cyan-400 flex-shrink-0" />
                  ) : n.kind === 'attachment' ? (
                    <Paperclip className="w-3.5 h-3.5 text-emerald-400 flex-shrink-0" />
                  ) : n.kind === 'org' ? (
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400 flex-shrink-0" />
                  ) : (
                    <Mail className="w-3.5 h-3.5 text-sky-400 flex-shrink-0" />
                  )}
                  <span className="font-mono text-slate-200 truncate">{n.label}</span>
                </div>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-mono uppercase flex-shrink-0 ${
                    n.relationType === 'inferred'
                      ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                      : 'bg-sky-500/15 text-sky-300 border border-sky-500/30'
                  }`}
                >
                  {n.relationType}
                </span>
              </div>
            ))}
          </div>

          {detail && (
            <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-xs">
              <span className="text-slate-400">Verdict:</span>
              <span className="inline-flex items-center space-x-1.5 font-mono font-bold text-white">
                {detail.risk_tier === 'MALICIOUS' ? (
                  <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                ) : detail.risk_tier === 'SUSPICIOUS' ? (
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                )}
                <span>
                  {detail.risk_tier} ({detail.risk_score.toFixed(1)})
                </span>
              </span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
