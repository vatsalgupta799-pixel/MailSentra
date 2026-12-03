import React, { useEffect, useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import api from '../services/api';
import { SecurityAlert, AlertStatus } from '../types';
import {
  ShieldAlert,
  Filter,
  Search,
  RefreshCw,
  Clock,
  ChevronRight,
  AlertTriangle,
  CheckCircle2,
  Flame,
} from 'lucide-react';
import { buttonTapProps, staggerContainerVariants, SOC_EASE } from '../components/motion/SocMotion';
import { SocEmptyState, SocKpiCard, SocPageHeader, SocStatusBadge } from '../components/ui/SocPrimitives';

interface AlertsProps {
  onSelectScan?: (scanId: number) => void;
  onNavigateTab?: (tab: string) => void;
}

export const Alerts: React.FC<AlertsProps> = ({ onSelectScan, onNavigateTab }) => {
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [updatingId, setUpdatingId] = useState<number | null>(null);

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const url = statusFilter === 'ALL' ? '/alerts?limit=50' : `/alerts?status=${statusFilter}&limit=50`;
      const res = await api.get<SecurityAlert[]>(url);
      setAlerts(res.data || []);
      setError(null);
    } catch (err: any) {
      setError(err?.response?.data?.detail || 'Failed to load security alerts from backend API.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [statusFilter]);

  const handleUpdateStatus = async (alertId: number, newStatus: AlertStatus) => {
    setUpdatingId(alertId);
    try {
      const res = await api.patch<SecurityAlert>(`/alerts/${alertId}/status`, { status: newStatus });
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? res.data : a)));
    } catch (err: any) {
      setError(`Failed to update alert status: ${err?.response?.data?.detail || err.message}`);
    } finally {
      setUpdatingId(null);
    }
  };

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      if (!q) return true;
      return (
        (a.title || '').toLowerCase().includes(q) ||
        (a.description || '').toLowerCase().includes(q) ||
        a.id.toString().includes(q) ||
        (a.scan_id ? a.scan_id.toString().includes(q) : false)
      );
    });
  }, [alerts, searchQuery]);

  const metrics = useMemo(() => {
    const open = alerts.filter((a) => a.status === 'OPEN' || a.status === 'IN_TRIAGE').length;
    const critical = alerts.filter((a) => a.severity === 'CRITICAL').length;
    const high = alerts.filter((a) => a.severity === 'HIGH').length;
    const resolved = alerts.filter((a) => a.status === 'RESOLVED' || a.status === 'FALSE_POSITIVE').length;
    return { open, critical, high, resolved };
  }, [alerts]);

  return (
    <div className="space-y-5 font-sans max-w-[1600px] mx-auto">
      <SocPageHeader
        title="Alerts & Incident Response"
        subtitle="Triage and resolve high-risk security notifications generated from MALICIOUS or high-score detections"
        icon={ShieldAlert}
        badge={`${alerts.length} LOADED`}
        actions={
          <motion.button
            type="button"
            onClick={fetchAlerts}
            disabled={loading}
            {...buttonTapProps}
            className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-medium transition-colors border border-slate-700"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            <span>Reload Alerts</span>
          </motion.button>
        }
      />

      <motion.div
        variants={staggerContainerVariants}
        initial="hidden"
        animate="visible"
        className="grid grid-cols-2 lg:grid-cols-4 gap-3"
      >
        <SocKpiCard label="Active / In Triage" value={metrics.open} meta="Unresolved incidents" icon={ShieldAlert} tone="sky" loading={loading} />
        <SocKpiCard label="Critical Severity" value={metrics.critical} meta="Score ≥ 85.0" icon={Flame} tone="rose" loading={loading} />
        <SocKpiCard label="High Severity" value={metrics.high} meta="Score ≥ 70.0" icon={AlertTriangle} tone="amber" loading={loading} />
        <SocKpiCard label="Resolved / Closed" value={metrics.resolved} meta="Completed triage" icon={CheckCircle2} tone="emerald" loading={loading} />
      </motion.div>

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

      {/* Filter & Search Bar */}
      <div className="bg-[#0c1222] border border-slate-800/90 rounded-xl p-3.5 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search alerts by title, description, or scan ID..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-sky-500 transition-colors"
          />
        </div>

        <div className="flex items-center space-x-2">
          <Filter className="w-4 h-4 text-slate-500" />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter alert status"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-sky-500"
          >
            <option value="ALL">All Statuses</option>
            <option value="OPEN">Open Only</option>
            <option value="IN_TRIAGE">In Triage</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>
        </div>
      </div>

      {/* Alerts List */}
      <div className="space-y-3">
        <AnimatePresence mode="popLayout">
          {filteredAlerts.length === 0 ? (
            <motion.div key="alerts-empty" initial={{ opacity: 0 }} animate={{ opacity: 1 }} exit={{ opacity: 0 }}>
              <SocEmptyState
                icon={ShieldAlert}
                title={loading ? 'Loading security alerts...' : 'No active security alerts'}
                description={
                  loading
                    ? 'Querying /api/v1/alerts...'
                    : 'No persisted alerts match your current filter. High-risk detections (MALICIOUS or risk score >= 70) automatically create triage incidents here.'
                }
              />
            </motion.div>
          ) : (
            filteredAlerts.map((alert, idx) => {
              const isCrit = alert.severity === 'CRITICAL';
              const isHigh = alert.severity === 'HIGH';

              return (
                <motion.div
                  key={alert.id}
                  layout="position"
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -4 }}
                  transition={{ delay: Math.min(idx * 0.03, 0.2), duration: 0.2, ease: SOC_EASE }}
                  className="bg-[#0c1222] border border-slate-800/90 hover:border-slate-700 rounded-xl p-4 sm:p-5 transition-colors space-y-3"
                >
                  <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                    <div className="flex items-start space-x-3">
                      <div
                        className={`p-2 rounded-lg border mt-0.5 ${
                          isCrit
                            ? 'bg-rose-500/10 text-rose-400 border-rose-500/25'
                            : isHigh
                            ? 'bg-amber-500/10 text-amber-400 border-amber-500/25'
                            : 'bg-sky-500/10 text-sky-400 border-sky-500/25'
                        }`}
                      >
                        <ShieldAlert className="w-4 h-4" />
                      </div>

                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-sm text-slate-100">{alert.title}</span>
                          <SocStatusBadge value={alert.severity} />
                          <SocStatusBadge value={alert.status} />
                        </div>
                        <div className="text-xs text-slate-400 flex flex-wrap items-center gap-2">
                          <span className="inline-flex items-center space-x-1">
                            <Clock className="w-3.5 h-3.5 text-slate-500" />
                            <span>{new Date(alert.created_at).toLocaleString()}</span>
                          </span>
                          {alert.scan_id && (
                            <span className="font-mono text-sky-400">• Scan #{alert.scan_id}</span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      {alert.scan_id && onSelectScan && onNavigateTab && (
                        <motion.button
                          type="button"
                          onClick={() => {
                            onSelectScan(alert.scan_id!);
                            onNavigateTab('scans');
                          }}
                          {...buttonTapProps}
                          className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-sky-300 rounded-lg text-xs font-medium transition-colors border border-slate-700 inline-flex items-center space-x-1"
                        >
                          <span>Inspect Scan</span>
                          <ChevronRight className="w-3.5 h-3.5" />
                        </motion.button>
                      )}

                      <select
                        value={alert.status}
                        disabled={updatingId === alert.id}
                        onChange={(e) => handleUpdateStatus(alert.id, e.target.value as AlertStatus)}
                        aria-label={`Update status for alert ${alert.id}`}
                        className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-sky-500"
                      >
                        <option value="OPEN">Mark Open</option>
                        <option value="IN_TRIAGE">Mark In Triage</option>
                        <option value="RESOLVED">Mark Resolved</option>
                        <option value="FALSE_POSITIVE">Mark False Positive</option>
                      </select>
                    </div>
                  </div>

                  <div className="text-xs text-slate-300 bg-slate-950/70 p-3 rounded-lg border border-slate-800/80 leading-relaxed">
                    {alert.description}
                  </div>

                  {alert.indicators && Object.keys(alert.indicators).length > 0 && (
                    <div className="text-[11px] text-slate-400 font-mono space-y-1 bg-slate-950/50 p-2.5 rounded-lg border border-slate-800/70">
                      <span className="text-slate-300 font-semibold block">Supporting Evidence:</span>
                      <div>
                        Tier: <span className="text-rose-400">{String(alert.indicators.risk_tier || 'N/A')}</span> | Score:{' '}
                        <span className="text-rose-400">{String(alert.indicators.risk_score || 'N/A')}</span>
                      </div>
                      {Array.isArray(alert.indicators.signals) && alert.indicators.signals.length > 0 && (
                        <ul className="list-disc list-inside space-y-0.5 text-slate-400">
                          {alert.indicators.signals.map((sig: string, i: number) => (
                            <li key={i} className="truncate">{sig}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </motion.div>
              );
            })
          )}
        </AnimatePresence>
      </div>
    </div>
  );
};
