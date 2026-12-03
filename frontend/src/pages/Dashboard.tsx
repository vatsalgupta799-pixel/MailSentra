import React, { useEffect, useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import api from '../services/api';
import { DashboardStats, ScanIncident, HealthStatus, SecurityAlert } from '../types';
import type { HistoryFilterPreset } from '../App';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Mail,
  Activity,
  Flame,
  Clock,
  RefreshCw,
  ChevronRight,
  LogIn,
  ScanLine,
  Search,
  Server,
  Database,
  Bell,
  XCircle,
} from 'lucide-react';
import { clearToken, getDecodedToken, isAuthenticated, subscribeToAuthChange } from '../services/auth';
import { LoginModal } from '../components/LoginModal';
import {
  AnimatedCounter,
  buttonTapProps,
  staggerContainerVariants,
  staggerItemVariants,
  SOC_EASE,
} from '../components/motion/SocMotion';

interface DashboardProps {
  onSelectScan?: (scanId: number) => void;
  onNavigateTab?: (tab: string) => void;
  onNavigateHistory?: (preset?: HistoryFilterPreset) => void;
}

export const Dashboard: React.FC<DashboardProps> = ({
  onSelectScan,
  onNavigateTab,
  onNavigateHistory,
}) => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [scans, setScans] = useState<ScanIncident[]>([]);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const [isLoginModalOpen, setIsLoginModalOpen] = useState(false);
  const [authActive, setAuthActive] = useState(isAuthenticated());
  const [decoded, setDecoded] = useState(getDecodedToken());

  const fetchDashboardData = async (retryOnAuthError = true) => {
    setIsRefreshing(true);
    try {
      const healthPromise = api
        .get<HealthStatus>('/health')
        .then((r) => {
          setHealth(r.data);
          setBackendOnline(true);
        })
        .catch(() => {
          setHealth(null);
          setBackendOnline(false);
        });

      const alertsPromise = api
        .get<SecurityAlert[]>('/alerts?limit=50')
        .then((r) => setAlerts(r.data || []))
        .catch(() => setAlerts([]));

      const [statsRes, scansRes] = await Promise.all([
        api.get<DashboardStats>('/scans/stats'),
        api.get<ScanIncident[]>('/scans?limit=50'),
      ]);
      await Promise.all([healthPromise, alertsPromise]);

      setStats(statsRes.data);
      const sortedAscending = [...(scansRes.data || [])].sort((a, b) => a.id - b.id);
      setScans(sortedAscending);
      setLastRefreshed(new Date());
      setError(null);
    } catch (err: any) {
      const status = err?.response?.status;
      const detail = String(err?.response?.data?.detail || '');
      const isAuthFailure =
        status === 401 ||
        detail.toLowerCase().includes('token') ||
        detail.toLowerCase().includes('bearer');

      if (isAuthFailure) {
        clearToken('Authentication failure on dashboard fetch');
        if (retryOnAuthError) {
          return fetchDashboardData(false);
        }
        setError('Authentication required to access live SOC telemetry.');
      } else {
        setError(detail || 'Unable to reach backend telemetry endpoints. Verify FastAPI service on port 8000.');
      }
    } finally {
      setLoading(false);
      setIsRefreshing(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
    const unsub = subscribeToAuthChange((active) => {
      setAuthActive(active);
      setDecoded(getDecodedToken());
      fetchDashboardData();
    });
    const timer = setInterval(() => fetchDashboardData(), 30000);
    return () => {
      unsub();
      clearInterval(timer);
    };
  }, []);

  const total = stats?.total_scanned || 0;
  const cleanCount = stats?.clean_count || 0;
  const suspiciousCount = stats?.suspicious_count || 0;
  const maliciousCount = stats?.malicious_count || 0;
  const classifiedCount = stats?.classified_count ?? cleanCount + suspiciousCount + maliciousCount;
  const pendingCount = stats?.pending_count ?? Math.max(0, total - classifiedCount);
  const highRiskCount = stats?.high_risk_findings_count ?? 0;
  const detectionRate = stats?.threat_detection_rate ?? 0;

  const cleanPct = classifiedCount > 0 ? ((cleanCount / classifiedCount) * 100).toFixed(1) : '0.0';
  const suspiciousPct = classifiedCount > 0 ? ((suspiciousCount / classifiedCount) * 100).toFixed(1) : '0.0';
  const maliciousPct = classifiedCount > 0 ? ((maliciousCount / classifiedCount) * 100).toFixed(1) : '0.0';

  // Scan activity over time grouped by calendar day (from persisted scan records)
  const activityByDate = useMemo(() => {
    const map = new Map<string, { date: string; total: number; threats: number }>();
    scans.forEach((s) => {
      const d = new Date(s.created_at);
      const key = isNaN(d.getTime()) ? 'Unknown' : d.toISOString().slice(0, 10);
      const entry = map.get(key) || { date: key, total: 0, threats: 0 };
      entry.total += 1;
      if (s.risk_tier === 'SUSPICIOUS' || s.risk_tier === 'MALICIOUS') {
        entry.threats += 1;
      }
      map.set(key, entry);
    });
    return Array.from(map.values())
      .sort((a, b) => a.date.localeCompare(b.date))
      .slice(-7);
  }, [scans]);

  const maxDayTotal = useMemo(
    () => Math.max(1, ...activityByDate.map((d) => d.total)),
    [activityByDate]
  );

  // Risk score distribution across classified scans (excluding PENDING)
  const scoreBuckets = useMemo(() => {
    const classified = scans.filter((s) => s.risk_tier !== 'PENDING');
    const low = classified.filter((s) => s.risk_score < 30).length;
    const mid = classified.filter((s) => s.risk_score >= 30 && s.risk_score < 70).length;
    const high = classified.filter((s) => s.risk_score >= 70).length;
    const maxB = Math.max(1, low, mid, high);
    return [
      { label: '0–29 (Low)', count: low, pct: Math.round((low / maxB) * 100), color: 'bg-emerald-500' },
      { label: '30–69 (Elevated)', count: mid, pct: Math.round((mid / maxB) * 100), color: 'bg-amber-500' },
      { label: '70–100 (High)', count: high, pct: Math.round((high / maxB) * 100), color: 'bg-rose-500' },
    ];
  }, [scans]);

  // Alert severity & unresolved counts from real /alerts
  const alertSummary = useMemo(() => {
    const unresolved = alerts.filter((a) => a.status === 'OPEN' || a.status === 'IN_TRIAGE').length;
    const critical = alerts.filter((a) => a.severity === 'CRITICAL').length;
    const high = alerts.filter((a) => a.severity === 'HIGH').length;
    const medium = alerts.filter((a) => a.severity === 'MEDIUM').length;
    const low = alerts.filter((a) => a.severity === 'LOW').length;
    return { unresolved, critical, high, medium, low };
  }, [alerts]);

  return (
    <div className="space-y-5 font-sans max-w-[1600px] mx-auto">
      {/* Command Center Top Bar & Quick Actions */}
      <div className="soc-glass rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-2.5">
            <h1 className="text-lg font-semibold text-slate-100 tracking-tight">
              SOC Command Center
            </h1>
            <span className="px-2 py-0.5 text-[10px] font-mono font-semibold bg-sky-500/10 text-sky-300 border border-sky-500/25 rounded">
              LIVE TELEMETRY
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time inbound email threat posture, forensic triage queue, and persisted database metrics
            {lastRefreshed && (
              <span className="ml-2 font-mono text-[11px] text-slate-500">
                • Refreshed {lastRefreshed.toLocaleTimeString()}
              </span>
            )}
          </p>
        </div>

        {/* Quick Actions */}
        <div className="flex flex-wrap items-center gap-2">
          {onNavigateTab && (
            <motion.button
              type="button"
              onClick={() => onNavigateTab('scans')}
              {...buttonTapProps}
              className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium transition-colors"
            >
              <ScanLine className="w-3.5 h-3.5" />
              <span>Scan Email</span>
            </motion.button>
          )}
          {onNavigateHistory && (
            <>
              <motion.button
                type="button"
                onClick={() => onNavigateHistory()}
                {...buttonTapProps}
                className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition-colors"
              >
                <Search className="w-3.5 h-3.5 text-slate-400" />
                <span>Investigations</span>
              </motion.button>
              <motion.button
                type="button"
                onClick={() => onNavigateHistory({ verdict: 'SUSPICIOUS' })}
                {...buttonTapProps}
                className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/30 text-amber-300 text-xs font-medium transition-colors"
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                <span>Review Suspicious ({suspiciousCount})</span>
              </motion.button>
              <motion.button
                type="button"
                onClick={() => onNavigateHistory({ riskLevel: 'HIGH' })}
                {...buttonTapProps}
                className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/30 text-rose-300 text-xs font-medium transition-colors"
              >
                <Flame className="w-3.5 h-3.5" />
                <span>High-Risk ({highRiskCount})</span>
              </motion.button>
            </>
          )}
          <motion.button
            type="button"
            onClick={() => fetchDashboardData()}
            disabled={isRefreshing}
            {...buttonTapProps}
            className="inline-flex items-center space-x-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 text-xs font-medium transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-sky-400' : ''}`} />
            <span>Refresh</span>
          </motion.button>
        </div>
      </div>

      {/* Error Banner */}
      <AnimatePresence>
        {error && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.18, ease: SOC_EASE }}
            className="p-3.5 bg-rose-950/40 border border-rose-800/70 rounded-xl flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-rose-200"
          >
            <div className="flex items-center space-x-2">
              <XCircle className="w-4 h-4 text-rose-400 flex-shrink-0" />
              <span>{error}</span>
            </div>
            <div className="flex items-center space-x-3 flex-shrink-0">
              <button
                type="button"
                onClick={() => setIsLoginModalOpen(true)}
                className="inline-flex items-center space-x-1 px-2.5 py-1 bg-sky-600 hover:bg-sky-500 text-white rounded text-xs font-medium"
              >
                <LogIn className="w-3.5 h-3.5" />
                <span>Sign In</span>
              </button>
              <button
                type="button"
                onClick={() => fetchDashboardData(true)}
                className="underline text-rose-200 hover:text-white"
              >
                Retry
              </button>
            </div>
          </motion.div>
        )}
      </AnimatePresence>

      {/* A. Executive Security Metrics */}
      <motion.div
        variants={staggerContainerVariants}
        initial="hidden"
        animate="visible"
        className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 gap-3"
      >
        <motion.div variants={staggerItemVariants} className="soc-glass soc-card-3d rounded-xl p-3.5 space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
            <span>Total Ingested</span>
            <Mail className="w-3.5 h-3.5 text-sky-400" />
          </div>
          <div className="text-2xl font-bold text-slate-100 font-mono">
            {loading ? '—' : <AnimatedCounter value={total} />}
          </div>
          <div className="text-[10px] text-slate-500 font-mono">Persisted scans</div>
        </motion.div>

        <motion.div variants={staggerItemVariants} className="soc-glass soc-card-3d rounded-xl p-3.5 space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
            <span>Classified</span>
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-cyan-300 font-mono">
            {loading ? '—' : <AnimatedCounter value={classifiedCount} />}
          </div>
          <div className="text-[10px] text-slate-500 font-mono">{detectionRate}% threat rate</div>
        </motion.div>

        <motion.div variants={staggerItemVariants} className="soc-glass soc-card-3d rounded-xl p-3.5 space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
            <span>Pending</span>
            <Clock className="w-3.5 h-3.5 text-slate-400" />
          </div>
          <div className="text-2xl font-bold text-slate-300 font-mono">
            {loading ? '—' : <AnimatedCounter value={pendingCount} />}
          </div>
          <div className="text-[10px] text-slate-500 font-mono">Not counted as CLEAN</div>
        </motion.div>

        <motion.div variants={staggerItemVariants} className="soc-glass soc-card-3d rounded-xl p-3.5 space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
            <span>CLEAN</span>
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-emerald-400 font-mono">
            {loading ? '—' : <AnimatedCounter value={cleanCount} />}
          </div>
          <div className="text-[10px] text-emerald-500/80 font-mono">{cleanPct}% of classified</div>
        </motion.div>

        <motion.div variants={staggerItemVariants} className="soc-glass soc-card-3d rounded-xl p-3.5 space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
            <span>SUSPICIOUS</span>
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-amber-400 font-mono">
            {loading ? '—' : <AnimatedCounter value={suspiciousCount} />}
          </div>
          <div className="text-[10px] text-amber-500/80 font-mono">{suspiciousPct}% of classified</div>
        </motion.div>

        <motion.div variants={staggerItemVariants} className="soc-glass soc-card-3d rounded-xl p-3.5 space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
            <span>MALICIOUS</span>
            <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
          </div>
          <div className="text-2xl font-bold text-rose-400 font-mono">
            {loading ? '—' : <AnimatedCounter value={maliciousCount} />}
          </div>
          <div className="text-[10px] text-rose-500/80 font-mono">{maliciousPct}% of classified</div>
        </motion.div>

        <motion.div variants={staggerItemVariants} className="soc-glass soc-card-3d rounded-xl p-3.5 space-y-1">
          <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
            <span>High-Risk (≥70)</span>
            <Flame className="w-3.5 h-3.5 text-orange-400" />
          </div>
          <div className="text-2xl font-bold text-orange-400 font-mono">
            {loading ? '—' : <AnimatedCounter value={highRiskCount} />}
          </div>
          <div className="text-[10px] text-orange-400/80 font-mono">Priority triage</div>
        </motion.div>
      </motion.div>

      {/* B. Threat Analytics Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* 1. Verdict Distribution */}
        <div className="soc-glass rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Verdict Distribution
            </h2>
            <span className="text-[11px] font-mono text-slate-400">
              {classifiedCount} classified / {total} total
            </span>
          </div>

          <div className="flex items-center gap-4">
            {/* Real-Data SVG Donut Chart */}
            <div className="relative w-20 h-20 flex-shrink-0">
              <svg viewBox="0 0 36 36" className="w-20 h-20 -rotate-90">
                <circle cx="18" cy="18" r="14" fill="none" stroke="#1e293b" strokeWidth="4" />
                {classifiedCount > 0 && (
                  <>
                    <circle
                      cx="18"
                      cy="18"
                      r="14"
                      fill="none"
                      stroke="#10b981"
                      strokeWidth="4"
                      strokeDasharray={`${(cleanCount / classifiedCount) * 87.96} 87.96`}
                      strokeDashoffset="0"
                    />
                    <circle
                      cx="18"
                      cy="18"
                      r="14"
                      fill="none"
                      stroke="#f59e0b"
                      strokeWidth="4"
                      strokeDasharray={`${(suspiciousCount / classifiedCount) * 87.96} 87.96`}
                      strokeDashoffset={`${-((cleanCount / classifiedCount) * 87.96)}`}
                    />
                    <circle
                      cx="18"
                      cy="18"
                      r="14"
                      fill="none"
                      stroke="#f43f5e"
                      strokeWidth="4"
                      strokeDasharray={`${(maliciousCount / classifiedCount) * 87.96} 87.96`}
                      strokeDashoffset={`${-(((cleanCount + suspiciousCount) / classifiedCount) * 87.96)}`}
                    />
                  </>
                )}
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-xs font-mono font-bold text-slate-100">{detectionRate}%</span>
                <span className="text-[8px] font-mono text-slate-500 uppercase">THREAT</span>
              </div>
            </div>

            <div className="flex-1 space-y-2">
              <div className="h-2 w-full bg-slate-950 rounded-full overflow-hidden flex border border-slate-800">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${cleanPct}%` }}
                  transition={{ duration: 0.45, ease: SOC_EASE }}
                  className="bg-emerald-500"
                  title={`CLEAN: ${cleanCount}`}
                />
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${suspiciousPct}%` }}
                  transition={{ duration: 0.45, delay: 0.04, ease: SOC_EASE }}
                  className="bg-amber-500"
                  title={`SUSPICIOUS: ${suspiciousCount}`}
                />
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${maliciousPct}%` }}
                  transition={{ duration: 0.45, delay: 0.08, ease: SOC_EASE }}
                  className="bg-rose-500"
                  title={`MALICIOUS: ${maliciousCount}`}
                />
              </div>

              <div className="grid grid-cols-2 gap-1.5 text-[11px]">
                <div className="px-2 py-1 rounded bg-slate-950/70 border border-slate-800/80 flex items-center justify-between">
                  <span className="flex items-center space-x-1 text-slate-300">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                    <span>CLEAN</span>
                  </span>
                  <span className="font-mono font-semibold text-white">{cleanCount}</span>
                </div>
                <div className="px-2 py-1 rounded bg-slate-950/70 border border-slate-800/80 flex items-center justify-between">
                  <span className="flex items-center space-x-1 text-slate-300">
                    <span className="w-1.5 h-1.5 rounded-full bg-amber-500" />
                    <span>SUSP</span>
                  </span>
                  <span className="font-mono font-semibold text-white">{suspiciousCount}</span>
                </div>
                <div className="px-2 py-1 rounded bg-slate-950/70 border border-slate-800/80 flex items-center justify-between">
                  <span className="flex items-center space-x-1 text-slate-300">
                    <span className="w-1.5 h-1.5 rounded-full bg-rose-500" />
                    <span>MAL</span>
                  </span>
                  <span className="font-mono font-semibold text-white">{maliciousCount}</span>
                </div>
                <div className="px-2 py-1 rounded bg-slate-950/70 border border-slate-800/80 flex items-center justify-between">
                  <span className="flex items-center space-x-1 text-slate-400">
                    <span className="w-1.5 h-1.5 rounded-full bg-slate-500" />
                    <span>PEND</span>
                  </span>
                  <span className="font-mono font-semibold text-slate-300">{pendingCount}</span>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* 2. Scan Activity Over Time */}
        <div className="soc-glass rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Scan Activity Over Time
            </h2>
            <span className="text-[11px] font-mono text-slate-400">Last {activityByDate.length} active days</span>
          </div>

          {activityByDate.length === 0 ? (
            <div className="h-32 flex items-center justify-center text-xs text-slate-500">
              No persisted scan timestamps available.
            </div>
          ) : (
            <div className="h-32 flex items-end gap-2 pt-2">
              {activityByDate.map((day) => {
                const totalH = Math.max(12, Math.round((day.total / maxDayTotal) * 100));
                const threatH = day.total > 0 ? Math.round((day.threats / day.total) * 100) : 0;
                return (
                  <div key={day.date} className="flex-1 flex flex-col items-center justify-end h-full min-w-0">
                    <div className="text-[10px] font-mono text-slate-400 mb-1">{day.total}</div>
                    <div
                      className="w-full max-w-[34px] bg-sky-500/30 border border-sky-500/40 rounded-t relative overflow-hidden"
                      style={{ height: `${totalH}%` }}
                      title={`${day.date}: ${day.total} scans (${day.threats} threats)`}
                    >
                      {day.threats > 0 && (
                        <div
                          className="absolute bottom-0 inset-x-0 bg-amber-500/70"
                          style={{ height: `${threatH}%` }}
                        />
                      )}
                    </div>
                    <div className="text-[9px] font-mono text-slate-500 mt-1.5 truncate w-full text-center">
                      {day.date.slice(5)}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
          <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 border-t border-slate-800/80 pt-2">
            <span>Sky: Total Scans</span>
            <span>Amber: Suspicious + Malicious</span>
          </div>
        </div>

        {/* 3. Risk-Score Distribution */}
        <div className="soc-glass rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Risk-Score Distribution
            </h2>
            <span className="text-[11px] font-mono text-slate-400">Detection Rate: {detectionRate}%</span>
          </div>

          <div className="space-y-3 pt-1">
            {scoreBuckets.map((b) => (
              <div key={b.label} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300 font-mono text-[11px]">{b.label}</span>
                  <span className="font-mono font-semibold text-white">{b.count}</span>
                </div>
                <div className="h-2 w-full bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                  <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: `${b.pct}%` }}
                    transition={{ duration: 0.45, ease: SOC_EASE }}
                    className={`h-full ${b.color}`}
                  />
                </div>
              </div>
            ))}
          </div>
          <div className="text-[10px] font-mono text-slate-500 border-t border-slate-800/80 pt-2">
            Computed over {classifiedCount} classified scans ({pendingCount} legacy pending excluded).
          </div>
        </div>
      </div>

      {/* C. Recent Security Activity + D. Incident Monitoring + E. System Health */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Recent Security Activity (7 cols) */}
        <div className="lg:col-span-7 soc-glass rounded-xl overflow-hidden flex flex-col">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between bg-slate-950/60">
            <div className="flex items-center space-x-2">
              <Mail className="w-4 h-4 text-sky-400" />
              <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                Recent Security Activity
              </h2>
            </div>
            {onNavigateHistory && (
              <button
                type="button"
                onClick={() => onNavigateHistory()}
                className="text-xs text-sky-400 hover:text-sky-300 font-medium inline-flex items-center space-x-1"
              >
                <span>All Investigations</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="flex-1 overflow-x-auto">
            {scans.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500">
                {loading ? 'Loading recent scans...' : 'No email scans persisted yet.'}
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-950/70 text-slate-400 border-b border-slate-800 font-mono text-[10px] uppercase">
                  <tr>
                    <th className="px-3.5 py-2.5">ID</th>
                    <th className="px-3.5 py-2.5">Subject &amp; Timestamp</th>
                    <th className="px-3.5 py-2.5">Sender</th>
                    <th className="px-3.5 py-2.5">Verdict</th>
                    <th className="px-3.5 py-2.5">Score</th>
                    <th className="px-3.5 py-2.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {scans.slice(0, 7).map((scan) => {
                    const tier = scan.risk_tier;
                    const badgeClass =
                      tier === 'MALICIOUS'
                        ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                        : tier === 'SUSPICIOUS'
                        ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                        : tier === 'CLEAN'
                        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                        : 'bg-slate-800 text-slate-400 border-slate-700';

                    return (
                      <tr key={scan.id} className="hover:bg-slate-900/60 transition-colors">
                        <td className="px-3.5 py-2.5 font-mono text-slate-400">#{scan.id}</td>
                        <td className="px-3.5 py-2.5 max-w-[220px]">
                          <div className="font-medium text-slate-100 truncate">
                            {scan.subject || '<No Subject>'}
                          </div>
                          <div className="text-[10px] font-mono text-slate-500">
                            {new Date(scan.created_at).toLocaleString()}
                          </div>
                        </td>
                        <td className="px-3.5 py-2.5 font-mono text-[11px] text-slate-300 max-w-[150px] truncate">
                          {scan.sender || '<Unknown>'}
                        </td>
                        <td className="px-3.5 py-2.5">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${badgeClass}`}>
                            {tier}
                          </span>
                        </td>
                        <td className="px-3.5 py-2.5 font-mono font-semibold text-slate-200">
                          {scan.risk_score.toFixed(1)}
                        </td>
                        <td className="px-3.5 py-2.5 text-right">
                          {onSelectScan && (
                            <button
                              type="button"
                              onClick={() => onSelectScan(scan.id)}
                              className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] font-medium transition-colors"
                            >
                              Inspect
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* Right Column: Incident Monitoring + System Health (5 cols) */}
        <div className="lg:col-span-5 space-y-4">
          {/* D. Incident Monitoring */}
          <div className="soc-glass rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
              <div className="flex items-center space-x-2">
                <Bell className="w-4 h-4 text-rose-400" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  Incident Monitoring
                </h2>
              </div>
              {onNavigateTab && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('alerts')}
                  className="text-xs text-sky-400 hover:text-sky-300 font-medium inline-flex items-center space-x-1"
                >
                  <span>Triage Queue</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>

            <div className="grid grid-cols-5 gap-2 text-center text-[11px] font-mono">
              <div className="p-2 rounded bg-slate-950/70 border border-slate-800">
                <div className="text-slate-400 text-[10px]">ACTIVE</div>
                <div className="text-sm font-bold text-white">{alertSummary.unresolved}</div>
              </div>
              <div className="p-2 rounded bg-slate-950/70 border border-slate-800">
                <div className="text-rose-400 text-[10px]">CRIT</div>
                <div className="text-sm font-bold text-rose-300">{alertSummary.critical}</div>
              </div>
              <div className="p-2 rounded bg-slate-950/70 border border-slate-800">
                <div className="text-amber-400 text-[10px]">HIGH</div>
                <div className="text-sm font-bold text-amber-300">{alertSummary.high}</div>
              </div>
              <div className="p-2 rounded bg-slate-950/70 border border-slate-800">
                <div className="text-sky-400 text-[10px]">MED</div>
                <div className="text-sm font-bold text-sky-300">{alertSummary.medium}</div>
              </div>
              <div className="p-2 rounded bg-slate-950/70 border border-slate-800">
                <div className="text-slate-400 text-[10px]">LOW</div>
                <div className="text-sm font-bold text-slate-300">{alertSummary.low}</div>
              </div>
            </div>

            {alerts.length === 0 ? (
              <div className="p-4 rounded-lg bg-slate-950/60 border border-slate-800/80 text-xs text-slate-400 text-center">
                No active security alerts recorded in the database.
              </div>
            ) : (
              <div className="space-y-2 max-h-40 overflow-y-auto">
                {alerts.slice(0, 4).map((a) => (
                  <div
                    key={a.id}
                    className="p-2.5 rounded-lg bg-slate-950/70 border border-slate-800 flex items-center justify-between gap-2 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="font-medium text-slate-100 truncate">{a.title}</div>
                      <div className="text-[10px] font-mono text-slate-500">
                        {a.severity} • {a.status} • {new Date(a.created_at).toLocaleString()}
                      </div>
                    </div>
                    {a.scan_id && onSelectScan && (
                      <button
                        type="button"
                        onClick={() => onSelectScan(a.scan_id!)}
                        className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-[11px] text-sky-300 flex-shrink-0"
                      >
                        Scan #{a.scan_id}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* E. System Health */}
          <div className="soc-glass rounded-xl p-4 space-y-2.5">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <div className="flex items-center space-x-2">
                <Server className="w-4 h-4 text-emerald-400" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
                  System Health &amp; Session
                </h2>
              </div>
              <span className="text-[10px] font-mono text-slate-400">
                {health?.version || '—'}
              </span>
            </div>

            <div className="space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400 flex items-center space-x-1.5">
                  <Activity className="w-3.5 h-3.5" />
                  <span>Backend API</span>
                </span>
                <span className={`font-mono font-semibold ${backendOnline ? 'text-emerald-400' : 'text-rose-400'}`}>
                  {backendOnline ? 'ONLINE' : 'OFFLINE'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400 flex items-center space-x-1.5">
                  <Database className="w-3.5 h-3.5" />
                  <span>Database Connectivity</span>
                </span>
                <span className={`font-mono font-semibold ${health?.database_connected ? 'text-emerald-400' : 'text-amber-400'}`}>
                  {health?.database_connected ? 'ONLINE' : 'DEGRADED'}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Operator Auth</span>
                <span className={`font-mono ${authActive ? 'text-emerald-400' : 'text-slate-400'}`}>
                  {authActive ? `${decoded?.sub || 'Signed In'} (${decoded?.role || 'USER'})` : 'Unauthenticated'}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>

      <LoginModal
        isOpen={isLoginModalOpen}
        onClose={() => setIsLoginModalOpen(false)}
        onSuccess={() => fetchDashboardData(true)}
      />
    </div>
  );
};
