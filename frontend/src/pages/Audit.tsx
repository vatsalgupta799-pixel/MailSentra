import React, { useEffect, useMemo, useState } from 'react';
import { motion, AnimatePresence } from 'motion/react';
import axios from 'axios';
import api from '../services/api';
import { setToken } from '../services/auth';
import { AuditRecord } from '../types';
import {
  Search,
  Filter,
  RefreshCw,
  Lock,
  Key,
  FileText,
  CheckCircle2,
  XCircle,
  Users,
} from 'lucide-react';
import { buttonTapProps, staggerContainerVariants, SOC_EASE } from '../components/motion/SocMotion';
import { SocEmptyState, SocKpiCard, SocPageHeader, SocStatusBadge } from '../components/ui/SocPrimitives';

export const Audit: React.FC = () => {
  const [records, setRecords] = useState<AuditRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [isAuthenticating, setIsAuthenticating] = useState(false);

  const fetchAuditLogs = async () => {
    setLoading(true);
    try {
      const url = actionFilter === 'ALL' ? '/audit?limit=50' : `/audit?action=${actionFilter}&limit=50`;
      const res = await api.get<AuditRecord[]>(url);
      setRecords(res.data || []);
      setError(null);
    } catch (err: any) {
      if (err?.response?.status === 401 || err?.response?.status === 403) {
        setError('Access Denied: The security audit trail is restricted to authorized Auditors and Administrators under RBAC policy.');
      } else {
        setError(err?.response?.data?.detail || 'Failed to retrieve append-only security audit trail from backend.');
      }
    } finally {
      setLoading(false);
    }
  };

  const handleDevAdminLogin = async () => {
    setIsAuthenticating(true);
    try {
      const params = new URLSearchParams();
      params.append('username', 'admin@mailsentra.local');
      params.append('password', 'MailSentraAdmin2026!');
      const res = await axios.post('/api/v1/auth/login', params, {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      });
      if (res.data?.access_token) {
        setToken(res.data.access_token);
        await fetchAuditLogs();
      }
    } catch {
      setError('Failed to authenticate with development administrator credentials.');
    } finally {
      setIsAuthenticating(false);
    }
  };

  useEffect(() => {
    fetchAuditLogs();
  }, [actionFilter]);

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records.filter((r) => {
      if (!q) return true;
      return (
        (r.actor_id || '').toLowerCase().includes(q) ||
        (r.action || '').toLowerCase().includes(q) ||
        (r.resource_type || '').toLowerCase().includes(q) ||
        (r.resource_id || '').toLowerCase().includes(q)
      );
    });
  }, [records, searchQuery]);

  const metrics = useMemo(() => {
    const success = records.filter((r) => r.status === 'SUCCESS').length;
    const failed = records.length - success;
    const actors = new Set(records.map((r) => r.actor_id)).size;
    return { total: records.length, success, failed, actors };
  }, [records]);

  return (
    <div className="space-y-5 font-sans max-w-[1600px] mx-auto">
      <SocPageHeader
        title="Security Audit Logs"
        subtitle="Append-only, tamper-evident accountability log of ingestion, authentication, and triage events"
        icon={FileText}
        badge="RBAC PROTECTED"
        actions={
          <motion.button
            type="button"
            onClick={fetchAuditLogs}
            disabled={loading}
            {...buttonTapProps}
            className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-medium transition-colors border border-slate-700"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-sky-400' : ''}`} />
            <span>Reload Audit Log</span>
          </motion.button>
        }
      />

      <motion.div
        variants={staggerContainerVariants}
        initial="hidden"
        animate="visible"
        className="grid grid-cols-2 lg:grid-cols-4 gap-3"
      >
        <SocKpiCard label="Audit Events" value={metrics.total} meta="Persisted records" icon={FileText} tone="sky" loading={loading} />
        <SocKpiCard label="Succeeded" value={metrics.success} meta="Authorized actions" icon={CheckCircle2} tone="emerald" loading={loading} />
        <SocKpiCard label="Failed / Denied" value={metrics.failed} meta="Blocked or failed" icon={XCircle} tone="rose" loading={loading} />
        <SocKpiCard label="Unique Actors" value={metrics.actors} meta="Identities observed" icon={Users} tone="neutral" loading={loading} />
      </motion.div>

      <AnimatePresence>
        {error && (
          <motion.div
            initial={{ opacity: 0, y: -4 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.18, ease: SOC_EASE }}
            className="p-4 bg-amber-950/35 border border-amber-700/60 rounded-xl text-xs text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
          >
            <div className="flex items-center space-x-2">
              <Lock className="w-4 h-4 text-amber-400 flex-shrink-0" />
              <span>{error}</span>
            </div>
            <motion.button
              type="button"
              onClick={handleDevAdminLogin}
              disabled={isAuthenticating}
              {...buttonTapProps}
              className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold rounded-lg text-xs transition-colors w-fit flex-shrink-0"
            >
              <Key className="w-3.5 h-3.5" />
              <span>{isAuthenticating ? 'Authenticating...' : 'Authenticate as Dev Admin'}</span>
            </motion.button>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Search & Filter Bar */}
      <div className="bg-[#0c1222] border border-slate-800/90 rounded-xl p-3.5 flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 absolute left-3 top-2.5 text-slate-500" />
          <input
            type="text"
            placeholder="Search by actor, action, or resource ID..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-4 py-2 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-sky-500 transition-colors"
          />
        </div>

        <div className="flex items-center space-x-2">
          <Filter className="w-4 h-4 text-slate-500" />
          <select
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            aria-label="Filter audit action"
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-300 focus:outline-none focus:border-sky-500"
          >
            <option value="ALL">All Actions</option>
            <option value="EMAIL_INGESTED_AND_PARSED">EMAIL_INGESTED_AND_PARSED</option>
            <option value="USER_LOGIN">USER_LOGIN</option>
            <option value="ALERT_STATUS_UPDATED">ALERT_STATUS_UPDATED</option>
          </select>
        </div>
      </div>

      {/* Audit Table */}
      <div className="bg-[#0c1222] border border-slate-800/90 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          {filteredRecords.length === 0 ? (
            <div className="p-4">
              <SocEmptyState
                icon={FileText}
                title={loading ? 'Reading audit trail...' : 'No audit records available'}
                description={
                  loading
                    ? 'Querying /api/v1/audit...'
                    : error
                    ? 'Authenticate with an Auditor or Administrator session to inspect audit logs.'
                    : 'No audit records match your search query.'
                }
              />
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 font-mono text-[10px] uppercase">
                <tr>
                  <th className="p-3">ID</th>
                  <th className="p-3">Timestamp</th>
                  <th className="p-3">Actor</th>
                  <th className="p-3">Action</th>
                  <th className="p-3">Resource</th>
                  <th className="p-3">Outcome</th>
                  <th className="p-3">Safe Metadata</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-sans">
                {filteredRecords.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-900/60 transition-colors">
                    <td className="p-3 font-mono text-slate-400">#{r.id}</td>
                    <td className="p-3 text-slate-400 font-mono text-[11px] whitespace-nowrap">
                      {new Date(r.created_at).toLocaleString()}
                    </td>
                    <td className="p-3 text-slate-200 font-mono text-[11px]">{r.actor_id}</td>
                    <td className="p-3">
                      <span className="px-2 py-0.5 rounded bg-sky-500/10 text-sky-300 border border-sky-500/25 font-mono text-[10px]">
                        {r.action}
                      </span>
                    </td>
                    <td className="p-3 font-mono text-[11px] text-slate-400">
                      {r.resource_type}:{r.resource_id || 'none'}
                    </td>
                    <td className="p-3">
                      <SocStatusBadge value={r.status} />
                    </td>
                    <td className="p-3 font-mono text-[11px] text-slate-400 max-w-xs truncate" title={r.details ? JSON.stringify(r.details) : '{}'}>
                      {r.details ? JSON.stringify(r.details) : '{}'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
};
