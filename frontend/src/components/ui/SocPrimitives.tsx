import React from 'react';
import { motion } from 'motion/react';
import { LucideIcon } from 'lucide-react';
import { AnimatedCounter, staggerItemVariants } from '../motion/SocMotion';

/**
 * Unified Enterprise SOC Design System Primitives
 * Consistent deep-navy/charcoal surfaces, crisp 1px slate borders,
 * restrained sky/cyan accents, and semantic security status badges.
 */

interface SocPageHeaderProps {
  title: string;
  subtitle: string;
  badge?: string;
  icon?: LucideIcon;
  actions?: React.ReactNode;
}

export const SocPageHeader: React.FC<SocPageHeaderProps> = ({
  title,
  subtitle,
  badge,
  icon: Icon,
  actions,
}) => (
  <div className="bg-[#0c1222] border border-slate-800/90 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 shadow-sm">
    <div className="min-w-0">
      <div className="flex items-center space-x-2.5">
        {Icon && (
          <div className="p-1.5 rounded-lg bg-slate-900 border border-slate-800 text-sky-400 flex-shrink-0">
            <Icon className="w-4 h-4" />
          </div>
        )}
        <h1 className="text-lg font-semibold text-slate-100 tracking-tight truncate">{title}</h1>
        {badge && (
          <span className="px-2 py-0.5 text-[10px] font-mono font-semibold bg-sky-500/10 text-sky-300 border border-sky-500/25 rounded flex-shrink-0">
            {badge}
          </span>
        )}
      </div>
      <p className="text-xs text-slate-400 mt-1">{subtitle}</p>
    </div>
    {actions && <div className="flex flex-wrap items-center gap-2 flex-shrink-0">{actions}</div>}
  </div>
);

interface SocKpiCardProps {
  label: string;
  value: number;
  decimals?: number;
  suffix?: string;
  meta: string;
  icon: LucideIcon;
  tone?: 'neutral' | 'sky' | 'emerald' | 'amber' | 'rose' | 'orange';
  loading?: boolean;
}

const TONE_MAP: Record<NonNullable<SocKpiCardProps['tone']>, { value: string; icon: string; meta: string }> = {
  neutral: { value: 'text-slate-100', icon: 'text-slate-400', meta: 'text-slate-500' },
  sky: { value: 'text-sky-300', icon: 'text-sky-400', meta: 'text-slate-400' },
  emerald: { value: 'text-emerald-400', icon: 'text-emerald-400', meta: 'text-emerald-500/80' },
  amber: { value: 'text-amber-400', icon: 'text-amber-400', meta: 'text-amber-500/80' },
  rose: { value: 'text-rose-400', icon: 'text-rose-400', meta: 'text-rose-500/80' },
  orange: { value: 'text-orange-400', icon: 'text-orange-400', meta: 'text-orange-400/80' },
};

export const SocKpiCard: React.FC<SocKpiCardProps> = ({
  label,
  value,
  decimals = 0,
  suffix = '',
  meta,
  icon: Icon,
  tone = 'neutral',
  loading = false,
}) => {
  const cls = TONE_MAP[tone];
  return (
    <motion.div
      variants={staggerItemVariants}
      className="bg-[#0c1222] border border-slate-800/90 hover:border-slate-700 rounded-xl p-3.5 space-y-1.5 transition-colors"
    >
      <div className="flex items-center justify-between text-[11px] text-slate-400 font-medium">
        <span>{label}</span>
        <Icon className={`w-3.5 h-3.5 ${cls.icon}`} />
      </div>
      <div className={`text-2xl font-bold font-mono tracking-tight ${cls.value}`}>
        {loading ? '—' : <AnimatedCounter value={value} decimals={decimals} suffix={suffix} />}
      </div>
      <div className={`text-[10px] font-mono ${cls.meta}`}>{meta}</div>
    </motion.div>
  );
};

export const SocStatusBadge: React.FC<{ value: string }> = ({ value }) => {
  const upper = value.toUpperCase();
  const cls =
    upper === 'MALICIOUS' || upper === 'CRITICAL' || upper === 'FAILED'
      ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
      : upper === 'SUSPICIOUS' || upper === 'HIGH' || upper === 'IN_TRIAGE'
      ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
      : upper === 'CLEAN' || upper === 'RESOLVED' || upper === 'SUCCESS' || upper === 'SAFE'
      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
      : upper === 'OPEN' || upper === 'MEDIUM'
      ? 'bg-sky-500/15 text-sky-300 border-sky-500/30'
      : 'bg-slate-800 text-slate-400 border-slate-700';

  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-mono font-semibold border uppercase ${cls}`}>
      {value}
    </span>
  );
};

export const SocEmptyState: React.FC<{
  icon: LucideIcon;
  title: string;
  description: string;
}> = ({ icon: Icon, title, description }) => (
  <div className="bg-[#0c1222] border border-slate-800/90 rounded-xl p-10 text-center space-y-2">
    <Icon className="w-7 h-7 text-slate-600 mx-auto" />
    <div className="text-sm font-medium text-slate-200">{title}</div>
    <p className="text-xs text-slate-500 max-w-md mx-auto">{description}</p>
  </div>
);
