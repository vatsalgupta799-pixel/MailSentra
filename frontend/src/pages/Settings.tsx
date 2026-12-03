import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import api from '../services/api';
import { HealthStatus } from '../types';
import { getDecodedToken, isAuthenticated, logout, subscribeToAuthChange } from '../services/auth';
import { Cpu, ShieldCheck, Key, Monitor, CheckCircle2, AlertTriangle } from 'lucide-react';
import { LoginModal } from '../components/LoginModal';
import {
  buttonTapProps,
  cardHoverTap,
  staggerContainerVariants,
  staggerItemVariants,
} from '../components/motion/SocMotion';

interface SettingsProps {
  force2DFallback: boolean;
  onToggle2DFallback: (val: boolean) => void;
}

export const Settings: React.FC<SettingsProps> = ({ force2DFallback, onToggle2DFallback }) => {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [authActive, setAuthActive] = useState(isAuthenticated());
  const [decoded, setDecoded] = useState(getDecodedToken());
  const [isLoginOpen, setIsLoginOpen] = useState(false);

  useEffect(() => {
    const unsub = subscribeToAuthChange((active) => {
      setAuthActive(active);
      setDecoded(getDecodedToken());
    });
    api.get<HealthStatus>('/health').then((r) => setHealth(r.data)).catch(() => {});
    return () => unsub();
  }, []);

  return (
    <div className="space-y-6 font-sans">
      <div className="soc-glass rounded-2xl p-5">
        <h1 className="text-xl font-bold text-white tracking-tight">SOC Console &amp; System Settings</h1>
        <p className="text-xs text-slate-400 mt-1">
          Live backend diagnostics, JWT session management, and 3D WebGL rendering preferences
        </p>
      </div>

      <motion.div
        variants={staggerContainerVariants}
        initial="hidden"
        animate="visible"
        className="grid grid-cols-1 md:grid-cols-2 gap-6"
      >
        {/* Backend Diagnostics */}
        <motion.div variants={staggerItemVariants} {...cardHoverTap} className="soc-glass soc-card-3d rounded-2xl p-5 space-y-4">
          <div className="flex items-center space-x-2.5 text-cyan-400">
            <Cpu className="w-5 h-5" />
            <h2 className="text-sm font-semibold text-white">Backend Engine Status</h2>
          </div>
          <div className="space-y-2.5 text-xs">
            <div className="flex justify-between py-2 border-b border-slate-800/80">
              <span className="text-slate-400">Service</span>
              <span className="font-mono text-white">{health?.service || 'MailSentra Backend'}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-800/80">
              <span className="text-slate-400">Version</span>
              <span className="font-mono text-cyan-300">{health?.version || '1.0.0'}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-800/80">
              <span className="text-slate-400">Environment</span>
              <span className="font-mono text-white uppercase">{health?.environment || 'development'}</span>
            </div>
            <div className="flex justify-between py-2">
              <span className="text-slate-400">Database Connectivity</span>
              {health?.database_connected ? (
                <span className="inline-flex items-center space-x-1 text-emerald-400 font-mono">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>ONLINE</span>
                </span>
              ) : (
                <span className="inline-flex items-center space-x-1 text-amber-400 font-mono">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  <span>STANDBY</span>
                </span>
              )}
            </div>
          </div>
        </motion.div>

        {/* Authentication & Session */}
        <motion.div variants={staggerItemVariants} {...cardHoverTap} className="soc-glass soc-card-3d rounded-2xl p-5 space-y-4">
          <div className="flex items-center space-x-2.5 text-indigo-400">
            <Key className="w-5 h-5" />
            <h2 className="text-sm font-semibold text-white">Operator JWT Session</h2>
          </div>
          <div className="space-y-2.5 text-xs">
            <div className="flex justify-between py-2 border-b border-slate-800/80">
              <span className="text-slate-400">Session State</span>
              <span className={`font-mono font-semibold ${authActive ? 'text-emerald-400' : 'text-amber-400'}`}>
                {authActive ? 'AUTHENTICATED' : 'UNAUTHENTICATED'}
              </span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-800/80">
              <span className="text-slate-400">Operator Identity</span>
              <span className="font-mono text-white">{decoded?.sub || 'None'}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-800/80">
              <span className="text-slate-400">RBAC Role</span>
              <span className="font-mono text-cyan-300">{decoded?.role || 'N/A'}</span>
            </div>
            <div className="pt-2">
              {authActive ? (
                <motion.button
                  onClick={() => logout()}
                  {...buttonTapProps}
                  className="px-4 py-2 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-300 text-xs font-medium transition-colors"
                >
                  Terminate Session (Sign Out)
                </motion.button>
              ) : (
                <motion.button
                  onClick={() => setIsLoginOpen(true)}
                  {...buttonTapProps}
                  className="px-4 py-2 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-200 text-xs font-medium transition-colors"
                >
                  Sign In with Operator Credentials
                </motion.button>
              )}
            </div>
          </div>
        </motion.div>

        {/* 3D Rendering & Accessibility */}
        <motion.div variants={staggerItemVariants} {...cardHoverTap} className="soc-glass soc-card-3d rounded-2xl p-5 space-y-4 md:col-span-2">
          <div className="flex items-center space-x-2.5 text-purple-400">
            <Monitor className="w-5 h-5" />
            <h2 className="text-sm font-semibold text-white">3D WebGL Rendering &amp; Performance</h2>
          </div>
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 text-xs">
            <div className="space-y-1">
              <div className="text-white font-medium flex items-center space-x-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" />
                <span>2D Tactical Fallback Mode (Disable WebGL 3D)</span>
              </div>
              <p className="text-slate-400">
                Toggle between Three.js WebGL 3D rendering and the lightweight 2D tactical fallback for low-power GPUs or testing fallback behaviour.
              </p>
            </div>
            <motion.button
              onClick={() => onToggle2DFallback(!force2DFallback)}
              {...buttonTapProps}
              className={`px-4 py-2 rounded-lg font-mono text-xs border transition-colors flex-shrink-0 ${
                force2DFallback
                  ? 'bg-amber-500/20 border-amber-400/50 text-amber-300'
                  : 'bg-cyan-500/20 border-cyan-400/50 text-cyan-300'
              }`}
            >
              {force2DFallback ? '2D FALLBACK ACTIVE' : 'WEBGL 3D ENABLED'}
            </motion.button>
          </div>
        </motion.div>
      </motion.div>

      <LoginModal isOpen={isLoginOpen} onClose={() => setIsLoginOpen(false)} />
    </div>
  );
};
