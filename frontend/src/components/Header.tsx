import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import { Menu, LogIn, LogOut } from 'lucide-react';
import { isAuthenticated, logout, subscribeToAuthChange } from '../services/auth';
import { LoginModal } from './LoginModal';
import { SOC_EASE, buttonTapProps } from './motion/SocMotion';

interface HeaderProps {
  currentTab: string;
  onOpenMobileMenu?: () => void;
  force2DFallback?: boolean;
  onToggle2DFallback?: (val: boolean) => void;
}

const TAB_TITLES: Record<string, { title: string; subtitle: string }> = {
  dashboard: { title: 'Overview', subtitle: 'SOC Command Center' },
  scans: { title: 'Email Scanner', subtitle: 'Ingestion & Forensics' },
  history: { title: 'Scan History', subtitle: 'Historical Investigations' },
  'threat-intel': { title: 'Threat Intelligence', subtitle: 'IOC Analysis & Correlation' },
  alerts: { title: 'Alerts & Incidents', subtitle: 'Incident Triage' },
  audit: { title: 'Audit Logs', subtitle: 'Append-Only Activity Trail' },
};

export const Header: React.FC<HeaderProps> = ({
  currentTab,
  onOpenMobileMenu,
}) => {
  const [authActive, setAuthActive] = useState(isAuthenticated());
  const [isLoginOpen, setIsLoginOpen] = useState(false);

  useEffect(() => {
    const unsub = subscribeToAuthChange((active) => {
      setAuthActive(active);
    });
    return () => {
      unsub();
    };
  }, []);

  const meta = TAB_TITLES[currentTab] || { title: 'SOC Console', subtitle: 'Threat Defense' };

  return (
    <>
      <motion.header
        initial={{ opacity: 0, y: -4 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.2, ease: SOC_EASE }}
        className="h-14 bg-[#090e1a]/95 border-b border-slate-800/90 flex items-center justify-between px-4 sm:px-6 flex-shrink-0"
      >
        <div className="flex items-center space-x-3 min-w-0">
          {onOpenMobileMenu && (
            <motion.button
              type="button"
              onClick={onOpenMobileMenu}
              {...buttonTapProps}
              aria-label="Open navigation menu"
              className="md:hidden p-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-white"
            >
              <Menu className="w-4 h-4" />
            </motion.button>
          )}
          <div className="flex items-center space-x-2 truncate">
            <span className="text-sm font-semibold text-slate-100 tracking-tight">{meta.title}</span>
            <span className="text-slate-600 hidden sm:inline">/</span>
            <span className="text-xs font-mono text-slate-400 hidden sm:inline">{meta.subtitle}</span>
          </div>
        </div>

        {/* Session Controls */}
        <div className="flex items-center space-x-2 sm:space-x-3">
          {/* Auth Action */}
          {authActive ? (
            <motion.button
              type="button"
              onClick={() => logout()}
              {...buttonTapProps}
              aria-label="Sign out"
              className="inline-flex items-center space-x-1 px-2.5 py-1 rounded-md bg-slate-900 hover:bg-rose-950/50 border border-slate-800 hover:border-rose-500/40 text-slate-300 hover:text-rose-300 text-[11px] font-medium transition-colors"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </motion.button>
          ) : (
            <motion.button
              type="button"
              onClick={() => setIsLoginOpen(true)}
              {...buttonTapProps}
              className="inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-md bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-medium transition-colors"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Sign In</span>
            </motion.button>
          )}
        </div>
      </motion.header>

      <LoginModal isOpen={isLoginOpen} onClose={() => setIsLoginOpen(false)} />
    </>
  );
};
