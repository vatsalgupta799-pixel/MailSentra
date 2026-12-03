import React from 'react';
import { motion, AnimatePresence } from 'motion/react';
import {
  Shield,
  LayoutDashboard,
  ScanLine,
  History,
  Network,
  Bell,
  FileText,
  X,
} from 'lucide-react';
import { socSpring, modalBackdropVariants } from './motion/SocMotion';

interface SidebarProps {
  currentTab: string;
  setCurrentTab: (tab: string) => void;
  mobileOpen?: boolean;
  onCloseMobile?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentTab,
  setCurrentTab,
  mobileOpen = false,
  onCloseMobile,
}) => {
  const navItems = [
    { id: 'dashboard', label: 'Overview', icon: LayoutDashboard },
    { id: 'scans', label: 'Email Scanner', icon: ScanLine },
    { id: 'history', label: 'Scan History', icon: History },
    { id: 'threat-intel', label: 'Threat Intelligence', icon: Network },
    { id: 'alerts', label: 'Alerts & Incidents', icon: Bell },
    { id: 'audit', label: 'Audit Logs', icon: FileText },
  ];

  const renderContent = (isMobile: boolean) => (
    <div className="flex flex-col justify-between h-full">
      <div>
        <div className="flex items-center justify-between px-2 py-3 mb-5 border-b border-slate-800/90">
          <div className="flex items-center space-x-2.5">
            <div className="p-2 bg-slate-900 text-sky-400 rounded-lg border border-slate-700/80">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <h1 className="font-semibold text-base text-slate-100 tracking-tight leading-none">
                MailSentra
              </h1>
              <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                SOC Console
              </span>
            </div>
          </div>

          {isMobile && onCloseMobile && (
            <motion.button
              type="button"
              onClick={onCloseMobile}
              whileTap={{ scale: 0.92 }}
              aria-label="Close navigation menu"
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
            >
              <X className="w-5 h-5" />
            </motion.button>
          )}
        </div>

        <div className="px-2 mb-2 text-[10px] font-mono uppercase tracking-wider text-slate-500">
          Operations
        </div>
        <nav className="space-y-1" aria-label="Primary SOC Navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = currentTab === item.id;
            return (
              <motion.button
                key={item.id}
                type="button"
                onClick={() => setCurrentTab(item.id)}
                whileTap={{ scale: 0.985 }}
                transition={socSpring}
                className={`relative w-full flex items-center space-x-3 px-3 py-2 rounded-lg text-[13px] font-medium transition-colors duration-150 ${
                  active
                    ? 'text-sky-300'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900/70'
                }`}
              >
                {active && (
                  <motion.div
                    layoutId={isMobile ? 'soc-sidebar-active-mobile' : 'soc-sidebar-active'}
                    transition={socSpring}
                    className="absolute inset-0 rounded-lg bg-sky-500/10 border border-sky-500/30"
                  />
                )}
                <Icon className={`w-4 h-4 relative z-10 ${active ? 'text-sky-400' : 'text-slate-500'}`} />
                <span className="relative z-10">{item.label}</span>
              </motion.button>
            );
          })}
        </nav>
      </div>

      <div className="px-2 pt-3 border-t border-slate-800/80 text-[11px] text-slate-500 font-mono flex items-center justify-between">
        <span>Deterministic Engine</span>
        <span className="text-slate-400">v1.0-p3</span>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden md:flex w-60 bg-[#090e1a] border-r border-slate-800/90 flex-col justify-between p-3.5 relative z-20">
        {renderContent(false)}
      </aside>

      <AnimatePresence>
        {mobileOpen && (
          <div className="fixed inset-0 z-50 md:hidden flex">
            <motion.div
              variants={modalBackdropVariants}
              initial="hidden"
              animate="visible"
              exit="exit"
              onClick={onCloseMobile}
              className="fixed inset-0 bg-black/75 backdrop-blur-sm"
            />
            <motion.aside
              initial={{ x: -264 }}
              animate={{ x: 0 }}
              exit={{ x: -264 }}
              transition={socSpring}
              className="relative w-64 max-w-[82vw] bg-[#090e1a] border-r border-slate-800 p-3.5 z-10 shadow-2xl"
            >
              {renderContent(true)}
            </motion.aside>
          </div>
        )}
      </AnimatePresence>
    </>
  );
};
