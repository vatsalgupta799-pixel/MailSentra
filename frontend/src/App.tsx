import React, { useState } from 'react';
import { MotionConfig, AnimatePresence } from 'motion/react';
import { Sidebar } from './components/Sidebar';
import { Header } from './components/Header';
import { Dashboard } from './pages/Dashboard';
import { Scans } from './pages/Scans';
import { Alerts } from './pages/Alerts';
import { ThreatIntel } from './pages/ThreatIntel';
import { Audit } from './pages/Audit';
import { MotionPage } from './components/motion/SocMotion';

export interface HistoryFilterPreset {
  verdict?: string;
  riskLevel?: string;
}

export const App: React.FC = () => {
  const [currentTab, setCurrentTab] = useState('dashboard');
  const [selectedScanId, setSelectedScanId] = useState<number | null>(null);
  const [historyFilterPreset, setHistoryFilterPreset] = useState<HistoryFilterPreset | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [force2DFallback, setForce2DFallback] = useState(false);

  const handleSelectScan = (scanId: number) => {
    setSelectedScanId(scanId);
    setCurrentTab('scans');
  };

  const handleSetTab = (tab: string) => {
    setCurrentTab(tab);
    setMobileMenuOpen(false);
  };

  const handleNavigateHistory = (preset?: HistoryFilterPreset) => {
    setHistoryFilterPreset(preset || null);
    setSelectedScanId(null);
    setCurrentTab('history');
    setMobileMenuOpen(false);
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="flex h-screen bg-[#070b14] text-slate-100 overflow-hidden font-sans relative">
        <div className="pointer-events-none fixed inset-0 soc-cyber-grid opacity-50 z-0" />

        <Sidebar
          currentTab={currentTab}
          setCurrentTab={handleSetTab}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
        />
        <div className="flex-1 flex flex-col min-w-0 relative z-10">
          <Header
            currentTab={currentTab}
            onOpenMobileMenu={() => setMobileMenuOpen(true)}
            force2DFallback={force2DFallback}
            onToggle2DFallback={setForce2DFallback}
          />
          <main className="flex-1 overflow-y-auto p-4 sm:p-6">
            <AnimatePresence mode="wait">
              {currentTab === 'dashboard' && (
                <MotionPage key="dashboard">
                  <Dashboard
                    onSelectScan={handleSelectScan}
                    onNavigateTab={handleSetTab}
                    onNavigateHistory={handleNavigateHistory}
                  />
                </MotionPage>
              )}
              {(currentTab === 'scans' || currentTab === 'history') && (
                <MotionPage key={currentTab}>
                  <Scans
                    initialScanId={selectedScanId}
                    onClearInitialScan={() => setSelectedScanId(null)}
                    initialViewMode={currentTab === 'history' ? 'history' : 'scanner'}
                    initialFilterPreset={currentTab === 'history' ? historyFilterPreset : null}
                    onClearFilterPreset={() => setHistoryFilterPreset(null)}
                  />
                </MotionPage>
              )}
              {currentTab === 'threat-intel' && (
                <MotionPage key="threat-intel">
                  <ThreatIntel
                    forceFallback={force2DFallback}
                    onSelectScan={handleSelectScan}
                  />
                </MotionPage>
              )}
              {currentTab === 'alerts' && (
                <MotionPage key="alerts">
                  <Alerts
                    onSelectScan={handleSelectScan}
                    onNavigateTab={handleSetTab}
                  />
                </MotionPage>
              )}
              {currentTab === 'audit' && (
                <MotionPage key="audit">
                  <Audit />
                </MotionPage>
              )}
            </AnimatePresence>
          </main>
        </div>
      </div>
    </MotionConfig>
  );
};

export default App;
