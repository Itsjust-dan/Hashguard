import React, { useState } from 'react';
import {
  BookOpen,
  Code2,
  FileBarChart2,
  Gauge,
  Menu,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import {
  AuditHashResult,
  AuditProgress,
  initializeHashRecords,
  SAMPLE_HASH_DATASET,
} from './engine/auditor';
import { LocalBenchmarkRates } from './engine/hasher';
import { HashAuditorView } from './components/HashAuditorView';
import { StrengthEstimatorView } from './components/StrengthEstimatorView';
import { AuditReportsView } from './components/AuditReportsView';
import { PythonPackageView } from './components/PythonPackageView';
import { InterviewPrepView } from './components/InterviewPrepView';

type NavTab = 'auditor' | 'estimator' | 'reports' | 'python' | 'interview';

interface NavItem {
  id: NavTab;
  label: string;
  breadcrumb: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'auditor', label: 'Hash Auditor', breadcrumb: 'Hash Auditor', icon: Shield },
  { id: 'estimator', label: 'Strength Estimator', breadcrumb: 'Strength Estimator', icon: Gauge },
  { id: 'reports', label: 'Audit Reports', breadcrumb: 'Audit Reports', icon: FileBarChart2 },
  { id: 'python', label: 'Python Package', breadcrumb: 'Python Package', icon: Code2 },
  { id: 'interview', label: 'Interview Prep', breadcrumb: 'Interview Prep', icon: BookOpen },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('auditor');
  const [mobileNavOpen, setMobileNavOpen] = useState<boolean>(false);

  const [auditResults, setAuditResults] = useState<AuditHashResult[]>(() =>
    initializeHashRecords(SAMPLE_HASH_DATASET)
  );
  const [auditProgress, setAuditProgress] = useState<AuditProgress>({
    mode: 'rules',
    status: 'idle',
    candidatesTested: 0,
    totalPlannedCandidates: 0,
    keyspaceCoveredPct: 0,
    estimatedFullKeyspaceTime: '-',
    hashesPerSec: 0,
    elapsedMs: 0,
    crackedCount: 0,
    totalHashes: 7,
    currentCandidate: '',
  });
  const [localRates, setLocalRates] = useState<LocalBenchmarkRates | null>(null);

  const currentNav = NAV_ITEMS.find((item) => item.id === activeTab) ?? NAV_ITEMS[0];

  const handleSelectTab = (tab: NavTab) => {
    setActiveTab(tab);
    setMobileNavOpen(false);
  };

  return (
    <div className="min-h-screen bg-[#0B0F17] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Left Navigation Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 bg-[#0E1420] border-r border-slate-800/90 flex flex-col justify-between transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div>
          {/* Brand Header */}
          <div className="h-14 px-5 border-b border-slate-800/90 flex items-center justify-between">
            <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
              <ShieldCheck className="w-5 h-5 text-emerald-400" />
              <span className="font-display text-base font-bold tracking-tight text-slate-100">
                HashGuard
              </span>
            </div>
            <button
              type="button"
              onClick={() => setMobileNavOpen(false)}
              aria-label="Close navigation menu"
              className="lg:hidden p-1.5 text-slate-400 hover:text-slate-100"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Primary Navigation */}
          <nav className="p-3 space-y-1" aria-label="Main workspace navigation">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleSelectTab(item.id)}
                  className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-md text-sm font-medium transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-emerald-500/12 text-emerald-300 border border-emerald-500/35'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/60 border border-transparent'
                  }`}
                >
                  <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-emerald-400' : 'text-slate-400'}`} />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* Sidebar Scope Notice */}
        <div className="p-4 border-t border-slate-800/90 space-y-1.5">
          <div className="text-xs font-medium text-slate-300">Strict Offline Boundary</div>
          <p className="text-xs text-slate-400 leading-relaxed">
            Operates exclusively on local hashes you supply. Zero network requests or remote targets.
          </p>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Header Bar */}
        <header className="h-14 px-5 lg:px-8 border-b border-slate-800/90 bg-[#0B0F17] flex items-center justify-between gap-4 sticky top-0 z-30">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 -ml-1.5 text-slate-400 hover:text-slate-100 rounded-md"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm truncate">
              <span className="text-slate-500 hidden sm:inline">HashGuard</span>
              <span className="text-slate-600 hidden sm:inline">/</span>
              <h1 className="font-semibold text-slate-100 truncate">{currentNav.breadcrumb}</h1>
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {activeTab !== 'reports' ? (
              <button
                type="button"
                onClick={() => setActiveTab('reports')}
                className="px-3.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                Open Audit Report
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setActiveTab('auditor')}
                className="px-3.5 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                Back to Auditor
              </button>
            )}
          </div>
        </header>

        {/* Scrollable Workspace Body */}
        <main className="flex-1 px-5 lg:px-8 py-6 max-w-[1360px] w-full mx-auto space-y-6">
          {/* Authorized Defensive Disclaimer Banner */}
          <div className="bg-[#111827] border border-slate-800 rounded-lg px-4 py-3 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
            <span>
              <strong className="text-slate-100 font-semibold">Authorized Defensive Audit Only:</strong>{' '}
              Designed for auditing password hashes you own or are authorized to test. Runs 100% offline with zero external network I/O.
            </span>
            <span className="text-slate-400 font-mono whitespace-nowrap">
              NIST SP 800-63B Aligned
            </span>
          </div>

          {activeTab === 'auditor' && (
            <HashAuditorView
              results={auditResults}
              setResults={setAuditResults}
              progress={auditProgress}
              setProgress={setAuditProgress}
              onOpenReports={() => setActiveTab('reports')}
            />
          )}

          {activeTab === 'estimator' && (
            <StrengthEstimatorView rates={localRates} setRates={setLocalRates} />
          )}

          {activeTab === 'reports' && (
            <AuditReportsView
              results={auditResults}
              progress={auditProgress}
              onBackToAuditor={() => setActiveTab('auditor')}
            />
          )}

          {activeTab === 'python' && <PythonPackageView />}

          {activeTab === 'interview' && <InterviewPrepView />}
        </main>

        {/* Footer */}
        <footer className="px-5 lg:px-8 py-4 border-t border-slate-800/80 text-xs text-slate-400 flex flex-wrap items-center justify-between gap-2">
          <span>
            HashGuard Offline Password Security Audit Toolkit · For auditing hashes you own or are authorized to test.
          </span>
          <span>Strictly Offline Defensive Workbench · MIT License</span>
        </footer>
      </div>
    </div>
  );
}
