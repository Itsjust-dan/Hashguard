import React, { useMemo } from 'react';
import { Download, FileCode2, FileSpreadsheet, FileText } from 'lucide-react';
import { AuditHashResult, AuditProgress } from '../engine/auditor';
import {
  buildReportSummary,
  exportReportAsCsv,
  exportReportAsHtml,
  exportReportAsJson,
  triggerFileDownload,
} from '../engine/reporter';

interface AuditReportsViewProps {
  results: AuditHashResult[];
  progress: AuditProgress;
  onBackToAuditor: () => void;
}

export const AuditReportsView: React.FC<AuditReportsViewProps> = ({
  results,
  progress,
  onBackToAuditor,
}) => {
  const summary = useMemo(
    () => buildReportSummary(results, progress.mode, progress.elapsedMs, progress.hashesPerSec),
    [results, progress]
  );

  const algorithmBreakdown = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of results) {
      counts.set(r.info.algorithm, (counts.get(r.info.algorithm) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => b[1] - a[1]);
  }, [results]);

  const handleDownloadHtml = () => {
    triggerFileDownload('hashguard-audit-report.html', exportReportAsHtml(summary), 'text/html');
  };

  const handleDownloadJson = () => {
    triggerFileDownload(
      'hashguard-audit-report.json',
      exportReportAsJson(summary),
      'application/json'
    );
  };

  const handleDownloadCsv = () => {
    triggerFileDownload('hashguard-audit-report.csv', exportReportAsCsv(summary), 'text/csv');
  };

  return (
    <div className="space-y-6">
      {/* Header + Export Controls */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100">
            Executive Audit Report &amp; NIST SP 800-63B Remediation
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Mode: {summary.auditMode} · Elapsed: {(summary.elapsedMs / 1000).toFixed(2)}s · Measured Rate: {summary.hashesPerSec.toLocaleString('en-US')} H/s
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleDownloadHtml}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <FileText className="w-3.5 h-3.5" />
            Export HTML
          </button>
          <button
            type="button"
            onClick={handleDownloadJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <FileCode2 className="w-3.5 h-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={handleDownloadCsv}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {/* Severity Summary Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Hashes Evaluated</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {summary.totalHashes}
          </div>
          <div className="mt-1 text-xs text-slate-400">User-supplied offline export</div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-red-400 font-medium">Critical (Recovered)</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-red-400">
            {summary.criticalCount}
          </div>
          <div className="mt-1 text-xs text-slate-400">Immediate rotation required</div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-amber-400 font-medium">Weak Verifier Algorithm</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-amber-400">
            {summary.weakCount}
          </div>
          <div className="mt-1 text-xs text-slate-400">Fails NIST 800-63B §5.1.1.2</div>
        </div>
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-emerald-400 font-medium">Strong (Adaptive KDF)</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-emerald-400">
            {summary.strongCount}
          </div>
          <div className="mt-1 text-xs text-slate-400">Salted &amp; work-factor protected</div>
        </div>
      </div>

      {/* Algorithm Distribution & Remediation Guidance */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <div className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-100">Algorithm Distribution</h3>
          {algorithmBreakdown.length === 0 ? (
            <div className="text-xs text-slate-400 py-6">
              No hashes loaded.{' '}
              <button onClick={onBackToAuditor} className="text-emerald-400 underline">
                Return to Hash Auditor
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {algorithmBreakdown.map(([algo, count]) => {
                const pct = summary.totalHashes > 0 ? (count / summary.totalHashes) * 100 : 0;
                const isSafe = algo === 'bcrypt' || algo === 'Argon2';
                return (
                  <div key={algo} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-slate-200">{algo}</span>
                      <span className="font-mono tabular-nums text-slate-400">
                        {count} ({pct.toFixed(0)}%)
                      </span>
                    </div>
                    <div className="h-2 w-full bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className={`h-full ${isSafe ? 'bg-emerald-500' : 'bg-amber-500'}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="xl:col-span-7 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">
              Prioritized NIST SP 800-63B Remediation Plan
            </h3>
            <Download className="w-4 h-4 text-slate-500" />
          </div>
          <div className="space-y-3 text-xs">
            <div className="p-3.5 rounded-md bg-[#0B0F17] border border-slate-800 space-y-1">
              <div className="font-semibold text-red-400">
                Priority 1 · Rotate Cracked Credentials &amp; Blocklist Exposed Roots
              </div>
              <p className="text-slate-300 leading-relaxed">
                Invalidate any account whose hash matched dictionary, rule-mutation, or Markov patterns ({summary.crackedCount} found). Enforce NIST SP 800-63B §5.1.1.2 screening against common passwords and contextual variants.
              </p>
            </div>
            <div className="p-3.5 rounded-md bg-[#0B0F17] border border-slate-800 space-y-1">
              <div className="font-semibold text-amber-400">
                Priority 2 · Eliminate Fast &amp; Unsalted Digests (MD5, SHA-1, Raw SHA-256)
              </div>
              <p className="text-slate-300 leading-relaxed">
                Migrate legacy verifiers ({summary.weakCount + summary.criticalCount} non-compliant records) to Argon2id (m=64 MiB, t=3, p=1) or bcrypt (cost &gt;= 12) with unique 128-bit salts on next successful login or forced reset.
              </p>
            </div>
            <div className="p-3.5 rounded-md bg-[#0B0F17] border border-slate-800 space-y-1">
              <div className="font-semibold text-emerald-400">
                Priority 3 · Adopt Passphrase Length Over Arbitrary Composition
              </div>
              <p className="text-slate-300 leading-relaxed">
                Replace forced uppercase/symbol rotation rules—which drive users toward predictable templates like CapitalizedWord + Year + !—with 15+ character passphrases and continuous offline auditing.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
