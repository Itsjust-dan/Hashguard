import React, { useEffect, useMemo, useState } from 'react';
import { CheckCircle2, Eye, EyeOff, Gauge, XCircle } from 'lucide-react';
import { benchmarkLocalRates, LocalBenchmarkRates } from '../engine/hasher';
import { estimatePasswordStrength } from '../engine/estimator';

interface StrengthEstimatorViewProps {
  rates: LocalBenchmarkRates | null;
  setRates: React.Dispatch<React.SetStateAction<LocalBenchmarkRates | null>>;
}

const PRESET_EXAMPLES = [
  { label: 'Weak Legacy', value: 'Winter2024!' },
  { label: 'Short Complex', value: 'P@ss1!' },
  { label: 'Long Passphrase', value: 'cobalt-harbor-lantern-49-quartz' },
];

export const StrengthEstimatorView: React.FC<StrengthEstimatorViewProps> = ({
  rates,
  setRates,
}) => {
  const [candidate, setCandidate] = useState<string>('Winter2024!');
  const [reveal, setReveal] = useState<boolean>(true);
  const [benchmarking, setBenchmarking] = useState<boolean>(false);

  const runBenchmark = async () => {
    setBenchmarking(true);
    try {
      const measured = await benchmarkLocalRates();
      setRates(measured);
    } finally {
      setBenchmarking(false);
    }
  };

  useEffect(() => {
    if (!rates) {
      void runBenchmark();
    }
  }, []);

  const activeRates: LocalBenchmarkRates = rates ?? {
    md5PerSec: 450000,
    sha1PerSec: 180000,
    sha256PerSec: 165000,
    sha512PerSec: 140000,
    bcryptCost10PerSec: 14,
    argon2idEstimatedPerSec: 6,
    measuredAt: '',
  };

  const analysis = useMemo(
    () => estimatePasswordStrength(candidate, activeRates),
    [candidate, activeRates]
  );

  const ratingColor =
    analysis.overallRating === 'Critical'
      ? 'text-red-400'
      : analysis.overallRating === 'Weak'
      ? 'text-amber-400'
      : analysis.overallRating === 'Moderate'
      ? 'text-sky-400'
      : 'text-emerald-400';

  return (
    <div className="space-y-6">
      {/* Input Panel */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Plaintext Strength &amp; Crack-Time Estimator
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Evaluates theoretical keyspace, Markov structural predictability, and crack times using measured local hash rates. Never leaves browser memory.
            </p>
          </div>
          <button
            type="button"
            disabled={benchmarking}
            onClick={runBenchmark}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Gauge className="w-3.5 h-3.5" />
            {benchmarking ? 'Benchmarking CPU...' : 'Re-Measure Local Hash Rate'}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative flex-1 min-w-[240px]">
            <input
              type={reveal ? 'text' : 'password'}
              value={candidate}
              onChange={(e) => setCandidate(e.target.value)}
              placeholder="Enter a test password or passphrase..."
              aria-label="Password to evaluate"
              className="w-full rounded-md bg-[#0B0F17] border border-slate-800 pl-3.5 pr-10 py-2.5 text-sm font-mono text-slate-100 focus:outline-none focus:border-emerald-500/70"
            />
            <button
              type="button"
              onClick={() => setReveal((v) => !v)}
              aria-label={reveal ? 'Hide password' : 'Show password'}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 p-1"
            >
              {reveal ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>

          <div className="flex items-center gap-2">
            {PRESET_EXAMPLES.map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => setCandidate(preset.value)}
                className="px-3 py-2 text-xs font-medium text-slate-300 bg-[#0B0F17] hover:bg-slate-800 border border-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Effective Rating</div>
          <div className={`mt-1.5 text-2xl font-semibold ${ratingColor}`}>
            {analysis.overallRating}
          </div>
          <div className="mt-1 text-xs text-slate-400 tabular-nums">
            Length: {analysis.passwordLength} chars · Pool: {analysis.classes.poolSize}
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Raw Keyspace</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {analysis.rawKeyspaceDisplay}
          </div>
          <div className="mt-1 text-xs text-slate-400 tabular-nums">
            Theoretical: {analysis.rawEntropyBits} bits
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Effective Entropy</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {analysis.effectiveEntropyBits} <span className="text-sm font-normal text-slate-400">bits</span>
          </div>
          <div className="mt-1 text-xs text-slate-400">
            Adjusted for dictionary &amp; rule patterns
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Markov Surprisal</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {analysis.markovSurprisalBitsPerChar} <span className="text-sm font-normal text-slate-400">bits/ch</span>
          </div>
          <div className="mt-1 text-xs text-slate-400">
            Higher values resist frequency ordering
          </div>
        </div>
      </div>

      {/* Crack-Time Matrix + NIST Checks */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        <div className="xl:col-span-7 bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800">
            <h3 className="text-sm font-semibold text-slate-100">
              Estimated Time to Exhaust Effective Search Space
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Compares your browser&apos;s measured single-thread hash rate against an 8-GPU offline cracking cluster.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0D131F] text-xs font-medium text-slate-400">
                  <th className="py-2.5 px-4">Hash Algorithm</th>
                  <th className="py-2.5 px-4 text-right">Local Rate</th>
                  <th className="py-2.5 px-4 text-right">Local Crack Time</th>
                  <th className="py-2.5 px-4 text-right">GPU Cluster Est.</th>
                  <th className="py-2.5 px-4">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {analysis.estimates.map((row) => {
                  const sevStyle =
                    row.severity === 'Critical'
                      ? 'text-red-400'
                      : row.severity === 'Weak'
                      ? 'text-amber-400'
                      : 'text-emerald-400';
                  return (
                    <tr key={row.algorithm} className="hover:bg-slate-800/25">
                      <td className="py-3 px-4 font-medium text-slate-200">{row.algorithm}</td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">
                        {row.localRatePerSec.toLocaleString('en-US')} H/s
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                        {row.localTimeDisplay}
                      </td>
                      <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">
                        {row.gpuTimeDisplay}
                      </td>
                      <td className={`py-3 px-4 font-semibold ${sevStyle}`}>{row.severity}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-lg p-5 space-y-5">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">NIST SP 800-63B Policy Checks</h3>
            <div className="mt-3 space-y-3">
              {analysis.nistChecks.map((check, idx) => (
                <div key={idx} className="flex items-start gap-2.5 text-xs">
                  {check.passed ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  ) : (
                    <XCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  )}
                  <div>
                    <div className="font-medium text-slate-200">
                      {check.controlId} · {check.title}
                    </div>
                    <div className="text-slate-400 mt-0.5">{check.detail}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800">
            <h3 className="text-sm font-semibold text-slate-100">Detected Structural Habits</h3>
            {analysis.detectedPatterns.length === 0 ? (
              <p className="text-xs text-emerald-400 mt-2">
                No common dictionary roots, keyboard walks, or leetspeak templates detected.
              </p>
            ) : (
              <ul className="mt-2 space-y-1.5 text-xs text-amber-300 list-disc pl-4">
                {analysis.detectedPatterns.map((p, i) => (
                  <li key={i}>{p}</li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
