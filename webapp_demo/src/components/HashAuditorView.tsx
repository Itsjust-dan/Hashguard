import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  FileUp,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react';
import {
  AuditCheckpoint,
  AuditHashResult,
  AuditMode,
  AuditProgress,
  buildCandidateStream,
  clearCheckpoint,
  generateBoundedBruteCandidates,
  initializeHashRecords,
  loadCheckpoint,
  runAuditStepBatch,
  SAMPLE_HASH_DATASET,
  SAMPLE_WORDLIST,
  saveCheckpoint,
} from '../engine/auditor';
import { generateSampleHash } from '../engine/hasher';
import { DEFAULT_TRAINING_CORPUS, PasswordMarkovModel } from '../engine/markov';
import { applyRule, DEFAULT_RULE_TEXT, parseRuleSet } from '../engine/rules';
import { formatDurationSeconds, formatLargeNumber } from '../engine/estimator';

interface HashAuditorViewProps {
  results: AuditHashResult[];
  setResults: React.Dispatch<React.SetStateAction<AuditHashResult[]>>;
  progress: AuditProgress;
  setProgress: React.Dispatch<React.SetStateAction<AuditProgress>>;
  onOpenReports: () => void;
}

const MODE_OPTIONS: { id: AuditMode; label: string; summary: string }[] = [
  {
    id: 'dictionary',
    label: 'Dictionary',
    summary: 'Tests exported hashes against a user-supplied wordlist file.',
  },
  {
    id: 'rules',
    label: 'Rule Mutations',
    summary: 'Expands wordlist entries using Hashcat-style capitalization, leetspeak, and suffix rules.',
  },
  {
    id: 'bruteforce',
    label: 'Bounded Brute-Force',
    summary: 'Searches configurable charset/length combinations and projects full keyspace crack time.',
  },
  {
    id: 'markov',
    label: 'Markov Weighted',
    summary: 'Orders candidate guesses by n-gram transition probability instead of alphabetical order.',
  },
];

export const HashAuditorView: React.FC<HashAuditorViewProps> = ({
  results,
  setResults,
  progress,
  setProgress,
  onOpenReports,
}) => {
  const [hashesInput, setHashesInput] = useState<string>(SAMPLE_HASH_DATASET);
  const [wordlistInput, setWordlistInput] = useState<string>(SAMPLE_WORDLIST);
  const [rulesInput, setRulesInput] = useState<string>(DEFAULT_RULE_TEXT);
  const [mode, setMode] = useState<AuditMode>('rules');
  const [bruteCharset, setBruteCharset] = useState<string>('abcdefghijklmnopqrstuvwxyz0123456789');
  const [bruteMaxLen, setBruteMaxLen] = useState<number>(3);
  const [savedCheckpoint, setSavedCheckpoint] = useState<AuditCheckpoint | null>(() => loadCheckpoint());

  // Offline test hash generator state
  const [genPlaintext, setGenPlaintext] = useState<string>('Audit2026!');
  const [genAlgo, setGenAlgo] = useState<'MD5' | 'SHA-1' | 'SHA-256' | 'SHA-512' | 'bcrypt'>('SHA-256');
  const [genBusy, setGenBusy] = useState<boolean>(false);

  const runningRef = useRef<boolean>(false);
  const hashFileInputRef = useRef<HTMLInputElement | null>(null);
  const wordlistFileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (results.length === 0) {
      setResults(initializeHashRecords(hashesInput));
    }
  }, []);

  // Re-initialize results when hashesInput changes while idle
  const handleHashesTextChange = (nextText: string) => {
    setHashesInput(nextText);
    if (!runningRef.current) {
      const initialized = initializeHashRecords(nextText);
      setResults(initialized);
      setProgress((prev) => ({
        ...prev,
        status: 'idle',
        candidatesTested: 0,
        keyspaceCoveredPct: 0,
        crackedCount: 0,
        totalHashes: initialized.length,
        currentCandidate: '',
      }));
    }
  };

  const parsedRules = useMemo(() => parseRuleSet(rulesInput), [rulesInput]);

  const rulePreviewItems = useMemo(() => {
    const firstWord = wordlistInput.split(/\r?\n/).map((w) => w.trim()).find(Boolean) ?? 'password';
    return parsedRules.slice(0, 6).map((rule) => ({
      rule: rule.raw,
      output: applyRule(firstWord, rule),
      description: rule.description,
    }));
  }, [wordlistInput, parsedRules]);

  const markovPreview = useMemo(() => {
    const words = wordlistInput.split(/\r?\n/).map((w) => w.trim()).filter(Boolean);
    const model = new PasswordMarkovModel([...DEFAULT_TRAINING_CORPUS, ...words]);
    return model.generateOrderedCandidates(4, 10, 8, words.slice(0, 5));
  }, [wordlistInput]);

  const bruteProjection = useMemo(() => {
    const { fullKeyspace } = generateBoundedBruteCandidates(bruteCharset, bruteMaxLen, 50);
    const assumedRate = 12000;
    return {
      keyspaceDisplay: formatLargeNumber(fullKeyspace),
      estTime: formatDurationSeconds(fullKeyspace / assumedRate),
    };
  }, [bruteCharset, bruteMaxLen]);

  const executeAuditLoop = async (
    initialRecords: AuditHashResult[],
    startCursor: number,
    elapsedOffsetMs: number,
    activeMode: AuditMode
  ) => {
    runningRef.current = true;
    const { candidates, fullKeyspace } = buildCandidateStream({
      mode: activeMode,
      wordlistText: wordlistInput,
      rulesText: rulesInput,
      bruteCharset,
      bruteMaxLen,
    });

    let workingResults = initialRecords;
    let cursor = startCursor;
    const startedAtMs = performance.now();

    setProgress({
      mode: activeMode,
      status: 'running',
      candidatesTested: cursor,
      totalPlannedCandidates: candidates.length,
      keyspaceCoveredPct: fullKeyspace > 0 ? (cursor / fullKeyspace) * 100 : 0,
      estimatedFullKeyspaceTime: 'Calculating...',
      hashesPerSec: 0,
      elapsedMs: elapsedOffsetMs,
      crackedCount: workingResults.filter((r) => r.status === 'Cracked').length,
      totalHashes: workingResults.length,
      currentCandidate: candidates[cursor] ?? '',
    });

    while (runningRef.current && cursor < candidates.length) {
      const unresolvedCount = workingResults.filter((r) => r.status === 'Unrecovered').length;
      if (unresolvedCount === 0) break;

      const batchSize = activeMode === 'bruteforce' ? 120 : 35;
      const step = await runAuditStepBatch({
        hashes: workingResults,
        candidates,
        startIndex: cursor,
        batchSize,
        mode: activeMode,
        fullKeyspace,
        startedAtMs,
        elapsedOffsetMs,
      });

      workingResults = step.updatedHashes;
      cursor = step.nextIndex;
      const crackedCount = workingResults.filter((r) => r.status === 'Cracked').length;

      setResults(workingResults);
      setProgress({
        mode: activeMode,
        status: runningRef.current ? 'running' : 'paused',
        candidatesTested: cursor,
        totalPlannedCandidates: candidates.length,
        keyspaceCoveredPct: step.keyspaceCoveredPct,
        estimatedFullKeyspaceTime: step.estimatedFullKeyspaceTime,
        hashesPerSec: step.hashesPerSec,
        elapsedMs: step.elapsedMs,
        crackedCount,
        totalHashes: workingResults.length,
        currentCandidate: step.lastCandidate,
      });

      if (!runningRef.current) {
        const cp: AuditCheckpoint = {
          version: 1,
          savedAt: new Date().toISOString(),
          mode: activeMode,
          cursorIndex: cursor,
          candidatesTested: cursor,
          elapsedOffsetMs: step.elapsedMs,
          hashesInput,
          wordlistInput,
          rulesInput,
          bruteCharset,
          bruteMaxLen,
          results: workingResults,
        };
        saveCheckpoint(cp);
        setSavedCheckpoint(cp);
        return;
      }

      // Yield to browser frame so live progress & pause controls remain responsive
      await new Promise((resolve) => setTimeout(resolve, 16));
    }

    runningRef.current = false;
    clearCheckpoint();
    setSavedCheckpoint(null);
    setProgress((prev) => ({
      ...prev,
      status: 'completed',
      keyspaceCoveredPct: prev.totalPlannedCandidates > 0 && cursor >= prev.totalPlannedCandidates ? 100 : prev.keyspaceCoveredPct,
    }));
  };

  const handleStartAudit = () => {
    if (runningRef.current) return;
    const fresh = initializeHashRecords(hashesInput);
    setResults(fresh);
    clearCheckpoint();
    setSavedCheckpoint(null);
    void executeAuditLoop(fresh, 0, 0, mode);
  };

  const handlePauseAudit = () => {
    runningRef.current = false;
  };

  const handleResumeCheckpoint = () => {
    if (!savedCheckpoint || runningRef.current) return;
    setHashesInput(savedCheckpoint.hashesInput);
    setWordlistInput(savedCheckpoint.wordlistInput);
    setRulesInput(savedCheckpoint.rulesInput);
    setBruteCharset(savedCheckpoint.bruteCharset);
    setBruteMaxLen(savedCheckpoint.bruteMaxLen);
    setMode(savedCheckpoint.mode);
    setResults(savedCheckpoint.results);
    void executeAuditLoop(
      savedCheckpoint.results,
      savedCheckpoint.cursorIndex,
      savedCheckpoint.elapsedOffsetMs,
      savedCheckpoint.mode
    );
  };

  const handleReset = () => {
    runningRef.current = false;
    clearCheckpoint();
    setSavedCheckpoint(null);
    const initialized = initializeHashRecords(hashesInput);
    setResults(initialized);
    setProgress({
      mode,
      status: 'idle',
      candidatesTested: 0,
      totalPlannedCandidates: 0,
      keyspaceCoveredPct: 0,
      estimatedFullKeyspaceTime: '-',
      hashesPerSec: 0,
      elapsedMs: 0,
      crackedCount: 0,
      totalHashes: initialized.length,
      currentCandidate: '',
    });
  };

  const handleAppendGeneratedHash = async () => {
    if (!genPlaintext) return;
    setGenBusy(true);
    try {
      const digest = await generateSampleHash(genPlaintext, genAlgo, 10);
      const nextText = hashesInput.trim() ? `${hashesInput.trim()}\n${digest}` : digest;
      handleHashesTextChange(nextText);
    } finally {
      setGenBusy(false);
    }
  };

  const handleFileUpload = (
    event: React.ChangeEvent<HTMLInputElement>,
    setter: (text: string) => void
  ) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setter(reader.result);
      }
    };
    reader.readAsText(file);
    event.target.value = '';
  };

  const isRunning = progress.status === 'running';

  return (
    <div className="space-y-6">
      {/* Live Telemetry Strip (4-column grid, tabular figures) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Audit Status &amp; Coverage</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-100">
              {progress.keyspaceCoveredPct.toFixed(1)}%
            </span>
            <span className="text-xs text-slate-400 capitalize">{progress.status}</span>
          </div>
          <div className="mt-2.5 h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
            <div
              className="h-full bg-emerald-500 transition-all duration-150"
              style={{ width: `${Math.min(100, progress.keyspaceCoveredPct)}%` }}
            />
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Throughput Rate</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {progress.hashesPerSec.toLocaleString('en-US')} <span className="text-sm font-normal text-slate-400">H/s</span>
          </div>
          <div className="mt-1.5 text-xs text-slate-400 truncate font-mono tabular-nums">
            Tested: {progress.candidatesTested.toLocaleString('en-US')} / {progress.totalPlannedCandidates.toLocaleString('en-US')}
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Elapsed &amp; Projection</div>
          <div className="mt-1.5 text-2xl font-semibold font-mono tabular-nums text-slate-100">
            {(progress.elapsedMs / 1000).toFixed(2)}s
          </div>
          <div className="mt-1.5 text-xs text-slate-400 truncate">
            Full keyspace est: {progress.estimatedFullKeyspaceTime}
          </div>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-lg p-4">
          <div className="text-xs text-slate-400">Hashes Recovered</div>
          <div className="mt-1.5 flex items-baseline justify-between gap-2">
            <span className="text-2xl font-semibold font-mono tabular-nums text-slate-100">
              {results.filter((r) => r.status === 'Cracked').length}
              <span className="text-sm font-normal text-slate-400"> / {results.length}</span>
            </span>
            <button
              onClick={onOpenReports}
              className="text-xs font-medium text-emerald-400 hover:text-emerald-300 transition-colors whitespace-nowrap shrink-0"
            >
              View Report
            </button>
          </div>
          <div className="mt-1.5 text-xs text-slate-400 truncate font-mono">
            {progress.currentCandidate ? `Probe: ${progress.currentCandidate}` : 'Ready for offline audit'}
          </div>
        </div>
      </div>

      {/* Input & Mode Configuration Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
        {/* Left: User-Supplied Hashes + Offline Test Hash Builder */}
        <div className="xl:col-span-6 bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col justify-between space-y-5">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-slate-100">Target Hash Set</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Paste exported hashes (one per line) or upload a local hash file.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <input
                  ref={hashFileInputRef}
                  type="file"
                  accept=".txt,.hashes,.csv"
                  className="hidden"
                  onChange={(e) => handleFileUpload(e, handleHashesTextChange)}
                />
                <button
                  type="button"
                  disabled={isRunning}
                  onClick={() => hashFileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800/80 hover:bg-slate-800 border border-slate-700 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <FileUp className="w-3.5 h-3.5" />
                  Upload File
                </button>
                <button
                  type="button"
                  disabled={isRunning}
                  onClick={() => handleHashesTextChange(SAMPLE_HASH_DATASET)}
                  className="px-3 py-1.5 text-xs font-medium text-slate-200 bg-slate-800/80 hover:bg-slate-800 border border-slate-700 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  Load Sample Set
                </button>
              </div>
            </div>

            <textarea
              value={hashesInput}
              disabled={isRunning}
              onChange={(e) => handleHashesTextChange(e.target.value)}
              rows={7}
              spellCheck={false}
              aria-label="Exported password hashes"
              placeholder="Paste MD5, SHA-1, SHA-256, SHA-512, bcrypt, or Argon2 hashes..."
              className="w-full rounded-md bg-[#0B0F17] border border-slate-800 px-3.5 py-2.5 text-xs font-mono text-slate-200 placeholder:text-slate-600 focus:outline-none focus:border-emerald-500/70 disabled:opacity-60"
            />
          </div>

          {/* Offline Sample Hash Generator */}
          <div className="pt-4 border-t border-slate-800/90 space-y-2.5">
            <div className="text-xs font-medium text-slate-300">
              Generate Local Test Hash (Offline Sandbox)
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <input
                type="text"
                value={genPlaintext}
                onChange={(e) => setGenPlaintext(e.target.value)}
                placeholder="Test secret..."
                aria-label="Test secret for offline hash generation"
                className="flex-1 min-w-[140px] rounded-md bg-[#0B0F17] border border-slate-800 px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500/70"
              />
              <select
                value={genAlgo}
                onChange={(e) => setGenAlgo(e.target.value as typeof genAlgo)}
                aria-label="Hash algorithm"
                className="rounded-md bg-[#0B0F17] border border-slate-800 px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-emerald-500/70"
              >
                <option value="MD5">MD5</option>
                <option value="SHA-1">SHA-1</option>
                <option value="SHA-256">SHA-256</option>
                <option value="SHA-512">SHA-512</option>
                <option value="bcrypt">bcrypt (cost 10)</option>
              </select>
              <button
                type="button"
                disabled={genBusy || isRunning || !genPlaintext}
                onClick={handleAppendGeneratedHash}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-100 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <Wrench className="w-3.5 h-3.5" />
                {genBusy ? 'Hashing...' : 'Append Hash'}
              </button>
            </div>
          </div>
        </div>

        {/* Right: Audit Mode Selector & Mode Parameters */}
        <div className="xl:col-span-6 bg-[#111827] border border-slate-800 rounded-lg p-5 flex flex-col justify-between space-y-5">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-base font-semibold text-slate-100">Audit Engine Strategy</h2>
              <span className="text-xs text-slate-400">Offline Local Execution</span>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 p-1 bg-[#0B0F17] border border-slate-800 rounded-lg">
              {MODE_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  disabled={isRunning}
                  onClick={() => setMode(opt.id)}
                  className={`px-2.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap truncate ${
                    mode === opt.id
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/40'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <p className="text-xs text-slate-400">
              {MODE_OPTIONS.find((m) => m.id === mode)?.summary}
            </p>

            {/* Mode-Specific Controls */}
            {mode === 'dictionary' && (
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-300">Wordlist Candidates</span>
                  <div>
                    <input
                      ref={wordlistFileInputRef}
                      type="file"
                      accept=".txt"
                      className="hidden"
                      onChange={(e) => handleFileUpload(e, setWordlistInput)}
                    />
                    <button
                      type="button"
                      disabled={isRunning}
                      onClick={() => wordlistFileInputRef.current?.click()}
                      className="text-xs text-emerald-400 hover:text-emerald-300 whitespace-nowrap"
                    >
                      Import .txt Wordlist
                    </button>
                  </div>
                </div>
                <textarea
                  value={wordlistInput}
                  disabled={isRunning}
                  onChange={(e) => setWordlistInput(e.target.value)}
                  rows={6}
                  spellCheck={false}
                  className="w-full rounded-md bg-[#0B0F17] border border-slate-800 px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500/70"
                />
              </div>
            )}

            {mode === 'rules' && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <span className="text-xs font-medium text-slate-300">
                    Editable Rule File ({parsedRules.length} active rules)
                  </span>
                  <textarea
                    value={rulesInput}
                    disabled={isRunning}
                    onChange={(e) => setRulesInput(e.target.value)}
                    rows={6}
                    spellCheck={false}
                    className="w-full rounded-md bg-[#0B0F17] border border-slate-800 px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500/70"
                  />
                </div>
                <div className="space-y-1.5">
                  <span className="text-xs font-medium text-slate-300">Live Rule Expansion Preview</span>
                  <div className="rounded-md bg-[#0B0F17] border border-slate-800 p-2.5 space-y-1.5 h-[142px] overflow-y-auto">
                    {rulePreviewItems.map((item, idx) => (
                      <div key={idx} className="flex items-center justify-between text-xs gap-2">
                        <span className="font-mono text-slate-400 truncate">{item.rule}</span>
                        <span className="font-mono text-emerald-300 truncate">{item.output}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {mode === 'bruteforce' && (
              <div className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <div className="sm:col-span-2 space-y-1">
                    <label className="text-xs font-medium text-slate-300">Character Set</label>
                    <input
                      type="text"
                      value={bruteCharset}
                      disabled={isRunning}
                      onChange={(e) => setBruteCharset(e.target.value)}
                      className="w-full rounded-md bg-[#0B0F17] border border-slate-800 px-3 py-2 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500/70"
                    />
                  </div>
                  <div className="space-y-1">
                    <label className="text-xs font-medium text-slate-300">Max Length (1-5)</label>
                    <input
                      type="number"
                      min={1}
                      max={5}
                      value={bruteMaxLen}
                      disabled={isRunning}
                      onChange={(e) =>
                        setBruteMaxLen(Math.max(1, Math.min(5, Number(e.target.value) || 1)))
                      }
                      className="w-full rounded-md bg-[#0B0F17] border border-slate-800 px-3 py-2 text-xs font-mono tabular-nums text-slate-200 focus:outline-none focus:border-emerald-500/70"
                    />
                  </div>
                </div>
                <div className="rounded-md bg-[#0B0F17] border border-slate-800 px-3 py-2.5 text-xs text-slate-300 flex flex-wrap items-center justify-between gap-2">
                  <span>Full Keyspace: <strong className="font-mono text-slate-100">{bruteProjection.keyspaceDisplay}</strong></span>
                  <span>Est. Complete Time @ 12k H/s: <strong className="font-mono text-amber-300">{bruteProjection.estTime}</strong></span>
                </div>
              </div>
            )}

            {mode === 'markov' && (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-300">Top Probability-Ordered Candidates</span>
                  <span className="text-slate-400">N-gram transition model</span>
                </div>
                <div className="rounded-md bg-[#0B0F17] border border-slate-800 p-2.5 grid grid-cols-2 gap-2 h-[142px] overflow-y-auto">
                  {markovPreview.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between text-xs font-mono px-2 py-1 bg-slate-900/70 rounded">
                      <span className="text-slate-200 truncate">{item.candidate}</span>
                      <span className="text-slate-400 tabular-nums">{item.logLikelihood.toFixed(1)}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Primary Action Bar */}
          <div className="pt-4 border-t border-slate-800/90 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {!isRunning ? (
                <button
                  type="button"
                  onClick={handleStartAudit}
                  disabled={results.length === 0}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-emerald-400 hover:bg-emerald-300 rounded-md transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  <Play className="w-3.5 h-3.5" />
                  Start Offline Audit
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handlePauseAudit}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-amber-950 bg-amber-400 hover:bg-amber-300 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Pause className="w-3.5 h-3.5" />
                  Pause &amp; Save Checkpoint
                </button>
              )}

              {savedCheckpoint && !isRunning && (
                <button
                  type="button"
                  onClick={handleResumeCheckpoint}
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-emerald-300 bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/40 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  Resume ({savedCheckpoint.cursorIndex} tested)
                </button>
              )}
            </div>

            <button
              type="button"
              onClick={handleReset}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 hover:text-slate-100 bg-slate-800/70 hover:bg-slate-800 border border-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset
            </button>
          </div>
        </div>
      </div>

      {/* Results Table */}
      <div className="bg-[#111827] border border-slate-800 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Audit Findings &amp; NIST SP 800-63B Classification</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Format detection, salt verification, recovery status, and remediation guidance per hash.
            </p>
          </div>
          <div className="text-xs text-slate-400 tabular-nums">
            {results.length} Hash Records
          </div>
        </div>

        {results.length === 0 ? (
          <div className="p-10 text-center text-sm text-slate-400">
            Paste one or more exported hashes above or click Load Sample Set to start auditing.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-[#0D131F] text-xs font-medium text-slate-400">
                  <th className="py-3 px-4">Hash Digest</th>
                  <th className="py-3 px-4">Algorithm &amp; Salt</th>
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Audit Result</th>
                  <th className="py-3 px-4">NIST 800-63B &amp; Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {results.map((item) => {
                  const severityStyle =
                    item.severity === 'Critical'
                      ? 'text-red-400'
                      : item.severity === 'Weak'
                      ? 'text-amber-400'
                      : 'text-emerald-400';

                  return (
                    <tr key={item.id} className="hover:bg-slate-800/30 transition-colors align-top">
                      <td className="py-3.5 px-4 font-mono text-slate-200 max-w-[220px] truncate" title={item.hash}>
                        {item.hash}
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <div className="font-medium text-slate-200">{item.info.algorithm}</div>
                        <div className="text-slate-400 mt-0.5">
                          {item.info.salted ? 'Salted' : 'Unsalted'} · {item.info.costSummary}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1.5 font-semibold ${severityStyle}`}>
                          {item.severity === 'Strong' ? (
                            <ShieldCheck className="w-3.5 h-3.5" />
                          ) : (
                            <ShieldAlert className="w-3.5 h-3.5" />
                          )}
                          {item.severity}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        {item.status === 'Cracked' ? (
                          <div>
                            <div className="font-mono text-red-300 font-medium">
                              {item.recoveredPlaintext}
                            </div>
                            <div className="text-slate-400 mt-0.5 tabular-nums">
                              Cracked in {item.timeToCrackMs ?? 0} ms ({item.matchedBy})
                            </div>
                          </div>
                        ) : (
                          <div className="text-slate-300">{item.status}</div>
                        )}
                      </td>
                      <td className="py-3.5 px-4 min-w-[280px] max-w-[420px]">
                        <div className="text-slate-200">{item.nistFindings[0]}</div>
                        <div className="text-slate-400 mt-1 leading-relaxed">{item.remediation}</div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
