import {
  identifyHashFormat,
  ParsedHashInfo,
  verifyCandidateAgainstHash,
} from './hasher';
import { DEFAULT_TRAINING_CORPUS, PasswordMarkovModel } from './markov';
import { expandWordsWithRules, parseRuleSet } from './rules';
import { formatDurationSeconds } from './estimator';

export type AuditMode = 'dictionary' | 'rules' | 'bruteforce' | 'markov';

export type SeverityLevel = 'Critical' | 'Weak' | 'Strong';

export interface AuditHashResult {
  id: string;
  hash: string;
  info: ParsedHashInfo;
  status: 'Cracked' | 'Unrecovered' | 'Parameter Audit Only';
  recoveredPlaintext?: string;
  matchedBy?: string;
  timeToCrackMs?: number;
  severity: SeverityLevel;
  nistFindings: string[];
  remediation: string;
}

export interface AuditProgress {
  mode: AuditMode;
  status: 'idle' | 'running' | 'paused' | 'completed';
  candidatesTested: number;
  totalPlannedCandidates: number;
  keyspaceCoveredPct: number;
  estimatedFullKeyspaceTime: string;
  hashesPerSec: number;
  elapsedMs: number;
  crackedCount: number;
  totalHashes: number;
  currentCandidate: string;
}

export interface AuditCheckpoint {
  version: number;
  savedAt: string;
  mode: AuditMode;
  cursorIndex: number;
  candidatesTested: number;
  elapsedOffsetMs: number;
  hashesInput: string;
  wordlistInput: string;
  rulesInput: string;
  bruteCharset: string;
  bruteMaxLen: number;
  results: AuditHashResult[];
}

export const CHECKPOINT_STORAGE_KEY = 'hashguard_audit_checkpoint_v1';

export const SAMPLE_HASH_DATASET = [
  // MD5("password123")
  '482c811da5d5b4bc6d497ffa98491e38',
  // SHA-1("Admin2025!")
  '04611e788bc1ec5f54e6b6c05ce43f31e35042bd',
  // SHA-256("welcome1!")
  'b793a7ce1c4ea8277f794f055b5020cc83f1dc1614992096c202845dd99abab4',
  // MD5("Winter2024!")
  'e185aee3477b7e777944ea1644a0b646',
  // SHA-256("P@ssw0rd!") (leetspeak mutation of "password")
  '0e44ce7308af2b3de5232e4616403ce7d49ba2aec83f79c196409556422a4927',
  // bcrypt cost 10 ("correct-horse-battery-staple-94")
  '$2b$10$wX7t8G2l6K1j0N9m8P5qReK8hG2vX9qT5L3mN1pQ7rS9tU1vW3xY2',
  // Argon2id recommended configuration (parameter-audited)
  '$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHR2YWx1ZQ$9xK3mP2vL8nQ4rT7wY1zB5cD6fG8hJ0kL2mN4pQ6rS8',
].join('\n');

export const SAMPLE_WORDLIST = [
  'password',
  'admin',
  'welcome',
  'winter',
  'summer',
  'spring',
  'letmein',
  'qwerty',
  'security',
  'company',
  'access',
  'shadow',
  'coffee',
  'dragon',
  'master',
  '123456',
].join('\n');

export function assessResultSeverityAndNist(
  info: ParsedHashInfo,
  recoveredPlaintext?: string
): { severity: SeverityLevel; nistFindings: string[]; remediation: string } {
  const findings: string[] = [];

  if (recoveredPlaintext !== undefined) {
    findings.push('NIST 800-63B §5.1.1.2: Secret recovered by offline dictionary/pattern audit.');
    if (recoveredPlaintext.length < 8) {
      findings.push('NIST 800-63B §5.1.1.1: Fails minimum 8-character secret length.');
    }
    if (!info.nistCompliantAlgo) {
      findings.push(
        `NIST 800-63B §5.1.1.2: Stored using non-compliant fast/unsalted hash (${info.algorithm}).`
      );
    }
    return {
      severity: 'Critical',
      nistFindings: findings,
      remediation:
        'Force immediate password rotation to a 15+ character passphrase and migrate verifier storage to Argon2id (m=64MiB, t=3) or bcrypt (cost >= 12) with per-user 128-bit salts.',
    };
  }

  if (!info.nistCompliantAlgo) {
    findings.push(
      `NIST 800-63B §5.1.1.2: ${info.algorithm} lacks sufficient memory-hardness/work factor or unique salt.`
    );
    return {
      severity: 'Weak',
      nistFindings: findings,
      remediation: `Hash was not recovered in this bounded run, but ${info.algorithm} is vulnerable to high-speed offline GPU cracking and rainbow tables. Migrate to Argon2id or bcrypt (cost >= 12).`,
    };
  }

  findings.push('NIST 800-63B §5.1.1.2: Verifier uses salted, adaptive key-stretching algorithm.');
  return {
    severity: 'Strong',
    nistFindings: findings,
    remediation:
      'Maintain current KDF parameters and periodically review work factor against hardware advances.',
  };
}

export function generateBoundedBruteCandidates(
  charset: string,
  maxLen: number,
  cap = 2500
): { candidates: string[]; fullKeyspace: number } {
  const uniqueChars = Array.from(new Set(charset.split(''))).join('');
  if (!uniqueChars || maxLen < 1) {
    return { candidates: [], fullKeyspace: 0 };
  }

  let fullKeyspace = 0;
  for (let len = 1; len <= maxLen; len++) {
    fullKeyspace += Math.pow(uniqueChars.length, len);
  }

  const candidates: string[] = [];
  function backtrack(prefix: string, targetLen: number): void {
    if (candidates.length >= cap) return;
    if (prefix.length === targetLen) {
      candidates.push(prefix);
      return;
    }
    for (let i = 0; i < uniqueChars.length; i++) {
      backtrack(prefix + uniqueChars[i], targetLen);
      if (candidates.length >= cap) return;
    }
  }

  for (let len = 1; len <= maxLen && candidates.length < cap; len++) {
    backtrack('', len);
  }

  return { candidates, fullKeyspace };
}

export function buildCandidateStream(params: {
  mode: AuditMode;
  wordlistText: string;
  rulesText: string;
  bruteCharset: string;
  bruteMaxLen: number;
}): { candidates: string[]; fullKeyspace: number } {
  const baseWords = params.wordlistText
    .split(/\r?\n/)
    .map((w) => w.trim())
    .filter(Boolean);

  if (params.mode === 'dictionary') {
    const unique = Array.from(new Set(baseWords));
    return { candidates: unique, fullKeyspace: unique.length };
  }

  if (params.mode === 'rules') {
    const rules = parseRuleSet(params.rulesText);
    const expanded = expandWordsWithRules(baseWords, rules);
    return { candidates: expanded, fullKeyspace: expanded.length };
  }

  if (params.mode === 'markov') {
    const model = new PasswordMarkovModel([...DEFAULT_TRAINING_CORPUS, ...baseWords]);
    const seeded = expandWordsWithRules(baseWords.slice(0, 12), parseRuleSet(':\nc\nc $!\nc $1 $2 $3\nc $2 $0 $2 $4 $!\nc $2 $0 $2 $5 $!\nsa@ so0 $!'));
    const markovList = model.generateOrderedCandidates(4, 11, 450, seeded);
    const merged = Array.from(new Set([...markovList.map((m) => m.candidate), ...seeded]));
    return { candidates: merged, fullKeyspace: merged.length };
  }

  return generateBoundedBruteCandidates(params.bruteCharset, params.bruteMaxLen, 2500);
}

export async function runAuditStepBatch(params: {
  hashes: AuditHashResult[];
  candidates: string[];
  startIndex: number;
  batchSize: number;
  mode: AuditMode;
  fullKeyspace: number;
  startedAtMs: number;
  elapsedOffsetMs: number;
}): Promise<{
  nextIndex: number;
  updatedHashes: AuditHashResult[];
  crackedInBatch: number;
  lastCandidate: string;
  hashesPerSec: number;
  elapsedMs: number;
  keyspaceCoveredPct: number;
  estimatedFullKeyspaceTime: string;
}> {
  const {
    hashes,
    candidates,
    startIndex,
    batchSize,
    mode,
    fullKeyspace,
    startedAtMs,
    elapsedOffsetMs,
  } = params;

  const endIndex = Math.min(startIndex + batchSize, candidates.length);
  const updatedHashes = hashes.map((h) => ({ ...h }));
  let crackedInBatch = 0;
  let lastCandidate = '';

  const unresolvedIndices = updatedHashes
    .map((h, idx) => (h.status === 'Unrecovered' ? idx : -1))
    .filter((idx) => idx !== -1);

  for (let cIdx = startIndex; cIdx < endIndex; cIdx++) {
    const candidate = candidates[cIdx];
    lastCandidate = candidate;

    for (const hIdx of unresolvedIndices) {
      const target = updatedHashes[hIdx];
      if (target.status !== 'Unrecovered') continue;
      // Avoid blocking the browser UI on ultra-slow bcrypt against 2,500 brute-force candidates
      if (target.info.algorithm === 'bcrypt' && cIdx - startIndex > 4 && mode === 'bruteforce') {
        continue;
      }

      const matched = await verifyCandidateAgainstHash(candidate, target.info);
      if (matched) {
        const nowElapsed = elapsedOffsetMs + (performance.now() - startedAtMs);
        const assessed = assessResultSeverityAndNist(target.info, candidate);
        updatedHashes[hIdx] = {
          ...target,
          status: 'Cracked',
          recoveredPlaintext: candidate,
          matchedBy: mode,
          timeToCrackMs: Math.round(nowElapsed),
          severity: assessed.severity,
          nistFindings: assessed.nistFindings,
          remediation: assessed.remediation,
        };
        crackedInBatch += 1;
      }
    }
  }

  const elapsedMs = Math.max(elapsedOffsetMs + (performance.now() - startedAtMs), 1);
  const hashesPerSec = Math.round((endIndex / (elapsedMs / 1000)) * Math.max(unresolvedIndices.length, 1));
  const keyspaceCoveredPct =
    fullKeyspace > 0 ? Math.min(100, (endIndex / fullKeyspace) * 100) : 100;
  const estTotalSeconds = fullKeyspace / Math.max(hashesPerSec, 1);

  return {
    nextIndex: endIndex,
    updatedHashes,
    crackedInBatch,
    lastCandidate,
    hashesPerSec,
    elapsedMs,
    keyspaceCoveredPct,
    estimatedFullKeyspaceTime: formatDurationSeconds(estTotalSeconds),
  };
}

export function initializeHashRecords(rawText: string): AuditHashResult[] {
  const lines = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

  return lines.map((line, index) => {
    const info = identifyHashFormat(line);
    const assessed = assessResultSeverityAndNist(info, undefined);
    const isArgon2 = info.algorithm === 'Argon2';
    return {
      id: `hash-${index + 1}`,
      hash: line,
      info,
      status: isArgon2 ? 'Parameter Audit Only' : 'Unrecovered',
      severity: assessed.severity,
      nistFindings: assessed.nistFindings,
      remediation: assessed.remediation,
    };
  });
}

export function saveCheckpoint(cp: AuditCheckpoint): void {
  try {
    localStorage.setItem(CHECKPOINT_STORAGE_KEY, JSON.stringify(cp));
  } catch {
    // Ignore storage quota issues
  }
}

export function loadCheckpoint(): AuditCheckpoint | null {
  try {
    const raw = localStorage.getItem(CHECKPOINT_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as AuditCheckpoint;
  } catch {
    return null;
  }
}

export function clearCheckpoint(): void {
  try {
    localStorage.removeItem(CHECKPOINT_STORAGE_KEY);
  } catch {
    // Ignore
  }
}
