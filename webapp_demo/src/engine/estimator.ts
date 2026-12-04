import { LocalBenchmarkRates } from './hasher';
import { DEFAULT_TRAINING_CORPUS, PasswordMarkovModel } from './markov';

export interface CharacterClassBreakdown {
  hasLower: boolean;
  hasUpper: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
  poolSize: number;
}

export interface AlgorithmCrackEstimate {
  algorithm: string;
  localRatePerSec: number;
  localTimeDisplay: string;
  gpuReferenceRatePerSec: number;
  gpuTimeDisplay: string;
  severity: 'Critical' | 'Weak' | 'Strong';
}

export interface NistCheckItem {
  controlId: string;
  title: string;
  passed: boolean;
  detail: string;
}

export interface StrengthEstimateResult {
  passwordLength: number;
  classes: CharacterClassBreakdown;
  rawKeyspaceDisplay: string;
  rawEntropyBits: number;
  effectiveEntropyBits: number;
  markovSurprisalBitsPerChar: number;
  detectedPatterns: string[];
  overallRating: 'Critical' | 'Weak' | 'Moderate' | 'Strong';
  nistChecks: NistCheckItem[];
  estimates: AlgorithmCrackEstimate[];
}

const COMMON_WEAK_TOKENS = [
  'password',
  'admin',
  'welcome',
  'qwerty',
  'letmein',
  'summer',
  'winter',
  'spring',
  'autumn',
  'dragon',
  'master',
  'shadow',
  'coffee',
  'company',
  'security',
  '1234',
  '12345',
  '2024',
  '2025',
  '2026',
];

export function formatDurationSeconds(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds > 3.15576e16) {
    return '> 1 billion years';
  }
  if (seconds < 0.001) return '< 1 ms (instant)';
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toFixed(1)} sec`;
  const mins = seconds / 60;
  if (mins < 60) return `${mins.toFixed(1)} min`;
  const hours = mins / 60;
  if (hours < 24) return `${hours.toFixed(1)} hrs`;
  const days = hours / 24;
  if (days < 365.25) return `${days.toFixed(1)} days`;
  const years = days / 365.25;
  if (years < 1000) return `${years.toFixed(1)} yrs`;
  if (years < 1e6) return `${(years / 1e3).toFixed(1)}k yrs`;
  if (years < 1e9) return `${(years / 1e6).toFixed(1)}M yrs`;
  return `${(years / 1e9).toFixed(1)}B yrs`;
}

export function formatLargeNumber(n: number): string {
  if (!Number.isFinite(n)) return 'Overflow (> 10^308)';
  if (n < 1e6) return Math.round(n).toLocaleString('en-US');
  const exp = Math.floor(Math.log10(n));
  const mantissa = n / Math.pow(10, exp);
  return `${mantissa.toFixed(2)} x 10^${exp}`;
}

export function analyzeCharClasses(password: string): CharacterClassBreakdown {
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 33;

  return {
    hasLower,
    hasUpper,
    hasDigit,
    hasSymbol,
    poolSize: Math.max(poolSize, 1),
  };
}

function detectWeakPatterns(password: string): { patterns: string[]; penaltyBits: number } {
  const lower = password.toLowerCase();
  const normalizedLeet = lower
    .replace(/@/g, 'a')
    .replace(/3/g, 'e')
    .replace(/1/g, 'i')
    .replace(/0/g, 'o')
    .replace(/\$/g, 's');

  const patterns: string[] = [];
  let penaltyBits = 0;

  // SECURITY CONCEPT: Unconditional substring checks flag genuinely strong long
  // passphrases (e.g. "harbor-admin-lantern-quartz-49") as weak. Gating the penalty
  // by residual characters outside the matched token (< 10 chars) keeps high recall on
  // short concatenated secrets (e.g. "myadmin2025") without false alarms on passphrases.
  for (const token of COMMON_WEAK_TOKENS) {
    if (lower.includes(token) && password.length - token.length < 10) {
      patterns.push(`Contains common dictionary/year sequence ("${token}")`);
      penaltyBits += 18;
      break;
    } else if (normalizedLeet.includes(token) && password.length - token.length < 10) {
      patterns.push(`Contains predictable leetspeak substitution ("${token}")`);
      penaltyBits += 14;
      break;
    }
  }

  if (/(.)\1{2,}/.test(password)) {
    patterns.push('Contains repeated character runs (e.g. "aaa" or "111")');
    penaltyBits += 8;
  }

  if (/^(?:[A-Z][a-z]+)[0-9]{1,4}[!@#$%^&*]?$/.test(password)) {
    patterns.push('Matches classic CapitalizedWord + Digits + Symbol mutation template');
    penaltyBits += 14;
  }

  if (/(012|123|234|345|456|567|678|789|abc|qwe|asd|zxc)/i.test(password)) {
    patterns.push('Contains sequential keyboard or numeric walk');
    penaltyBits += 10;
  }

  return { patterns, penaltyBits };
}

const sharedMarkov = new PasswordMarkovModel(DEFAULT_TRAINING_CORPUS);

export function estimatePasswordStrength(
  password: string,
  rates: LocalBenchmarkRates
): StrengthEstimateResult {
  const classes = analyzeCharClasses(password);
  const len = password.length;

  const rawKeyspace = len === 0 ? 0 : Math.pow(classes.poolSize, len);
  const rawEntropyBits = len === 0 ? 0 : len * Math.log2(classes.poolSize);

  const { patterns, penaltyBits } = detectWeakPatterns(password);
  const markovScore = sharedMarkov.scorePassword(password);

  // Effective entropy blends theoretical keyspace minus structural penalties,
  // bounded by Markov surprisal so predictable human patterns cannot masquerade as random.
  const markovTotalBits = Math.max(0, -markovScore.logProb);
  const penalizedBits = Math.max(0, rawEntropyBits - penaltyBits);
  const effectiveEntropyBits =
    len === 0
      ? 0
      : Math.min(
          penalizedBits,
          patterns.length > 0 ? Math.min(penalizedBits, markovTotalBits + 10) : penalizedBits
        );

  // Expected guesses = 0.5 * 2^(effectiveEntropyBits) for average-case crack time
  const effectiveSearchSpace = Math.pow(2, effectiveEntropyBits) * 0.5;

  // Reference offline GPU rig rates (illustrative high-end 8x RTX-4090 class cluster)
  const algoSpecs = [
    {
      algorithm: 'MD5 (Unsalted Legacy)',
      localRate: rates.md5PerSec,
      gpuRate: 1.6e11,
    },
    {
      algorithm: 'SHA-1 (Unsalted Legacy)',
      localRate: rates.sha1PerSec,
      gpuRate: 5.5e10,
    },
    {
      algorithm: 'SHA-256 (Unsalted Fast)',
      localRate: rates.sha256PerSec,
      gpuRate: 2.2e10,
    },
    {
      algorithm: 'bcrypt (Cost 10)',
      localRate: rates.bcryptCost10PerSec,
      gpuRate: 1.8e5,
    },
    {
      algorithm: 'Argon2id (64 MiB, t=3)',
      localRate: rates.argon2idEstimatedPerSec,
      gpuRate: 4.2e4,
    },
  ];

  const estimates: AlgorithmCrackEstimate[] = algoSpecs.map((spec) => {
    const localSec = len === 0 ? 0 : effectiveSearchSpace / Math.max(spec.localRate, 1);
    const gpuSec = len === 0 ? 0 : effectiveSearchSpace / Math.max(spec.gpuRate, 1);

    let severity: 'Critical' | 'Weak' | 'Strong' = 'Strong';
    if (gpuSec < 86400 * 7) {
      severity = 'Critical';
    } else if (gpuSec < 86400 * 365 * 5) {
      severity = 'Weak';
    }

    return {
      algorithm: spec.algorithm,
      localRatePerSec: spec.localRate,
      localTimeDisplay: formatDurationSeconds(localSec),
      gpuReferenceRatePerSec: spec.gpuRate,
      gpuTimeDisplay: formatDurationSeconds(gpuSec),
      severity,
    };
  });

  let overallRating: 'Critical' | 'Weak' | 'Moderate' | 'Strong' = 'Strong';
  if (effectiveEntropyBits < 35 || len < 8) {
    overallRating = 'Critical';
  } else if (effectiveEntropyBits < 52) {
    overallRating = 'Weak';
  } else if (effectiveEntropyBits < 70) {
    overallRating = 'Moderate';
  }

  const nistChecks: NistCheckItem[] = [
    {
      controlId: 'NIST 800-63B §5.1.1.1',
      title: 'Minimum 8-character length (15+ recommended)',
      passed: len >= 8,
      detail:
        len >= 15
          ? `Length is ${len} characters (meets high-assurance passphrase guidance).`
          : len >= 8
          ? `Length is ${len} characters (meets minimum floor; 15+ recommended).`
          : `Length is ${len} characters (fails mandatory 8-character minimum).`,
    },
    {
      controlId: 'NIST 800-63B §5.1.1.2',
      title: 'Screen against common/dictionary & contextual patterns',
      passed: patterns.length === 0 && effectiveEntropyBits >= 45,
      detail:
        patterns.length === 0
          ? 'No common dictionary roots or template mutations detected.'
          : `${patterns.length} predictable pattern indicator(s) found.`,
    },
    {
      controlId: 'NIST 800-63B §5.1.1.2',
      title: 'Avoid arbitrary composition rules in favor of length',
      passed: len >= 12,
      detail:
        len >= 12
          ? 'Sufficient length to resist offline dictionary+rule expansion under slow KDFs.'
          : 'Short secrets rely heavily on symbol complexity, which rule attacks predict.',
    },
  ];

  return {
    passwordLength: len,
    classes,
    rawKeyspaceDisplay: len === 0 ? '0' : formatLargeNumber(rawKeyspace),
    rawEntropyBits: Number(rawEntropyBits.toFixed(1)),
    effectiveEntropyBits: Number(effectiveEntropyBits.toFixed(1)),
    markovSurprisalBitsPerChar: Number(markovScore.avgSurprisalBits.toFixed(2)),
    detectedPatterns: patterns,
    overallRating,
    nistChecks,
    estimates,
  };
}
