import bcrypt from 'bcryptjs';
import { md5Hex } from './md5';

export type HashAlgorithm =
  | 'MD5'
  | 'SHA-1'
  | 'SHA-256'
  | 'SHA-512'
  | 'bcrypt'
  | 'Argon2'
  | 'Unknown';

export interface ParsedHashInfo {
  raw: string;
  algorithm: HashAlgorithm;
  salted: boolean;
  costSummary: string;
  nistCompliantAlgo: boolean;
  costFactor?: number;
  argon2Params?: {
    variant: string;
    memoryKiB: number;
    iterations: number;
    parallelism: number;
  };
}

export interface LocalBenchmarkRates {
  md5PerSec: number;
  sha1PerSec: number;
  sha256PerSec: number;
  sha512PerSec: number;
  bcryptCost10PerSec: number;
  argon2idEstimatedPerSec: number;
  measuredAt: string;
}

const HEX_RE = /^[a-fA-F0-9]+$/;

export function identifyHashFormat(rawInput: string): ParsedHashInfo {
  const raw = rawInput.trim();

  // bcrypt PHC-style format: $2a$10$... / $2b$12$... / $2y$10$...
  const bcryptMatch = raw.match(/^\$(2[aby])\$(\d{2})\$([./A-Za-z0-9]{53})$/);
  if (bcryptMatch) {
    const cost = parseInt(bcryptMatch[2], 10);
    return {
      raw,
      algorithm: 'bcrypt',
      salted: true,
      costSummary: `cost=${cost} (2^${cost} rounds)`,
      nistCompliantAlgo: cost >= 10,
      costFactor: cost,
    };
  }

  // Argon2 PHC format: $argon2id$v=19$m=65536,t=3,p=1$salt$hash
  const argonMatch = raw.match(
    /^\$(argon2id|argon2i|argon2d)\$(?:v=\d+\$)?m=(\d+),t=(\d+),p=(\d)\$([^$]+)\$([^$]+)$/
  );
  if (argonMatch) {
    const variant = argonMatch[1];
    const memoryKiB = parseInt(argonMatch[2], 10);
    const iterations = parseInt(argonMatch[3], 10);
    const parallelism = parseInt(argonMatch[4], 10);
    const compliant = variant === 'argon2id' && memoryKiB >= 19456 && iterations >= 2;
    return {
      raw,
      algorithm: 'Argon2',
      salted: true,
      costSummary: `${variant} · m=${Math.round(memoryKiB / 1024)}MiB · t=${iterations} · p=${parallelism}`,
      nistCompliantAlgo: compliant,
      argon2Params: { variant, memoryKiB, iterations, parallelism },
    };
  }

  if (HEX_RE.test(raw)) {
    if (raw.length === 32) {
      return {
        raw,
        algorithm: 'MD5',
        salted: false,
        costSummary: 'Unsalted · 128-bit fast digest',
        nistCompliantAlgo: false,
      };
    }
    if (raw.length === 40) {
      return {
        raw,
        algorithm: 'SHA-1',
        salted: false,
        costSummary: 'Unsalted · 160-bit fast digest',
        nistCompliantAlgo: false,
      };
    }
    if (raw.length === 64) {
      return {
        raw,
        algorithm: 'SHA-256',
        salted: false,
        costSummary: 'Unsalted · 256-bit fast digest',
        nistCompliantAlgo: false,
      };
    }
    if (raw.length === 128) {
      return {
        raw,
        algorithm: 'SHA-512',
        salted: false,
        costSummary: 'Unsalted · 512-bit fast digest',
        nistCompliantAlgo: false,
      };
    }
  }

  return {
    raw,
    algorithm: 'Unknown',
    salted: false,
    costSummary: 'Unrecognized hash format',
    nistCompliantAlgo: false,
  };
}

function bytesToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function digestFastHex(
  plaintext: string,
  algo: 'MD5' | 'SHA-1' | 'SHA-256' | 'SHA-512'
): Promise<string> {
  if (algo === 'MD5') {
    return md5Hex(plaintext);
  }
  const encoded = new TextEncoder().encode(plaintext);
  const digest = await crypto.subtle.digest(algo, encoded);
  return bytesToHex(digest);
}

export async function verifyCandidateAgainstHash(
  candidate: string,
  parsed: ParsedHashInfo
): Promise<boolean> {
  const target = parsed.raw;
  switch (parsed.algorithm) {
    case 'MD5':
      return md5Hex(candidate) === target.toLowerCase();
    case 'SHA-1':
    case 'SHA-256':
    case 'SHA-512': {
      const hex = await digestFastHex(candidate, parsed.algorithm);
      return hex === target.toLowerCase();
    }
    case 'bcrypt':
      return bcrypt.compareSync(candidate, target);
    case 'Argon2':
      // Browser environment does not ship native libargon2; we audit parameters
      // and simulate cost metrics while full Argon2id verification runs in Python CLI.
      return false;
    default:
      return false;
  }
}

export async function generateSampleHash(
  plaintext: string,
  algo: 'MD5' | 'SHA-1' | 'SHA-256' | 'SHA-512' | 'bcrypt',
  bcryptCost = 10
): Promise<string> {
  if (algo === 'bcrypt') {
    const salt = bcrypt.genSaltSync(bcryptCost);
    return bcrypt.hashSync(plaintext, salt);
  }
  return digestFastHex(plaintext, algo);
}

export async function benchmarkLocalRates(): Promise<LocalBenchmarkRates> {
  const iterations = 1500;
  const encoder = new TextEncoder();
  const sampleBytes = encoder.encode('benchmark-sample-input');

  const md5Start = performance.now();
  for (let i = 0; i < iterations; i++) {
    md5Hex(`sample-${i}`);
  }
  const md5ElapsedSec = Math.max((performance.now() - md5Start) / 1000, 0.001);

  const sha1Start = performance.now();
  for (let i = 0; i < 600; i++) {
    await crypto.subtle.digest('SHA-1', sampleBytes);
  }
  const sha1ElapsedSec = Math.max((performance.now() - sha1Start) / 1000, 0.001);

  const sha256Start = performance.now();
  for (let i = 0; i < 600; i++) {
    await crypto.subtle.digest('SHA-256', sampleBytes);
  }
  const sha256ElapsedSec = Math.max((performance.now() - sha256Start) / 1000, 0.001);

  const sha512Start = performance.now();
  for (let i = 0; i < 600; i++) {
    await crypto.subtle.digest('SHA-512', sampleBytes);
  }
  const sha512ElapsedSec = Math.max((performance.now() - sha512Start) / 1000, 0.001);

  const sampleBcryptHash = bcrypt.hashSync('probe-10', bcrypt.genSaltSync(10));
  const bcryptStart = performance.now();
  bcrypt.compareSync('probe-miss', sampleBcryptHash);
  const bcryptElapsedSec = Math.max((performance.now() - bcryptStart) / 1000, 0.005);
  const bcryptRate = Math.max(1, Math.round(1 / bcryptElapsedSec));

  return {
    md5PerSec: Math.round(iterations / md5ElapsedSec),
    sha1PerSec: Math.round(600 / sha1ElapsedSec),
    sha256PerSec: Math.round(600 / sha256ElapsedSec),
    sha512PerSec: Math.round(600 / sha512ElapsedSec),
    bcryptCost10PerSec: bcryptRate,
    // Argon2id (m=64MiB, t=3) typically runs ~2-4x slower than bcrypt cost=10 per core
    argon2idEstimatedPerSec: Math.max(1, Math.round(bcryptRate * 0.45)),
    measuredAt: new Date().toISOString(),
  };
}
