/**
 * First-order Markov chain model for frequency-weighted password auditing.
 * Demonstrates why attackers rank candidates by structural probability rather
 * than naive lexicographical order (aaaa -> aaab -> ...).
 */

const START_TOKEN = '\u0002';
const END_TOKEN = '\u0003';

// Educational synthetic corpus capturing common human structural patterns
// (keyboard sequences, seasonal words + years, short phrases) for offline modeling.
export const DEFAULT_TRAINING_CORPUS = [
  'password123',
  'admin2024',
  'welcome1!',
  'letmein99',
  'qwerty123',
  'summer2025',
  'winter2024',
  'spring2026',
  'autumn2023',
  'security1!',
  'company123',
  'service2024',
  'sunshine1',
  'dragon123',
  'football1',
  'master2025',
  'shadow99',
  'trustno1',
  'access2026',
  'portal123',
  'pass1234',
  'test1234',
  'alpha2024',
  'omega123!',
  'coffee2025',
  'star1234',
  'cloud2026',
  'devops123',
  'backup99!',
  'matrix2024',
];

export interface MarkovCandidate {
  candidate: string;
  logLikelihood: number;
  probabilityScore: number;
}

export class PasswordMarkovModel {
  private transitions: Map<string, Map<string, number>> = new Map();
  private rowTotals: Map<string, number> = new Map();
  private alphabet: string[] = [];

  constructor(corpus: string[] = DEFAULT_TRAINING_CORPUS) {
    this.train(corpus);
  }

  train(corpus: string[]): void {
    this.transitions.clear();
    this.rowTotals.clear();
    const charSet = new Set<string>();

    for (const word of corpus) {
      const clean = word.trim();
      if (!clean) continue;
      const seq = [START_TOKEN, ...clean.split(''), END_TOKEN];
      for (let i = 0; i < seq.length - 1; i++) {
        const curr = seq[i];
        const next = seq[i + 1];
        if (next !== END_TOKEN) charSet.add(next);

        let nextMap = this.transitions.get(curr);
        if (!nextMap) {
          nextMap = new Map();
          this.transitions.set(curr, nextMap);
        }
        nextMap.set(next, (nextMap.get(next) ?? 0) + 1);
        this.rowTotals.set(curr, (this.rowTotals.get(curr) ?? 0) + 1);
      }
    }

    this.alphabet = Array.from(charSet).sort();
  }

  transitionProb(prev: string, next: string): number {
    const nextMap = this.transitions.get(prev);
    const total = this.rowTotals.get(prev) ?? 0;
    const vocab = Math.max(this.alphabet.length + 1, 1);
    const count = nextMap?.get(next) ?? 0;
    // Laplace smoothing (+0.25) so unseen transitions stay finite
    return (count + 0.25) / (total + 0.25 * vocab);
  }

  scorePassword(candidate: string): { logProb: number; avgSurprisalBits: number } {
    if (!candidate) return { logProb: -100, avgSurprisalBits: 20 };
    const seq = [START_TOKEN, ...candidate.split(''), END_TOKEN];
    let logProb = 0;
    for (let i = 0; i < seq.length - 1; i++) {
      const p = this.transitionProb(seq[i], seq[i + 1]);
      logProb += Math.log2(p);
    }
    const avgSurprisalBits = -logProb / candidate.length;
    return { logProb, avgSurprisalBits };
  }

  /**
   * Generates top-N candidates ordered by descending Markov probability using
   * beam search over high-probability transitions.
   */
  generateOrderedCandidates(
    minLen = 4,
    maxLen = 10,
    limit = 350,
    seedWords: string[] = []
  ): MarkovCandidate[] {
    interface BeamNode {
      text: string;
      lastChar: string;
      logProb: number;
    }

    const candidatesMap = new Map<string, number>();

    // Score seed words first so exact high-likelihood corpus structures appear
    for (const seed of seedWords) {
      if (seed.length >= minLen && seed.length <= maxLen) {
        candidatesMap.set(seed, this.scorePassword(seed).logProb);
      }
    }

    let beam: BeamNode[] = [{ text: '', lastChar: START_TOKEN, logProb: 0 }];
    const beamWidth = 90;

    for (let depth = 1; depth <= maxLen; depth++) {
      const nextBeam: BeamNode[] = [];
      for (const node of beam) {
        const trans = this.transitions.get(node.lastChar);
        if (!trans) continue;

        const sortedNext = Array.from(trans.entries())
          .filter(([ch]) => ch !== END_TOKEN)
          .sort((a, b) => b[1] - a[1])
          .slice(0, 8);

        for (const [ch] of sortedNext) {
          const p = this.transitionProb(node.lastChar, ch);
          const nextText = node.text + ch;
          const nextLogProb = node.logProb + Math.log2(p);
          nextBeam.push({ text: nextText, lastChar: ch, logProb: nextLogProb });

          if (nextText.length >= minLen) {
            const endP = this.transitionProb(ch, END_TOKEN);
            const totalLogProb = nextLogProb + Math.log2(endP);
            const existing = candidatesMap.get(nextText);
            if (existing === undefined || totalLogProb > existing) {
              candidatesMap.set(nextText, totalLogProb);
            }
          }
        }
      }
      nextBeam.sort((a, b) => b.logProb - a.logProb);
      beam = nextBeam.slice(0, beamWidth);
    }

    const all = Array.from(candidatesMap.entries())
      .map(([candidate, logLikelihood]) => ({
        candidate,
        logLikelihood,
        probabilityScore: Math.pow(2, logLikelihood),
      }))
      .sort((a, b) => b.logLikelihood - a.logLikelihood)
      .slice(0, limit);

    return all;
  }
}
