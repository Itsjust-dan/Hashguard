/**
 * Hashcat-compatible rule engine for modeling predictable human password habits:
 * capitalization, leetspeak substitutions, year/symbol suffixes, reversal, and duplication.
 */

export interface ParsedRule {
  raw: string;
  ops: string[];
  description: string;
}

export const DEFAULT_RULE_TEXT = `# HashGuard Default Mutation Rules (Hashcat-compatible subset)
# ':' = identity (no-op)
:
# Capitalize first character
c
# Uppercase / Lowercase / Toggle case
u
l
t
# Reverse and Duplicate
r
d
# Common digit & symbol suffixes
$1
$!
$1 $!
$1 $2 $3
$2 $0 $2 $4
$2 $0 $2 $5
$2 $0 $2 $6
# Capitalize + common suffixes
c $1
c $!
c $1 $2 $3
c $2 $0 $2 $4 $!
c $2 $0 $2 $5 $!
c $2 $0 $2 $6 $!
# Leetspeak substitutions (a->@, e->3, i->1, o->0, s->$)
sa@
se3
si1
so0
ss$
sa@ se3
c sa@ se3 $!
c sa@ so0 $!
c so0 se3 $1
# Prepend + Append patterns
^1 $!
^2 ^0 ^2 ^6`;

function describeOp(op: string): string {
  if (op === ':') return 'Identity';
  if (op === 'l') return 'Lowercase all';
  if (op === 'u') return 'Uppercase all';
  if (op === 'c') return 'Capitalize first';
  if (op === 'C') return 'Invert capitalize';
  if (op === 't') return 'Toggle case';
  if (op === 'r') return 'Reverse';
  if (op === 'd') return 'Duplicate';
  if (op.startsWith('$') && op.length === 2) return `Append '${op[1]}'`;
  if (op.startsWith('^') && op.length === 2) return `Prepend '${op[1]}'`;
  if (op.startsWith('s') && op.length === 3) return `Replace '${op[1]}'->'${op[2]}'`;
  return op;
}

export function parseRuleLine(line: string): ParsedRule | null {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;

  // Tokenize whitespace-separated ops or packed single-char ops
  const tokens = trimmed.split(/\s+/);
  const ops: string[] = [];

  for (const token of tokens) {
    let i = 0;
    while (i < token.length) {
      const ch = token[i];
      if (ch === '$' || ch === '^') {
        if (i + 1 < token.length) {
          ops.push(token.slice(i, i + 2));
          i += 2;
        } else {
          i += 1;
        }
      } else if (ch === 's') {
        if (i + 2 < token.length) {
          ops.push(token.slice(i, i + 3));
          i += 3;
        } else {
          i += 1;
        }
      } else {
        ops.push(ch);
        i += 1;
      }
    }
  }

  if (ops.length === 0) return null;
  return {
    raw: trimmed,
    ops,
    description: ops.map(describeOp).join(' -> '),
  };
}

export function parseRuleSet(ruleText: string): ParsedRule[] {
  return ruleText
    .split(/\r?\n/)
    .map(parseRuleLine)
    .filter((r): r is ParsedRule => r !== null);
}

export function applyRule(word: string, rule: ParsedRule): string {
  let current = word;
  for (const op of rule.ops) {
    if (op === ':') {
      continue;
    } else if (op === 'l') {
      current = current.toLowerCase();
    } else if (op === 'u') {
      current = current.toUpperCase();
    } else if (op === 'c') {
      if (current.length > 0) {
        current = current[0].toUpperCase() + current.slice(1).toLowerCase();
      }
    } else if (op === 'C') {
      if (current.length > 0) {
        current = current[0].toLowerCase() + current.slice(1).toUpperCase();
      }
    } else if (op === 't') {
      current = [...current]
        .map((ch) => (ch === ch.toUpperCase() ? ch.toLowerCase() : ch.toUpperCase()))
        .join('');
    } else if (op === 'r') {
      current = [...current].reverse().join('');
    } else if (op === 'd') {
      current = current + current;
    } else if (op.startsWith('$') && op.length === 2) {
      current = current + op[1];
    } else if (op.startsWith('^') && op.length === 2) {
      current = op[1] + current;
    } else if (op.startsWith('s') && op.length === 3) {
      const from = op[1];
      const to = op[2];
      current = current.split(from).join(to);
    }
  }
  return current;
}

export function expandWordsWithRules(words: string[], rules: ParsedRule[]): string[] {
  const seen = new Set<string>();
  const results: string[] = [];
  for (const word of words) {
    for (const rule of rules) {
      const mutated = applyRule(word, rule);
      if (mutated && !seen.has(mutated)) {
        seen.add(mutated);
        results.push(mutated);
      }
    }
  }
  return results;
}
