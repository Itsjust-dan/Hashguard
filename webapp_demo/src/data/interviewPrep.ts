export interface InterviewTopic {
  id: string;
  number: string;
  title: string;
  coreQuestion: string;
  conciseAnswer: string;
  engineeringDetails: string[];
  commonPitfall: string;
}

export const INTERVIEW_TOPICS: InterviewTopic[] = [
  {
    id: 'hashing-vs-encryption',
    number: '01',
    title: 'Hashing vs. Encryption',
    coreQuestion: 'Why must passwords be hashed rather than encrypted?',
    conciseAnswer:
      'Encryption is a reversible two-way function designed for confidentiality using a secret key, whereas cryptographic hashing is a one-way mathematical compression function designed for verification without storing the original secret.',
    engineeringDetails: [
      'If an application encrypts passwords, any database breach combined with access to the decryption key exposes every user password in plaintext.',
      'One-way password hashing verifies login attempts by hashing the incoming candidate and comparing digests in constant time using hmac.compare_digest.',
      'Preimage resistance guarantees that recovering the input from the digest requires searching the input space rather than inverting an algorithm.',
    ],
    commonPitfall:
      'Confusing encoding (Base64), encryption (AES-GCM), and hashing (Argon2id). Never store reversible credentials when only verification is required.',
  },
  {
    id: 'salting-rainbow-tables',
    number: '02',
    title: 'Salting & Rainbow Tables',
    coreQuestion: 'How does per-user salting defeat rainbow tables and duplicate-hash analysis?',
    conciseAnswer:
      'A unique, cryptographically random salt (at least 128 bits) prepended to each password ensures that identical passwords produce completely different hashes, invalidating precomputed time-memory tradeoff tables.',
    engineeringDetails: [
      'Without a salt, an attacker builds one rainbow table for MD5 or SHA-256 and looks up millions of exported hashes simultaneously.',
      'With a unique per-record salt, precomputation must be repeated separately for every individual user row, turning an O(1) lookup into an O(N) offline search.',
      'Salts are not secrets; they are stored alongside the verifier string (e.g., embedded directly inside bcrypt and Argon2id PHC strings).',
    ],
    commonPitfall:
      'Using a single global static "pepper" or username as a salt. Usernames are predictable across services; always generate fresh CSPRNG bytes per password.',
  },
  {
    id: 'keyspace-entropy',
    number: '03',
    title: 'Keyspace & Effective Entropy',
    coreQuestion: 'Why does theoretical brute-force keyspace overestimate real password strength?',
    conciseAnswer:
      'Theoretical keyspace (pool_size^length) assumes every character is chosen uniformly at random, whereas humans cluster around dictionary roots, years, and predictable capitalization rules.',
    engineeringDetails: [
      'An 11-character secret like "Winter2024!" spans ~1.88 x 10^21 theoretical combinations (~72 bits), yet falls in milliseconds to a CapitalizedWord + Year + Symbol rule set (~34 effective bits).',
      'NIST SP 800-63B shifts focus away from arbitrary composition rules (uppercase + digit + symbol) toward longer passphrases and mandatory screening against known weak patterns.',
      'Entropy H = log2(N) measures uncertainty in bits; adding 1 random bit doubles average brute-force cost.',
    ],
    commonPitfall:
      'Assuming a 10-character password with one symbol has 65 bits of security when its underlying structure is a common word with trivial leetspeak.',
  },
  {
    id: 'slow-kdfs',
    number: '04',
    title: 'Slow Adaptive KDFs (bcrypt & Argon2id)',
    coreQuestion: 'Why are SHA-256 and SHA-512 unsuitable for password storage even when salted?',
    conciseAnswer:
      'General-purpose digests like SHA-256 are engineered for maximum throughput (tens of billions of hashes per second on modern GPUs), whereas password KDFs intentionally consume tunable CPU time and memory.',
    engineeringDetails: [
      'bcrypt enforces a 2^cost iteration loop using Blowfish key scheduling, letting defenders raise cost as hardware improves.',
      'Argon2id (winner of the Password Hashing Competition) adds tunable memory-hardness (e.g., 64 MiB per verification), starving massively parallel GPU/ASIC rigs that lack large per-core SRAM.',
      'Choosing Argon2id parameters balances login latency (~150-300 ms on the auth server) against severe cost inflation for offline cracking.',
    ],
    commonPitfall:
      'Treating SHA-256 or SHA-512 as "secure password hashing" because they have no known collision attacks. Collision resistance does not protect against fast offline brute-force.',
  },
  {
    id: 'rule-based-modeling',
    number: '05',
    title: 'Rule-Based Attacks & Human Habits',
    coreQuestion: 'How do rule engines model real-world password creation behavior?',
    conciseAnswer:
      'Rule engines apply compact deterministic transforms—capitalization, leetspeak substitution, reversal, and year/symbol suffixing—to a small base dictionary, reproducing how users satisfy legacy complexity policies.',
    engineeringDetails: [
      'Legacy policies requiring "1 uppercase, 1 digit, 1 symbol" inadvertently train users into a tiny shared template: Capitalize first letter + lowercase word + 123 or 2026 + !.',
      'By storing rules in an external editable file (e.g., Hashcat rule syntax: c sa@ se3 $!), defensive auditors test millions of realistic variants without bloating disk storage.',
      'Auditing with rule mutations exposes structural policy weaknesses that naive dictionary checks miss.',
    ],
    commonPitfall:
      'Enforcing complexity checklists without blocklisting mutated dictionary words, which encourages predictable patterns instead of genuine randomness.',
  },
  {
    id: 'markov-ordering',
    number: '06',
    title: 'Markov-Chain Likelihood Ordering',
    coreQuestion: 'Why does Markov-chain ordering outperform naive lexicographic brute-force?',
    conciseAnswer:
      'Instead of enumerating strings alphabetically (aaaa, aaab, aaac), a character-level n-gram Markov model estimates conditional transition probabilities P(c_i | c_{i-1}) from a corpus and tests high-likelihood human sequences first.',
    engineeringDetails: [
      'Transitions like "p->a->s->s" or "2->0->2->5" occur orders of magnitude more frequently in human-chosen secrets than "q->x->z->9".',
      'Using a priority queue (or beam search) keyed by cumulative negative log-probability enumerates the most probable portion of the keyspace within the first few thousand guesses.',
      'Combining Markov scoring with length checks gives password strength estimators a quantitative measure of structural predictability.',
    ],
    commonPitfall:
      'Overfitting a Markov model to a tiny synthetic list without Laplace smoothing, which assigns zero probability to valid unseen transitions.',
  },
];
