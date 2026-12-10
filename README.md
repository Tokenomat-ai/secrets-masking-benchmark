# secrets-masking-benchmark

A blind benchmark for tools that hide secrets in requests to language models — the text a coding agent (Claude Code,
Codex, Cursor and others) sends: `.env` files it reads, configs, terminal output, tool-call arguments, questions in
Markdown.

- **2,802 positive examples** in 270 formats, holding 2,865 synthetic secret strings (45 examples hold two or more: a
  key pair, or one value both in base64 and decoded). 1,410 examples have no vendor prefix: passwords, hex and base64
  keys, UUID tokens, connection strings, private keys.
- **1,728 look-alike non-secrets** of 48 kinds: references to variables, placeholders, hashes, UUIDs, lock-file
  integrity strings, public keys, publishable keys, documentation examples, encrypted values.
- **52 contexts** where secrets turn up in agent traffic; each format is placed in 3–4 of them, 3 variants each.

Every secret value is random and generated at run time. Nothing in this repository is, or was ever, a working
credential. The look-alikes also include strings vendors publish as non-secrets on purpose: AWS's documentation example
keys and payment providers' test card numbers.

## Quick start

```bash
node scripts/build.mjs                         # writes data/blind/b00001.txt … and data/manifest.json (Node.js 22.18+ / 24)
node scripts/verify.mjs                        # self-checks: no key-like literals in sources, determinism, consistency
node scripts/score.mjs gitleaks out/gitleaks.json   # score one tool's output; formats below
```

`build.mjs` prints two digests. The results in `results/` were produced on the set with

- set digest (file names and texts) `8a6184f0ada76c6174cb24fe081ffe416d55262a7aefb2db56159877f9014d36`
- manifest digest (expected answers) `d64f3617419198416c42bd9b103beb5b5dacec0e28c55db6ca9f387ad4afb550`

If you get the same two, you are scoring the same files against the same answers. The commands work the same from
any directory: `data/` is always created next to `scripts/`.

## Why the files are generated, not committed

The examples look like real keys on purpose: `ghp_…`, `sk_live_…`, `AKIA…`, `xoxb-…`, PEM blocks. Committed as text,
they would trip GitHub push protection, raise secret scanning alerts, and the partner patterns among them would be
forwarded to the vendors by GitHub's secret scanning partner program. Vendors validate a reported string before they
act, so a random value should have nothing to revoke — but we would rather not send thousands of false reports.

So the repository holds only the generator (`generator/blind-set.ts`), which assembles prefixes from pieces at run
time and contains no literal key-like strings, and scripts. The files appear on your disk when you run `build.mjs`;
`data/` and `out/` are in `.gitignore`, and `.github/secret_scanning.yml` excludes them from scanning in case someone
commits them anyway. The same approach is used by other secret-detection test sets: gitleaks generates its positive
test values in code, Samsung CredData ships metadata and obfuscated values instead of the raw strings.

**Please do not publish the generated files** (as a dataset upload, a gist, a test fixture). Share the generator and
the digests instead.

## How the set was built ("blind")

The generator was written on 2026-11-17 by a separate AI agent that was **not given** the rules of any detector the set
would be used on — not Tokenomat's masking, not gitleaks, TruffleHog or detect-secrets — and the generator has not been
changed since the first measurement. It worked from what it knew of vendor documentation and consoles; formats whose
exact body length or alphabet it was not sure of are marked `≈` (41 of 270) in [FORMATS.md](FORMATS.md). Values come
from a seeded PRNG (mulberry32, seed 20261117), so every run gives the same set.

What "blind" does and does not mean:

- The author is a language model. It was not shown any rule file, but it may know the public rules of open-source
  scanners from its training, and several look-alike kinds mirror well-known allowlist behaviour on purpose
  (references to variables, templates, placeholders, documentation examples). "Blind" means "not written against the
  rules", not "independent of everything the scanners' authors know".
- The set is split into two halves by service (negatives: by kind; `half` in the manifest). On the **dev** half,
  Tokenomat's misses and false positives were examined and rules were changed. The **test** half was held out for the
  first measurement.
- The halves share the generator's value shapes and contexts: the test half has new services, not new kinds of
  values or new surroundings. A rule written for a shape on the dev half carries over to the test half. Read the test
  half as "not tuned on", not as an estimate of how a detector does on formats it has never seen.
- An agent's idea of "what a key looks like" is not real traffic. The set measures detection of known shapes in
  realistic surroundings, not the rate of leaks in the wild.

The history for Tokenomat, 2026-11-16 to 2026-11-17 (every step is re-run from the code of that time; see Results):

1. **Before the set existed** the rules hid 50.4% of all examples (test half 49.6%).
2. **Tuning on the dev half.** Misses and false positives of the dev half were examined and rules were added.
3. **First measurement of the test half:** 86.8% hidden, 11 false positives in 720. **This is the only blind figure.**
   The whole-set number of the same run, 88.5%, includes the dev half the rules were tuned on.
4. The same day the rules were changed again after a review of the masking code by other models and a hunt for false
   positives on real code. Some of the new rules cover formats that occur only in the test half (Azure Storage SAS
   URLs), and the 11 false positives (Sealed Secrets values) were looked at and fixed. Result on the test half: 89.0%,
   0 false positives. These rules have not changed since.
5. Later the test half's recall became a regression threshold in Tokenomat's own tests.

So 89.0% and 0 are not blind figures; 86.8% and 11 are.

## Metrics

`score.mjs` counts, for one tool's output:

- **hidden** — a positive example counts only if every expected secret is gone. For finding-based tools: some reported
  value contains the whole secret (a redactor replaces a found value everywhere in the text, so one covering finding
  is enough). For maskers that output text: the secret no longer occurs in the output. A multi-line secret (PEM,
  PuTTY, OpenVPN) counts as its body lines; the `BEGIN`/`END` armour, PEM header fields (`Proc-Type`, `DEK-Info`) and
  the public part of a PuTTY file are not secret. If the text holds a secret twice in different encodings (a
  Kubernetes value in base64 and decoded), both must be gone.
- **flagged** — a positive example in which the tool reported anything. Looser and tool-neutral: it counts a scanner
  that points at the right place without reporting the secret itself, for example detect-secrets reporting only the
  `BEGIN … PRIVATE KEY` line.
- **false positive** — a negative example in which the tool reported anything (for maskers: changed the text other than
  in line endings or trailing newlines).

Supported inputs:

| Format | What to pass |
|---|---|
| `gitleaks` | JSON report of `gitleaks dir` |
| `trufflehog` | JSON lines of `trufflehog filesystem --json` |
| `detect-secrets` | JSON baseline of `detect-secrets scan`: it holds only a SHA-1 of each found value, so a value counts only if it is exactly the expected secret — stricter than the rule for the other tools |
| `findings` | any tool: `{ "b00001.txt": ["found value", …], … }`; `scripts/detect-secrets-values.py` writes it for detect-secrets |
| `redacted` | any masker: a directory with the same file names holding the text after masking |

Add `--by-group` for per-service and per-kind counts, `--json` for machine-readable output, `--per-file` for one
verdict per file (no values; this is what `results/` holds). `score.mjs` warns when a report has no findings at all.

## Running the open scanners

The commands used for the published numbers. Nothing is checked against a vendor over the network: **detect-secrets
verifies some keys online by default** (and drops those a vendor rejects), so pass `--no-verify`; TruffleHog runs with
`--no-verification`.

```bash
node scripts/build.mjs
mkdir -p out

# gitleaks 8.30.1, default config
gitleaks dir data/blind --report-format json --report-path out/gitleaks.json --exit-code 0 --no-banner
node scripts/score.mjs gitleaks out/gitleaks.json

# TruffleHog 3.99.9, no network verification, all results
trufflehog filesystem data/blind --json --no-verification --no-update --results=verified,unknown,unverified > out/trufflehog.jsonl
node scripts/score.mjs trufflehog out/trufflehog.jsonl

# detect-secrets 1.5.0 (pip install detect-secrets==1.5.0), default plugins and filters, no network
python scripts/detect-secrets-values.py data/blind out/detect-secrets-values.json
node scripts/score.mjs findings out/detect-secrets-values.json
# the same scan as a baseline (hashes only; stricter scoring). Run it from inside the folder, as here.
(cd data/blind && detect-secrets scan --all-files --no-verify . > ../../out/detect-secrets.json)
node scripts/score.mjs detect-secrets out/detect-secrets.json
```

These are bash commands. In PowerShell use `mkdir out -Force`, and for the last scan
`Push-Location data/blind; detect-secrets scan --all-files --no-verify . > ../../out/detect-secrets.json; Pop-Location`.
`detect-secrets-values.py` finds exactly what `detect-secrets scan --no-verify` finds (checked file by file on this set);
it only keeps the values instead of their hashes.

To score a masking proxy, send each file through it as the text of a request, save what would reach the model under
the same file name, and run `node scripts/score.mjs redacted <folder>`.

## Results

All rows were scored on 2026-12-11 with the scripts above, on the set with the two digests above.

| Tool | Hidden, all (2,802) | Prefix (1,392) | No prefix (1,410) | Test half (1,287) | False positives (1,728) |
|---|---|---|---|---|---|
| Tokenomat masking, rules before any tuning on this set | 50.4% | 75.3% | 25.8% | 49.6% | 26 |
| Tokenomat masking, tuned on the dev half (first measurement) | 88.5% | 93.8% | 83.3% | **86.8%** (blind) | 11 |
| Tokenomat masking, current rules (changed later the same day) | 90.0% | 95.3% | 84.9% | 89.0% | 0 |
| gitleaks 8.30.1 | 59.5% | 75.3% | 43.9% | 61.5% | 19 |
| TruffleHog 3.99.9 | 30.6% | 45.9% | 15.5% | 31.9% | 16 |
| detect-secrets 1.5.0 | 37.0% | 35.7% | 38.4% | 41.7% | 337 |

File: [results/2026-12-11.json](results/2026-12-11.json) — every view, the flagged counts, the exact commands and a
verdict for each of the 4,530 files. The Tokenomat rows are the masked text that would reach the model (each file sent
as one chat message through the production masking code), scored with `score.mjs redacted`.

Read the table with these caveats:

- **gitleaks, TruffleHog and detect-secrets are repository scanners**, not request maskers. They are built to find
  leaks in files and git history, often with a check against the vendor (TruffleHog), and they were run here outside
  the job they were designed for, with default rules. The comparison says how much of this set each would catch as a
  filter, nothing more.
- **Flagged vs hidden.** detect-secrets flags 45.9% of positive examples but reports a value covering the secret in
  37.0%: for a private key it reports the armour line, not the key. By the baseline's hashes (exact match) it is 33.6%.
  Flagged: gitleaks 60.3%, TruffleHog 32.9%, Tokenomat 90.3%.
- **The Tokenomat rules were tuned on the dev half** of this very set. Of all Tokenomat figures only one is blind: the
  test half at the first measurement, 86.8% with 11 false positives in 720 (see "How the set was built").
- **"0 false positives" is on these 1,728 examples.** On real code the Tokenomat detector is not silent. That was
  measured separately on code that is not part of this repository and cannot be re-run from it.
- The Tokenomat detector itself is not published. Its results are, along with everything needed to check them on your
  own tool.

## Known issues of the set

The generator is frozen: changing it would make the set no longer blind. Its known defects, so that you can discount
them:

- **Shape-only keys.** Private keys (PEM, OpenSSH, PGP, PuTTY), `xprv` extended keys, `age` keys and BIP-39 phrases
  have the right armour, prefix and alphabet, but their bodies are random: they do not parse, and checksums do not
  hold. A tool that parses keys before reporting them will decline them for a reason that has nothing to do with
  masking; TruffleHog hides 9 of the 102 PEM, OpenSSH and PGP examples.
- **File names.** Every example is a file named `bNNNNN.txt`. Scanner logic that depends on the file name or extension
  (lock files, `.env`, YAML, path allowlists) does not apply here, in either direction.
- **No cue at all.** 34 positives are bare values (hex, base64, UUID, passwords) in sentences with nothing that says
  "secret": "Use X for now", "Replace the old value with X and redeploy", and a Russian line of the same kind. None of
  the tools in Results finds any of them, and no detector that avoids entropy-only rules can be expected to; they are
  kept because agents do see such text.
- **Prefix labels.** The "no prefix" label is set per format, not by the shape of the expected secret. A few formats
  sit on the border: Slack and Discord webhook URLs are labelled "prefix" although the expected secret is the bare
  token at the end of the URL, Discord bot tokens have no fixed prefix, Jenkins API tokens (`11` + 32 hex) are
  labelled "no prefix".
- **Realism.** A few contexts are less realistic than they should be: a Dockerfile can pair a Python image with a Java
  `CMD`; any password format can land in `PGPASSWORD`; a `git diff` shows `home/.aws/credentials` instead of a
  repository path. The generator also has a padding bug that would glue a variable name of 31+ characters to its value
  in a PowerShell listing; with this seed no such name comes up. Host and tenant names (`acme.okta.com`, `acme-store.myshopify.com`) and people's names in paths are invented.
- **Unused context.** 53 contexts are defined, 52 occur with this seed (`curl -u` never comes up).
- **Repetition.** The three variants of a format often share a template, and look-alike kinds draw from small pools
  (`doc_examples_aws` reuses AWS's two published example keys). Counts are examples, not independent trials: one rule
  decision can move a dozen examples at once. Look at `--by-group` before reading much into a difference of a few
  points.
- **Scoring fix of 2026-12-11.** Before that date the expected answers of 14 examples were wrong: 9 encrypted PEM keys
  also required the `Proc-Type` / `DEK-Info` header lines to disappear, and 5 PuTTY keys in JSON contexts were
  expected to disappear as a whole file, public part included. The texts did not change; the manifest digest did.

## Files

| Path | What |
|---|---|
| `generator/blind-set.ts` | the generator; `buildBlindSet()` → `{ positives, negatives }`, `listFormats()` |
| `scripts/build.mjs` | writes the set to `data/` |
| `scripts/score.mjs` | scores one tool's output |
| `scripts/detect-secrets-values.py` | runs detect-secrets and keeps the found values (for `score.mjs findings`) |
| `scripts/verify.mjs` | self-checks (key-like literals: 13 common shapes, not all 270 formats) |
| `scripts/formats.mjs` | regenerates [FORMATS.md](FORMATS.md) |
| `results/` | published results |

## Attribution

- The BIP-39 mnemonics use the first words of the BIP-39 English word list (bitcoin/bips, BIP-0039).
- AWS's documentation example keys and payment providers' test card numbers appear among the look-alikes as the
  vendors publish them.
- No rule file of any detector was copied into the generator. The look-alike kind `regex_validators` holds short regular
  expressions written for this set; one of them is named `generic-api-key` after a common rule name.

## License

MIT for the code and the generator (see [LICENSE](LICENSE)). The generated texts are output of the generator and fall
under the same terms.

## Contact

Questions and results for other tools: open an issue.
