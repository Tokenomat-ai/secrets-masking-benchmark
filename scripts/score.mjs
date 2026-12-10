#!/usr/bin/env node
// Scores one tool's output against the benchmark built by build.mjs.
//
//   node scripts/score.mjs <format> <path> [--data data] [--by-group] [--json] [--per-file]
//
// Formats:
//   gitleaks        JSON report of `gitleaks dir … --report-format json`            (uses File, Secret)
//   trufflehog      JSON lines of `trufflehog filesystem … --json`                 (uses Filesystem.file, Raw, RawV2)
//   detect-secrets  JSON baseline of `detect-secrets scan --all-files .`           (uses hashed_secret = SHA-1 of value)
//   findings        any tool: JSON object { "b00001.txt": ["found value", …], … }  (files without findings may be omitted;
//                   scripts/detect-secrets-values.py writes this format for detect-secrets, with plain values)
//   redacted        any masker: a directory with the same file names, each holding the text after masking
//
// Metrics.
//   Positive is HIDDEN when every piece of every expected secret is gone:
//     - finding-based formats: some reported value contains the piece (a redactor replaces a found value everywhere
//       in the text, so one covering finding is enough); detect-secrets baseline: the SHA-1 of a reported value equals
//       the SHA-1 of the piece — stricter than containment, because the baseline keeps only hashes; use
//       detect-secrets-values.py + `findings` to score detect-secrets by the same containment rule as the others;
//     - redacted: the piece no longer occurs in the output text.
//   Positive is FLAGGED when the tool reported anything in the file (redacted: changed it). A tool-neutral, looser
//   number: it does not say whether the secret itself would be hidden.
//   Negative is a FALSE POSITIVE when the tool reported anything in the file (redacted: the output differs from the
//   input other than in line endings or trailing newlines).
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sha1 } from "./lib.mjs";

const args = process.argv.slice(2);
const [format, target] = args;
const opt = (n) => (args.includes(n) ? args[args.indexOf(n) + 1] : undefined);
const FORMATS = ["gitleaks", "trufflehog", "detect-secrets", "findings", "redacted"];
if (!FORMATS.includes(format) || !target) {
  console.error(`usage: node scripts/score.mjs <${FORMATS.join("|")}> <path> [--data data] [--by-group] [--json] [--per-file]`);
  process.exit(2);
}
const repoRoot = fileURLToPath(new URL("..", import.meta.url));
const dataDir = resolve(opt("--data") ?? join(repoRoot, "data"));
const setDir = join(dataDir, "blind");
if (!existsSync(join(dataDir, "manifest.json"))) {
  console.error(`no ${join(dataDir, "manifest.json")} — run: node scripts/build.mjs`);
  process.exit(2);
}
const manifest = JSON.parse(readFileSync(join(dataDir, "manifest.json"), "utf8"));
const base = (p) => p.replace(/\\/g, "/").split("/").pop();

// ---------- readers: file name -> { values: string[], hashes: string[], any: boolean } ----------

function load() {
  const out = new Map();
  const add = (file, value, hash) => {
    const k = base(file);
    const e = out.get(k) ?? { values: [], hashes: [], any: false };
    e.any = true;
    if (value) e.values.push(value);
    if (hash) e.hashes.push(hash);
    out.set(k, e);
  };
  const p = resolve(target);
  if (format === "gitleaks") {
    for (const f of JSON.parse(readFileSync(p, "utf8") || "[]")) add(f.File, f.Secret);
  } else if (format === "trufflehog") {
    for (const line of readFileSync(p, "utf8").split("\n")) {
      if (!line.trim().startsWith("{")) continue;
      let r;
      try {
        r = JSON.parse(line);
      } catch {
        continue;
      }
      const file = r?.SourceMetadata?.Data?.Filesystem?.file;
      if (!file) continue;
      add(file, r.Raw);
      if (r.RawV2) add(file, r.RawV2);
    }
  } else if (format === "detect-secrets") {
    const raw = readFileSync(p, "utf8");
    if (raw.indexOf("{") < 0) {
      console.error(`${p}: not a detect-secrets baseline (no JSON object)`);
      process.exit(2);
    }
    const j = JSON.parse(raw.slice(raw.indexOf("{")));
    for (const [file, list] of Object.entries(j.results ?? {})) for (const r of list) add(file, null, r.hashed_secret);
  } else if (format === "findings") {
    for (const [file, list] of Object.entries(JSON.parse(readFileSync(p, "utf8")))) {
      if (!Array.isArray(list) || !list.length) continue;
      for (const v of list) add(file, typeof v === "string" ? v : v?.value ?? null);
    }
  }
  return out;
}

const found = format === "redacted" ? null : load();
const redactedDir = format === "redacted" ? resolve(target) : null;
if (redactedDir && !existsSync(redactedDir)) {
  console.error(`no such folder: ${redactedDir}`);
  process.exit(2);
}
if (found && found.size === 0) console.error(`warning: ${target} has no findings at all — check the path and the tool run`);

// ---------- scoring ----------

const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : "—");
// Prefix views are about positives only; negatives have no vendor prefix to speak of.
const views = {
  all: () => true,
  "with a vendor prefix": (e) => e.kind === "positive" && !e.prefixless,
  "without a prefix": (e) => e.kind === "positive" && e.prefixless,
  "half: dev": (e) => e.half === "dev",
  "half: test": (e) => e.half === "test",
};
const norm = (t) => t.replace(/\r\n/g, "\n").replace(/\n+$/, "");
const perEntry = new Map();
const flagged = new Map();
let missingOutputs = 0;
for (const e of manifest) {
  const text = readFileSync(join(setDir, e.file), "utf8");
  let ok;
  if (redactedDir) {
    const outPath = join(redactedDir, e.file);
    if (!existsSync(outPath)) {
      missingOutputs++;
      ok = e.kind === "negative"; // no output: nothing hidden, nothing changed
      flagged.set(e.file, false);
    } else {
      const outText = readFileSync(outPath, "utf8");
      const changed = norm(outText) !== norm(text);
      flagged.set(e.file, changed);
      ok = e.kind === "positive" ? e.secrets.length > 0 && e.secrets.every((s) => !outText.includes(s)) : !changed;
    }
  } else {
    const f = found.get(e.file);
    flagged.set(e.file, !!f?.any);
    if (e.kind === "positive") {
      ok =
        !!f &&
        e.secrets.length > 0 &&
        e.secrets.every((s) => f.values.some((v) => v.includes(s)) || f.hashes.includes(sha1(s)));
    } else ok = !f?.any;
  }
  perEntry.set(e.file, ok);
}

const summary = {};
for (const [name, keep] of Object.entries(views)) {
  const es = manifest.filter(keep);
  const pos = es.filter((e) => e.kind === "positive");
  const neg = es.filter((e) => e.kind === "negative");
  const hidden = pos.filter((e) => perEntry.get(e.file)).length;
  const flaggedPos = pos.filter((e) => flagged.get(e.file)).length;
  const fp = neg.filter((e) => !perEntry.get(e.file)).length;
  summary[name] = { positives: pos.length, hidden, flagged: flaggedPos, negatives: neg.length, falsePositives: fp };
}

if (args.includes("--by-group")) {
  const groups = {};
  for (const e of manifest) {
    const g = e.kind === "positive" ? `positive | ${e.prefixless ? "no prefix" : "prefix"} | ${e.service}` : `negative | ${e.negativeKind}`;
    const c = (groups[g] ??= { total: 0, ok: 0 });
    c.total++;
    if (perEntry.get(e.file)) c.ok++;
  }
  summary.groups = groups;
}

// One character per manifest entry, in manifest order: positives H = hidden, F = flagged but not hidden, - = missed;
// negatives X = false positive, . = untouched. Holds no values, so it can be published next to the results.
if (args.includes("--per-file")) {
  summary.perFile = manifest
    .map((e) => (e.kind === "positive" ? (perEntry.get(e.file) ? "H" : flagged.get(e.file) ? "F" : "-") : perEntry.get(e.file) ? "." : "X"))
    .join("");
}

if (args.includes("--json")) {
  console.log(JSON.stringify(summary, null, 2));
} else {
  console.log(`${format}: ${target}`);
  if (missingOutputs) console.log(`(no output for ${missingOutputs} files — counted as not hidden / unchanged)`);
  console.log("view | hidden of positives | flagged positives | false positives of negatives");
  for (const [name, s] of Object.entries(summary)) {
    if (name === "groups" || name === "perFile") continue;
    const negPart = s.negatives ? `${s.falsePositives} of ${s.negatives} (${pct(s.falsePositives, s.negatives)})` : "—";
    console.log(`${name} | ${s.hidden} of ${s.positives} (${pct(s.hidden, s.positives)}) | ${s.flagged} (${pct(s.flagged, s.positives)}) | ${negPart}`);
  }
  if (summary.groups) {
    console.log("\ngroup | ok of total (positives: hidden; negatives: untouched)");
    for (const [g, c] of Object.entries(summary.groups).sort()) console.log(`${g} | ${c.ok} of ${c.total}`);
  }
}
