#!/usr/bin/env node
// Self-checks of the repository and of a built set:
//   1. sources and docs contain no literal key-like strings (all values are generated at runtime);
//   2. the set builds deterministically (two runs give the same digest);
//   3. every piece of every expected secret occurs in its text, positives use distinct values, and no positive
//      value appears in any negative.
// Check 1 covers 13 common key shapes, not all 270 formats; for a full check run a secret scanner over the
// tracked files (`git ls-files`).
//
//   node scripts/verify.mjs
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildBlindSet } from "../generator/blind-set.ts";
import { secretPieces } from "./lib.mjs";

let failed = 0;
const fail = (msg) => {
  failed++;
  console.log("FAIL " + msg);
};

// 1. Literal key-like strings in tracked text files. Patterns are assembled from pieces so this file does not
//    match itself.
const j = (...p) => p.join("");
const KEYLIKE = [
  new RegExp(j("gh", "[pousr]_[A-Za-z0-9]{30,}")),
  new RegExp(j("github", "_pat_[A-Za-z0-9_]{40,}")),
  new RegExp(j("sk", "_live_[A-Za-z0-9]{16,}")),
  new RegExp(j("rk", "_live_[A-Za-z0-9]{16,}")),
  new RegExp(j("sk-", "ant-[a-z0-9]+-[A-Za-z0-9_-]{40,}")),
  new RegExp(j("sk-", "(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,}")),
  new RegExp(j("AK", "IA[A-Z0-9]{16}")),
  new RegExp(j("xox", "[abpr]-[0-9A-Za-z-]{20,}")),
  new RegExp(j("gl", "pat-[A-Za-z0-9_-]{20}")),
  new RegExp(j("AI", "za[A-Za-z0-9_-]{35}")),
  new RegExp(j("-----BEGIN ", "[A-Z ]*PRIVATE KEY-----")),
  new RegExp(j("ey", "J[A-Za-z0-9_-]{10,}\\.ey", "J[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}")),
  new RegExp(j("npm", "_[A-Za-z0-9]{36}")),
];
// The one key-like string allowed in sources: AWS's own documentation example ID (a published non-secret).
const ALLOWED = new Set([j("AKIA", "IOSFODNN7", "EXAMPLE")]);
const root = fileURLToPath(new URL("..", import.meta.url));
const walk = (dir) =>
  readdirSync(dir).flatMap((n) => {
    if (n === "node_modules" || n === "data" || n === "out" || n === ".git") return [];
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
for (const file of walk(root)) {
  if (!/\.(ts|mjs|js|md|json|yml|yaml|txt)$/.test(file)) continue;
  const text = readFileSync(file, "utf8");
  for (const re of KEYLIKE) {
    const m = text.match(new RegExp(re.source, "g")) ?? [];
    for (const hit of m) if (!ALLOWED.has(hit)) fail(`key-like literal in ${file}: ${hit.slice(0, 12)}…`);
  }
}

// 2. Determinism.
const a = buildBlindSet();
const b = buildBlindSet();
if (JSON.stringify(a) !== JSON.stringify(b)) fail("two builds differ");

// 3. Consistency of the expected secrets.
const seen = new Map();
for (const p of a.positives) {
  for (const s of p.secrets) {
    const pieces = secretPieces(p.text, s);
    if (!pieces.length) fail(`${p.id}: expected secret not found in its text`);
    for (const pc of pieces) if (!p.text.includes(pc)) fail(`${p.id}: piece not in its text: ${pc.slice(0, 12)}…`);
    const owner = seen.get(s);
    if (owner && owner !== p.id) fail(`${p.id}: value reused from ${owner}`);
    seen.set(s, p.id);
  }
}
const negText = a.negatives.map((n) => n.text).join("\n");
for (const [s, id] of seen) if (s.length >= 8 && negText.includes(s)) fail(`${id}: positive value appears in a negative`);

console.log(
  failed
    ? `${failed} check(s) failed`
    : `ok: no key-like literals in sources; deterministic; ${a.positives.length} positives / ${a.negatives.length} negatives consistent`,
);
process.exit(failed ? 1 : 0);
