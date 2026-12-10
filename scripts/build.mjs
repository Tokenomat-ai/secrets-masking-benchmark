#!/usr/bin/env node
// Writes the benchmark to disk: one text file per example plus manifest.json with the expected secrets.
//
//   node scripts/build.mjs [--out <dir>]          (default: data/ next to scripts/, whatever the current directory)
//
// Needs Node.js 22.18+ / 24+ (built-in TypeScript type stripping; the generator uses erasable syntax only).
// The output is deterministic: the same generator gives byte-identical files and the digest printed at the end.
// File names (b00001.txt …) match the published results in results/.
import { createHash } from "node:crypto";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { buildBlindSet } from "../generator/blind-set.ts";
import { blindHalf, secretPieces } from "./lib.mjs";

const args = process.argv.slice(2);
const outIdx = args.indexOf("--out");
if (outIdx >= 0 && (!args[outIdx + 1] || args[outIdx + 1].startsWith("--"))) {
  console.error("usage: node scripts/build.mjs [--out <dir>]");
  process.exit(2);
}
const out = outIdx >= 0 ? resolve(args[outIdx + 1]) : fileURLToPath(new URL("../data", import.meta.url));
const setDir = join(out, "blind");
rmSync(setDir, { recursive: true, force: true });
mkdirSync(setDir, { recursive: true });

const { positives, negatives } = buildBlindSet();
const manifest = [];
const digest = createHash("sha256");
let n = 0;
const write = (entry, text) => {
  const file = `b${String(++n).padStart(5, "0")}.txt`;
  writeFileSync(join(setDir, file), text);
  digest.update(file).update("\0").update(text).update("\0");
  manifest.push({ file, ...entry });
};

for (const p of positives) {
  write(
    {
      kind: "positive",
      id: p.id,
      service: p.service,
      format: p.format,
      prefixless: p.prefixless,
      context: p.context,
      half: blindHalf(p.service),
      // As the value is written in the text: a multi-line secret (PEM, PuTTY, OpenVPN) is split into its body lines.
      secrets: p.secrets.flatMap((s) => secretPieces(p.text, s)),
    },
    p.text,
  );
}
for (const q of negatives) {
  write({ kind: "negative", id: q.id, negativeKind: q.kind, context: q.context, half: blindHalf(q.kind) }, q.text);
}

const manifestText = JSON.stringify(manifest, null, 1) + "\n";
writeFileSync(join(out, "manifest.json"), manifestText);
const pos = manifest.filter((e) => e.kind === "positive");
console.log(`positives: ${pos.length} (without a vendor prefix: ${pos.filter((e) => e.prefixless).length})`);
console.log(`negatives: ${manifest.length - pos.length}`);
console.log(`written to: ${setDir}`);
console.log(`set digest (sha256 over file names and texts): ${digest.digest("hex")}`);
// The expected answers (secret pieces, halves, prefix flags) come from scripts/lib.mjs, not only from the generator:
// compare this one too when you compare results.
console.log(`manifest digest (sha256 of manifest.json): ${createHash("sha256").update(manifestText).digest("hex")}`);
