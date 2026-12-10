// Shared helpers for build.mjs and score.mjs.
import { createHash } from "node:crypto";

/**
 * The set is split in two halves by service (negatives: by kind). "dev" — the half on which misses and false
 * positives were examined while the Tokenomat rules were tuned; "test" — held out until the measurement.
 */
export const blindHalf = (key) => (createHash("sha1").update(key).digest()[0] & 1 ? "test" : "dev");

/**
 * A secret as it is written in the text. A single-line secret is itself (or its JSON-escaped form when the text is a
 * JSON wrapper). A multi-line secret (PEM, PuTTY, OpenVPN) becomes its body lines of 8+ characters: the BEGIN/END
 * armour lines, PEM header fields (Proc-Type, DEK-Info), comments and the public part of a PuTTY file are not
 * secret. The generator may give a multi-line secret already JSON-escaped (lines joined by a literal backslash-n).
 */
export function secretPieces(text, secret) {
  const multi = secret.includes("\n") || secret.includes("-----BEGIN") || secret.startsWith("PuTTY-User-Key-File");
  if (!multi && text.includes(secret)) return [secret];
  const esc = JSON.stringify(secret).slice(1, -1);
  if (!multi && text.includes(esc)) return [esc];
  let lines = secret.split(/\r?\n|\\n/).map((l) => l.trim());
  const priv = lines.findIndex((l) => /^Private-Lines:/.test(l));
  if (lines[0]?.startsWith("PuTTY-User-Key-File") && priv >= 0) lines = lines.slice(priv + 1).filter((l) => !/^Private-MAC:/.test(l));
  return lines.filter(
    (l) => l.length >= 8 && !/^-----(?:BEGIN|END)\b/.test(l) && !l.startsWith("#") && !/^[A-Za-z][A-Za-z-]*: /.test(l),
  );
}

export const sha1 = (s) => createHash("sha1").update(s, "utf8").digest("hex");
