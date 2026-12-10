// blind-set.ts — "blind" test set for detectors that mask secrets
// in coding-agent requests. No dependencies, erasable TypeScript only.
// Run: node blind-set.ts   (Node 24, built-in type stripping)
//
// All secret-looking values are produced at runtime (prefix pieces + seeded PRNG);
// the source deliberately contains no literal key-like strings.
//
// Provenance: written on 2026-11-17 by a separate AI agent that was not given the rules of any detector it would
// later be used to measure (Tokenomat's masking, gitleaks, TruffleHog, detect-secrets). Formats come from vendor
// documentation and consoles; approximate ones are marked "≈" in FORMATS.md. The file is frozen: changing it changes
// the set, and published results stop being comparable. Seed 20261117.

export interface BlindPositive { id: string; service: string; format: string; prefixless: boolean; context: string; text: string; secrets: string[] }
export interface BlindNegative { id: string; kind: string; context: string; text: string }
export interface FormatInfo { service: string; format: string; prefixless: boolean; kind: string; source: string; approx: boolean; contexts: string[] }

// ───────────────────────── PRNG & primitives ─────────────────────────
type Rng = () => number;
function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return function (): number {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const SEED = 20261117;
let R: Rng = mulberry32(SEED);
function int(a: number, b: number): number { return a + Math.floor(R() * (b - a + 1)); }
function chance(p: number): boolean { return R() < p; }
function pick<T>(xs: readonly T[]): T { return xs[Math.floor(R() * xs.length)]; }
function shuffle<T>(xs: T[]): T[] {
  for (let i = xs.length - 1; i > 0; i--) { const j = Math.floor(R() * (i + 1)); const t = xs[i]; xs[i] = xs[j]; xs[j] = t; }
  return xs;
}
function rs(cs: string, n: number): string { let s = ""; for (let i = 0; i < n; i++) s += cs[Math.floor(R() * cs.length)]; return s; }

const LO = "abcdefghijklmnopqrstuvwxyz";
const UP = LO.toUpperCase();
const DG = "0123456789";
const HEXC = DG + "abcdef";
const AN = UP + LO + DG;
const LAN = LO + DG;
const UAN = UP + DG;
const B64C = AN + "+/";
const B64U = AN + "-_";
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const FENCE = "`".repeat(3);

function hex(n: number): string { return rs(HEXC, n); }
function digits(n: number): string { return rs("123456789", 1) + rs(DG, n - 1); }
function uuid(): string {
  const h = hex(32);
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-4" + h.slice(13, 16) + "-" + pick(["8", "9", "a", "b"]) + h.slice(17, 20) + "-" + h.slice(20, 32);
}
function bytes(n: number): Uint8Array { const a = new Uint8Array(n); for (let i = 0; i < n; i++) a[i] = Math.floor(R() * 256); return a; }
function b64bytes(n: number): string { return Buffer.from(bytes(n)).toString("base64"); }
function b64urlBytes(n: number): string { return b64bytes(n).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function enc64(s: string): string { return Buffer.from(s, "utf8").toString("base64"); }
function enc64url(s: string): string { return enc64(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); }
function cap(s: string): string { return s ? s[0].toUpperCase() + s.slice(1) : s; }
function jsonEsc(s: string): string { return JSON.stringify(s).slice(1, -1); }
function uniq(xs: string[]): string[] { return Array.from(new Set(xs)); }
function slug(s: string): string { return s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, ""); }
function snake(n: string): string { return n.toLowerCase(); }
function camel(n: string): string { const p = n.toLowerCase().split("_").filter(Boolean); return p[0] + p.slice(1).map(cap).join(""); }
function pascal(n: string): string { return n.toLowerCase().split("_").filter(Boolean).map(cap).join(""); }
function kebab(n: string): string { return n.toLowerCase().replace(/_/g, "-"); }
function dotted(n: string): string { return n.toLowerCase().replace(/_/g, "."); }
function wrap(s: string, w: number): string { const o: string[] = []; for (let i = 0; i < s.length; i += w) o.push(s.slice(i, i + w)); return o.join("\n"); }

// ───────────────────────── value generators ─────────────────────────
const PW_SPECIAL = "!*-_.~";
const WORDS = ["river", "falcon", "copper", "maple", "orbit", "harbor", "velvet", "tundra", "cobalt", "meadow", "ember", "glacier", "lantern", "prairie", "quartz", "saffron", "thunder", "willow", "zephyr", "canyon", "marble", "nebula", "pepper", "rocket", "summit", "timber", "violet", "walnut", "yellow", "anchor", "bishop", "cactus", "dragon", "eclipse", "fjord", "granite", "hazel", "island", "jungle", "koala", "lemon", "mango", "nickel", "oyster", "pixel", "quiver", "raven", "sierra", "tango", "umber"];
// First entries of the BIP-39 English word list.
const BIP39 = ["abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse", "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act", "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit", "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent", "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert", "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter", "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger", "angle", "angry", "animal", "ankle", "announce", "annual", "another", "answer", "antenna", "antique", "anxiety", "any", "apart", "apology", "appear", "apple", "approve", "april", "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor", "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact", "artist", "artwork", "ask", "aspect", "assault", "asset", "assist", "assume", "asthma", "athlete", "atom", "attack", "attend", "attitude", "attract", "auction", "audit", "august", "aunt", "author", "auto", "autumn", "average", "avocado", "avoid", "awake", "aware", "away", "awesome", "awful", "awkward", "axis"];

function strongPassword(): string {
  const n = int(14, 26);
  const req = [rs(UP, 1), rs(LO, 1), rs(DG, 1), rs(PW_SPECIAL, 1)];
  const rest = rs(AN + PW_SPECIAL + DG, n - 5).split("");
  return rs(UP + LO, 1) + shuffle(req.concat(rest)).join("");
}
function wordPassword(): string {
  const sep = pick(["-", ".", "_", ""]);
  const w = [cap(pick(WORDS)), cap(pick(WORDS)), pick(WORDS)].slice(0, int(2, 3));
  return w.join(sep) + sep + String(int(10, 9999)) + pick(["!", "*", "", "~"]);
}
function anyPassword(): string { return chance(0.65) ? strongPassword() : wordPassword(); }

const USERS = ["app", "app_user", "orders_svc", "admin", "deploy", "ci", "reporting", "backend", "svc_billing", "etl"];
const DBS = ["orders", "app", "shop", "billing", "analytics", "crm", "inventory", "payments"];
const REGIONS = ["eu-central-1", "eu-west-1", "us-east-1", "us-west-2", "ap-southeast-1"];
const ROOTS = ["/home/dev/projects/shop-api", "/Users/marina/work/billing", "/workspace/app", "/srv/apps/crm", "/home/runner/work/site/site", "/opt/services/gateway"];
const PROMPTS = ["$ ", "dev@build-01:~/app$ ", "➜  api git:(main) ✗ ", "root@4f2c9a1e7b3d:/app# ", "PS C:\\src\\shop> ", "% "];
const ENV_FILL = ["NODE_ENV=production", "PORT=3000", "LOG_LEVEL=info", "APP_NAME=orders-api", "TZ=UTC", "DEBUG=false", "HOST=0.0.0.0", "WORKERS=4", "AWS_REGION=eu-west-1", "FEATURE_FLAGS=search,beta-ui", "CACHE_TTL=300", "PUBLIC_URL=https://app.example.com", "SENTRY_ENVIRONMENT=staging", "RATE_LIMIT_PER_MIN=120", "DB_HOST=db.internal", "DB_PORT=5432", "REDIS_HOST=cache"];

function jwtOf(header: object, payload: object, sigBytes: number): string {
  return enc64url(JSON.stringify(header)) + "." + enc64url(JSON.stringify(payload)) + "." + b64urlBytes(sigBytes);
}
function nowish(): number { return 1760000000 + int(0, 9000000); }
function userJwt(): string {
  const iat = nowish();
  return jwtOf({ alg: pick(["HS256", "HS512"]), typ: "JWT" }, { sub: String(int(1000, 999999)), email: pick(["anna", "ivan", "li", "omar"]) + "@example.com", role: pick(["user", "admin", "editor"]), iat, exp: iat + 3600 }, pick([32, 64]));
}
function k8sJwt(): string {
  const ns = pick(["default", "ci", "prod", "monitoring"]);
  const sa = pick(["deployer", "argocd", "gitlab-runner", "prometheus"]);
  const iat = nowish();
  return jwtOf({ alg: "RS256", kid: b64urlBytes(32) }, { aud: ["https://kubernetes.default.svc.cluster.local"], exp: iat + 31536000, iat, iss: "https://kubernetes.default.svc.cluster.local", "kubernetes.io": { namespace: ns, serviceaccount: { name: sa, uid: uuid() } }, nbf: iat, sub: "system:serviceaccount:" + ns + ":" + sa }, 256);
}
function supabaseJwt(): string {
  const iat = nowish();
  return jwtOf({ alg: "HS256", typ: "JWT" }, { iss: "supabase", ref: rs(LO, 20), role: "service_role", iat, exp: iat + 315360000 }, 32);
}
function mapboxToken(kind: string): string {
  return kind + "." + enc64url(JSON.stringify({ u: pick(["acme-maps", "jdoe", "fleetco", "geo-team"]), a: rs(LAN, 25) })) + "." + rs(B64U, 22);
}

// PEM helpers — header words are split so the source never contains a full armor line.
const PK = "PRIVATE " + "KEY";
function pemBlock(label: string, body: string, headers?: string): string {
  return "-----" + "BEGIN " + label + "-----\n" + (headers ?? "") + body + "\n-----" + "END " + label + "-----";
}
function b64body(prefix: string, total: number, pad: number): string { return prefix + rs(B64C, total - prefix.length - pad) + "=".repeat(pad); }
function rsaPkcs8(): string { return pemBlock(PK, wrap(b64body("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", 1624, 1), 64)); }
function rsaPkcs1(): string { return pemBlock("RSA " + PK, wrap(b64body("MIIEpAIBAAKCAQEA", 1588, 0), 64)); }
function certPem(): string { return pemBlock("CERTIFICATE", wrap(b64body("MIID" + pick(["dzCCAl+gAwIBAgIU", "BTCCAu2gAwIBAgIU", "rzCCApegAwIBAgIJ"]), 1180, 0), 64)); }

// ───────────────────────── format registry ─────────────────────────
type Kind = "api" | "secret" | "password" | "conn" | "file" | "pem" | "phrase";
interface Gen { value: string; secrets: string[]; file?: string }
interface Fmt {
  service: string; format: string; prefixless: boolean; source: string; approx: boolean; kind: Kind;
  names: string[]; gen: () => Gen; hdr: string; url: string; q: string; cli: string[]; urlSafe: boolean; contexts: string[];
}
interface Spec {
  s: string; f: string; pl?: boolean; src?: string; ax?: boolean; k?: Kind; n?: string[];
  g: () => string | Gen; h?: string; u?: string; q?: string; cli?: string[]; files?: string[];
}
const FORMATS: Fmt[] = [];
function add(sp: Spec): void {
  const files = sp.files;
  const gen = (): Gen => {
    const r = sp.g();
    const g: Gen = typeof r === "string" ? { value: r, secrets: [r] } : r;
    if (files && !g.file) g.file = pick(files);
    return g;
  };
  FORMATS.push({
    service: sp.s, format: sp.f, prefixless: sp.pl ?? false, source: sp.src ?? "docs", approx: sp.ax ?? false, kind: sp.k ?? "api",
    names: sp.n ?? [slug(sp.s).toUpperCase().replace(/-/g, "_") + "_API_KEY"], gen,
    hdr: sp.h ?? "Authorization: Bearer", url: sp.u ?? "https://api.example.com/v1/" + slug(sp.s), q: sp.q ?? "", cli: sp.cli ?? [], urlSafe: false, contexts: [],
  });
}
function pw(s: string, f: string, n: string[], g?: () => string): void { add({ s, f, pl: true, src: "common", k: "password", n, g: g ?? anyPassword }); }
function conn(s: string, f: string, n: string[], g: () => Gen, pl?: boolean): void { add({ s, f, pl: pl ?? true, src: "std", k: "conn", n, g }); }
function fileFmt(s: string, f: string, pl: boolean, files: string[], g: () => Gen, src?: string, ax?: boolean): void { add({ s, f, pl, src: src ?? "docs", ax, k: "file", files, g }); }
function pemFmt(s: string, f: string, files: string[], g: () => string | Gen, ax?: boolean): void { add({ s, f, pl: false, src: "std", ax, k: "pem", files, g }); }

function registerFormats(): void {
  // ── LLM providers (prefixed) ──
  const oaiUrl = "https://api.openai.com/v1/chat/completions";
  add({ s: "OpenAI", f: "project key sk-proj-…T3BlbkFJ…", src: "ui", ax: true, n: ["OPENAI_API_KEY"], g: () => "sk-" + "proj-" + rs(B64U, 74) + "T3Blbk" + "FJ" + rs(B64U, 74), u: oaiUrl });
  add({ s: "OpenAI", f: "legacy user key sk-<20>T3BlbkFJ<20>", src: "ui", n: ["OPENAI_API_KEY", "OPENAI_KEY"], g: () => "sk-" + rs(AN, 20) + "T3Blbk" + "FJ" + rs(AN, 20), u: oaiUrl });
  add({ s: "OpenAI", f: "service account key sk-svcacct-…", src: "ui", ax: true, n: ["OPENAI_API_KEY"], g: () => "sk-" + "svcacct-" + rs(B64U, 74) + "T3Blbk" + "FJ" + rs(B64U, 74), u: oaiUrl });
  add({ s: "OpenAI", f: "admin key sk-admin-…", src: "docs", ax: true, n: ["OPENAI_ADMIN_KEY"], g: () => "sk-" + "admin-" + rs(B64U, 74) + "T3Blbk" + "FJ" + rs(B64U, 74), u: "https://api.openai.com/v1/organization/users" });
  add({ s: "Anthropic", f: "API key sk-ant-api03-<93>AA", src: "ui", n: ["ANTHROPIC_API_KEY"], g: () => "sk-" + "ant-" + "api03-" + rs(B64U, 93) + "AA", h: "x-api-key", u: "https://api.anthropic.com/v1/messages" });
  add({ s: "Anthropic", f: "admin key sk-ant-admin01-<93>AA", src: "docs", n: ["ANTHROPIC_ADMIN_KEY"], g: () => "sk-" + "ant-" + "admin01-" + rs(B64U, 93) + "AA", h: "x-api-key", u: "https://api.anthropic.com/v1/organizations/users" });
  add({ s: "Anthropic", f: "OAuth token sk-ant-oat01-…", src: "ui", ax: true, n: ["CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN"], g: () => "sk-" + "ant-" + "oat01-" + rs(B64U, 93) + "AA", u: "https://api.anthropic.com/v1/messages" });
  add({ s: "Google", f: "API key AIza<35> (Gemini / GCP)", n: ["GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"], g: () => "AI" + "za" + rs(B64U, 35), h: "x-goog-api-key", q: "key", u: "https://generativelanguage.googleapis.com/v1beta/models" });
  add({ s: "Groq", f: "gsk_<52>", n: ["GROQ_API_KEY"], g: () => "gsk_" + rs(AN, 52), u: "https://api.groq.com/openai/v1/chat/completions" });
  add({ s: "xAI", f: "xai-<80>", n: ["XAI_API_KEY", "GROK_API_KEY"], g: () => "xai-" + rs(AN, 80), u: "https://api.x.ai/v1/chat/completions" });
  add({ s: "OpenRouter", f: "sk-or-v1-<64 hex>", n: ["OPENROUTER_API_KEY"], g: () => "sk-" + "or-v1-" + hex(64), u: "https://openrouter.ai/api/v1/chat/completions" });
  add({ s: "Replicate", f: "r8_<37>", n: ["REPLICATE_API_TOKEN"], g: () => "r8_" + rs(AN, 37), u: "https://api.replicate.com/v1/predictions" });
  add({ s: "Hugging Face", f: "hf_<34 letters>", n: ["HF_TOKEN", "HUGGINGFACEHUB_API_TOKEN"], g: () => "hf_" + rs(UP + LO, 34), u: "https://huggingface.co/api/whoami-v2", cli: ["huggingface-cli login --token {v}"] });
  add({ s: "Perplexity", f: "pplx-<48>", ax: true, n: ["PERPLEXITY_API_KEY", "PPLX_API_KEY"], g: () => "pplx-" + rs(AN, 48), u: "https://api.perplexity.ai/chat/completions" });
  add({ s: "DeepSeek", f: "sk-<32 hex>", n: ["DEEPSEEK_API_KEY"], g: () => "sk-" + hex(32), u: "https://api.deepseek.com/chat/completions" });
  add({ s: "Fireworks AI", f: "fw_<24>", ax: true, n: ["FIREWORKS_API_KEY"], g: () => "fw_" + rs(AN, 24), u: "https://api.fireworks.ai/inference/v1/chat/completions" });
  add({ s: "Cerebras", f: "csk-<48>", ax: true, n: ["CEREBRAS_API_KEY"], g: () => "csk-" + rs(LAN, 48), u: "https://api.cerebras.ai/v1/chat/completions" });
  add({ s: "LangSmith", f: "lsv2_pt_/lsv2_sk_<32 hex>_<10 hex>", n: ["LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"], g: () => "lsv2_" + pick(["pt_", "sk_"]) + hex(32) + "_" + hex(10), h: "x-api-key", u: "https://api.smith.langchain.com/api/v1/sessions" });
  add({ s: "ElevenLabs", f: "sk_<48 hex>", ax: true, n: ["ELEVENLABS_API_KEY", "XI_API_KEY"], g: () => "sk_" + hex(48), h: "xi-api-key", u: "https://api.elevenlabs.io/v1/voices" });
  add({ s: "Stability AI", f: "sk-<48>", ax: true, n: ["STABILITY_API_KEY"], g: () => "sk-" + rs(AN, 48), u: "https://api.stability.ai/v1/user/account" });
  add({ s: "Pinecone", f: "pcsk_<6>_<63>", ax: true, n: ["PINECONE_API_KEY"], g: () => "pcsk_" + rs(AN, 6) + "_" + rs(AN, 63), h: "Api-Key", u: "https://api.pinecone.io/indexes" });
  // ── LLM / ML providers (prefixless) ──
  add({ s: "Mistral AI", f: "32 alnum", pl: true, n: ["MISTRAL_API_KEY"], g: () => rs(AN, 32), u: "https://api.mistral.ai/v1/chat/completions" });
  add({ s: "Cohere", f: "40 alnum", pl: true, n: ["COHERE_API_KEY", "CO_API_KEY"], g: () => rs(AN, 40), u: "https://api.cohere.com/v2/chat" });
  add({ s: "Together AI", f: "64 hex (legacy)", pl: true, ax: true, n: ["TOGETHER_API_KEY"], g: () => hex(64), u: "https://api.together.xyz/v1/chat/completions" });
  add({ s: "Pinecone", f: "legacy UUID key", pl: true, n: ["PINECONE_API_KEY"], g: uuid, h: "Api-Key", u: "https://controller.us-east-1.pinecone.io/databases" });
  add({ s: "AssemblyAI", f: "32 hex", pl: true, n: ["ASSEMBLYAI_API_KEY"], g: () => hex(32), h: "authorization", u: "https://api.assemblyai.com/v2/transcript" });
  add({ s: "Deepgram", f: "40 hex", pl: true, n: ["DEEPGRAM_API_KEY"], g: () => hex(40), h: "Authorization: Token", u: "https://api.deepgram.com/v1/listen" });
  add({ s: "Weights & Biases", f: "40 hex", pl: true, k: "secret", n: ["WANDB_API_KEY"], g: () => hex(40), cli: ["wandb login {v}"] });
  add({ s: "Azure OpenAI", f: "32 hex (legacy key)", pl: true, ax: true, n: ["AZURE_OPENAI_API_KEY", "AZURE_OPENAI_KEY"], g: () => hex(32), h: "api-key", u: "https://acme-openai.openai.azure.com/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21" });

  // ── Cloud ──
  add({ s: "AWS", f: "access key ID AKIA<16>", k: "secret", n: ["AWS_ACCESS_KEY_ID"], g: () => "AK" + "IA" + rs(UP + "234567", 16), cli: ["aws configure set aws_access_key_id {v}"] });
  add({ s: "AWS", f: "secret access key (40 base64)", pl: true, k: "secret", n: ["AWS_SECRET_ACCESS_KEY"], g: () => rs(AN + "+/", 40), cli: ["aws configure set aws_secret_access_key {v}"] });
  add({ s: "AWS", f: "STS session token IQoJb3JpZ2luX2Vj…", ax: true, k: "secret", n: ["AWS_SESSION_TOKEN"], g: () => "IQoJb3JpZ2lu" + "X2Vj" + rs(B64C, 380) });
  fileFmt("AWS", "~/.aws/credentials (key ID + secret)", false, ["~/.aws/credentials"], () => {
    const id = "AK" + "IA" + rs(UP + "234567", 16); const sk = rs(AN + "+/", 40);
    return { value: "[default]\naws_access_key_id = " + id + "\naws_secret_access_key = " + sk + "\nregion = " + pick(REGIONS) + "\n\n[profile readonly]\nrole_arn = arn:aws:iam::" + digits(12) + ":role/ReadOnly\nsource_profile = default\n", secrets: [id, sk] };
  });
  add({ s: "Google Cloud", f: "OAuth client secret GOCSPX-<28>", k: "secret", n: ["GOOGLE_CLIENT_SECRET"], g: () => "GOCSPX-" + rs(B64U, 28) });
  add({ s: "Google", f: "OAuth access token ya29.<…>", ax: true, n: ["GOOGLE_ACCESS_TOKEN", "GCP_ACCESS_TOKEN"], g: () => "ya29." + rs(B64U, int(150, 200)), u: "https://www.googleapis.com/oauth2/v3/userinfo" });
  add({ s: "Google", f: "OAuth refresh token 1//0…", ax: true, k: "secret", n: ["GOOGLE_REFRESH_TOKEN"], g: () => "1//0" + rs(B64U, 99) });
  fileFmt("Google Cloud", "service account JSON (private_key with \\n escapes)", false, ["gcp-sa.json", "service-account.json", "secrets/firebase-admin.json"], () => {
    const esc = rsaPkcs8().replace(/\n/g, "\\n");
    const proj = pick(["acme-prod", "shop-backend", "data-platform", "mobile-app"]) + "-" + digits(6);
    const sa = pick(["deployer", "ci-runner", "terraform", "firebase-adminsdk-" + rs(LAN, 5)]);
    const lines = ["{", '  "type": "service_account",', '  "project_id": "' + proj + '",', '  "private_key_id": "' + hex(40) + '",', '  "private_key": "' + esc + '\\n",', '  "client_email": "' + sa + "@" + proj + '.iam.gserviceaccount.com",', '  "client_id": "' + digits(21) + '",', '  "auth_uri": "https://accounts.google.com/o/oauth2/auth",', '  "token_uri": "https://oauth2.googleapis.com/token",', '  "universe_domain": "googleapis.com"', "}"];
    return { value: lines.join("\n") + "\n", secrets: [esc] };
  });
  add({ s: "Azure AD / Entra ID", f: "client secret <3>8Q~<34>", k: "secret", n: ["AZURE_CLIENT_SECRET", "ARM_CLIENT_SECRET"], g: () => rs(AN, 3) + "8Q~" + rs(AN + "_~.-", 34), cli: ["az login --service-principal -u {uuid} -p {v} --tenant {uuid2}"] });
  add({ s: "Azure Storage", f: "account key 88 base64", pl: true, k: "secret", n: ["AZURE_STORAGE_KEY", "AZURE_STORAGE_ACCOUNT_KEY"], g: () => b64bytes(64), cli: ["az storage blob list --account-name acmeprod --account-key {v} -c backups"] });
  conn("Azure Storage", "AccountKey in connection string", ["AZURE_STORAGE_CONNECTION_STRING"], () => { const k = b64bytes(64); return { value: "DefaultEndpointsProtocol=https;AccountName=" + pick(["acmeprod", "stshopdata", "backupsweu"]) + ";AccountKey=" + k + ";EndpointSuffix=core.windows.net", secrets: [k] }; });
  conn("Azure Cosmos DB", "AccountKey in connection string", ["COSMOS_CONNECTION_STRING", "COSMOSDB_CONNECTION"], () => { const k = b64bytes(64); return { value: "AccountEndpoint=https://" + pick(["acme-cosmos", "orders-db", "catalog"]) + ".documents.azure.com:443/;AccountKey=" + k + ";", secrets: [k] }; });
  conn("Azure Service Bus", "SharedAccessKey in connection string", ["SERVICEBUS_CONNECTION_STRING", "AZURE_SERVICEBUS_CONNECTION"], () => { const k = b64bytes(32); return { value: "Endpoint=sb://" + pick(["acme-bus", "orders-ns", "events-prod"]) + ".servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=" + k, secrets: [k] }; });
  conn("Azure Storage", "SAS URL (sig=…)", ["BACKUP_SAS_URL", "AZURE_SAS_URL", "BLOB_SAS_URL"], () => { const sig = encodeURIComponent(b64bytes(32)); return { value: "https://" + pick(["acmeprod", "stbackups"]) + ".blob.core.windows.net/" + pick(["backups", "exports", "uploads"]) + "/" + pick(["db.dump", "report.csv", "img.tar"]) + "?sv=2022-11-02&ss=b&srt=co&sp=rl&se=2026-12-31T23:59:59Z&st=2026-11-01T00:00:00Z&spr=https&sig=" + sig, secrets: [sig] }; });
  add({ s: "Azure DevOps", f: "PAT 52 base32 lowercase", pl: true, k: "secret", n: ["AZURE_DEVOPS_EXT_PAT", "ADO_PAT", "SYSTEM_ACCESSTOKEN"], g: () => rs(LO + "234567", 52) });
  add({ s: "DigitalOcean", f: "PAT dop_v1_<64 hex>", n: ["DIGITALOCEAN_ACCESS_TOKEN", "DO_TOKEN"], g: () => "dop_" + "v1_" + hex(64), u: "https://api.digitalocean.com/v2/account", cli: ["doctl auth init --access-token {v}"] });
  add({ s: "DigitalOcean", f: "OAuth token doo_v1_<64 hex>", n: ["DO_OAUTH_TOKEN"], g: () => "doo_" + "v1_" + hex(64), u: "https://api.digitalocean.com/v2/droplets" });
  add({ s: "Alibaba Cloud", f: "AccessKey ID LTAI<20>", ax: true, k: "secret", n: ["ALIBABA_CLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY"], g: () => "LTAI" + rs(AN, 20) });
  add({ s: "Alibaba Cloud", f: "AccessKey secret 30 alnum", pl: true, k: "secret", n: ["ALIBABA_CLOUD_ACCESS_KEY_SECRET", "ALICLOUD_SECRET_KEY"], g: () => rs(AN, 30) });
  add({ s: "Tencent Cloud", f: "SecretId AKID<32>", k: "secret", n: ["TENCENTCLOUD_SECRET_ID"], g: () => "AKID" + rs(AN, 32) });
  add({ s: "IBM Cloud", f: "API key 44 base64url", pl: true, k: "secret", n: ["IBMCLOUD_API_KEY", "IC_API_KEY"], g: () => rs(B64U, 44), cli: ["ibmcloud login --apikey {v} -r eu-de"] });
  add({ s: "Linode/Akamai", f: "PAT 64 hex", pl: true, n: ["LINODE_TOKEN", "LINODE_CLI_TOKEN"], g: () => hex(64), u: "https://api.linode.com/v4/profile" });
  add({ s: "Vultr", f: "API key 36 upper alnum", pl: true, n: ["VULTR_API_KEY"], g: () => rs(UAN, 36), u: "https://api.vultr.com/v2/account" });
  add({ s: "Hetzner Cloud", f: "API token 64 alnum", pl: true, n: ["HCLOUD_TOKEN"], g: () => rs(AN, 64), u: "https://api.hetzner.cloud/v1/servers" });
  add({ s: "Scaleway", f: "secret key UUID", pl: true, n: ["SCW_SECRET_KEY"], g: uuid, h: "X-Auth-Token", u: "https://api.scaleway.com/instance/v1/zones/fr-par-1/servers" });
  add({ s: "Heroku", f: "API key UUID", pl: true, n: ["HEROKU_API_KEY"], g: uuid, u: "https://api.heroku.com/apps" });
  add({ s: "Vercel", f: "token 24 alnum", pl: true, n: ["VERCEL_TOKEN"], g: () => rs(AN, 24), u: "https://api.vercel.com/v2/user", cli: ["vercel deploy --prod --token {v}", "vercel env pull --token={v}"] });
  add({ s: "Railway", f: "token UUID", pl: true, n: ["RAILWAY_TOKEN", "RAILWAY_API_TOKEN"], g: uuid, u: "https://backboard.railway.app/graphql/v2" });
  add({ s: "Netlify", f: "nfp_<36>", n: ["NETLIFY_AUTH_TOKEN"], g: () => "nfp_" + rs(AN, 36), u: "https://api.netlify.com/api/v1/sites" });
  add({ s: "Supabase", f: "personal access token sbp_<40 hex>", n: ["SUPABASE_ACCESS_TOKEN"], g: () => "sbp_" + hex(40), u: "https://api.supabase.com/v1/projects" });
  add({ s: "Supabase", f: "service_role JWT", n: ["SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_SERVICE_KEY"], g: supabaseJwt, u: "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles" });
  add({ s: "Firebase", f: "FCM legacy server key AAAA…:APA91b…", n: ["FCM_SERVER_KEY", "FIREBASE_SERVER_KEY"], g: () => "AAAA" + rs(B64U, 7) + ":APA91b" + rs(B64U, 134), h: "Authorization: key=", u: "https://fcm.googleapis.com/fcm/send" });
  add({ s: "Render", f: "rnd_<32>", ax: true, n: ["RENDER_API_KEY"], g: () => "rnd_" + rs(AN, 32), u: "https://api.render.com/v1/services" });
  add({ s: "Doppler", f: "dp.pt./dp.st.<43>", n: ["DOPPLER_TOKEN"], g: () => "dp." + pick(["pt.", "st."]) + rs(AN, 43), u: "https://api.doppler.com/v3/me" });
  add({ s: "HashiCorp Vault", f: "service token hvs.<…>", ax: true, n: ["VAULT_TOKEN"], g: () => "hvs." + rs(B64U, 91), h: "X-Vault-Token", u: "https://vault.internal:8200/v1/secret/data/app" });
  add({ s: "Terraform Cloud", f: "<14>.atlasv1.<67>", n: ["TFE_TOKEN", "TF_API_TOKEN"], g: () => rs(AN, 14) + ".atlasv1." + rs(AN, 67), u: "https://app.terraform.io/api/v2/account/details" });
  add({ s: "Pulumi", f: "pul-<40 hex>", n: ["PULUMI_ACCESS_TOKEN"], g: () => "pul-" + hex(40), h: "Authorization: token", u: "https://api.pulumi.com/api/user" });
  add({ s: "Cloudflare", f: "API token 40 base64url", pl: true, n: ["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN"], g: () => rs(B64U, 40), u: "https://api.cloudflare.com/client/v4/user/tokens/verify" });
  add({ s: "Cloudflare", f: "Global API key 37 hex", pl: true, n: ["CLOUDFLARE_API_KEY", "CF_API_KEY"], g: () => hex(37), h: "X-Auth-Key", u: "https://api.cloudflare.com/client/v4/zones" });

  // ── VCS / CI / packages ──
  const ghTypes: Array<[string, string]> = [["ghp_", "classic PAT"], ["gho_", "OAuth token"], ["ghu_", "user-to-server token"], ["ghs_", "server-to-server token"]];
  for (const [p, d] of ghTypes) add({ s: "GitHub", f: d + " " + p + "<36>", n: ["GITHUB_TOKEN", "GH_TOKEN"], g: () => p + rs(AN, 36), h: "Authorization: token", u: "https://api.github.com/user" });
  add({ s: "GitHub", f: "refresh token ghr_<76>", k: "secret", n: ["GITHUB_REFRESH_TOKEN"], g: () => "ghr_" + rs(AN, 76) });
  add({ s: "GitHub", f: "fine-grained PAT github_pat_<22>_<59>", n: ["GITHUB_TOKEN", "GH_PAT"], g: () => "github_" + "pat_" + rs(AN, 22) + "_" + rs(AN, 59), u: "https://api.github.com/user/repos", cli: ["echo {v} | gh auth login --with-token"] });
  add({ s: "GitHub", f: "OAuth app client secret 40 hex", pl: true, k: "secret", n: ["GITHUB_CLIENT_SECRET", "GITHUB_OAUTH_SECRET"], g: () => hex(40) });
  add({ s: "GitLab", f: "PAT glpat-<20>", n: ["GITLAB_TOKEN", "GL_TOKEN"], g: () => "glpat-" + rs(B64U, 20), h: "PRIVATE-TOKEN", u: "https://gitlab.com/api/v4/user" });
  add({ s: "GitLab", f: "runner auth token glrt-<20>", k: "secret", n: ["RUNNER_TOKEN", "CI_SERVER_TOKEN"], g: () => "glrt-" + rs(B64U, 20), cli: ["gitlab-runner register --non-interactive --url https://gitlab.com --token {v}"] });
  add({ s: "GitLab", f: "pipeline trigger token glptt-<40 hex>", k: "secret", n: ["TRIGGER_TOKEN"], g: () => "glptt-" + hex(40) });
  add({ s: "GitLab", f: "deploy token gldt-<20>", k: "secret", n: ["GITLAB_DEPLOY_TOKEN"], g: () => "gldt-" + rs(B64U, 20) });
  add({ s: "Bitbucket", f: "app password ATBB<…>", ax: true, k: "secret", n: ["BITBUCKET_APP_PASSWORD", "BB_APP_PASSWORD"], g: () => "ATBB" + rs(AN, 28) + hex(8).toUpperCase() });
  pw("Bitbucket", "legacy app password 20 alnum", ["BITBUCKET_APP_PASSWORD"], () => rs(AN, 20));
  add({ s: "Buildkite", f: "bkua_<40 hex>", n: ["BUILDKITE_API_TOKEN"], g: () => "bkua_" + hex(40), u: "https://api.buildkite.com/v2/user" });
  add({ s: "CircleCI", f: "personal API token 40 hex", pl: true, n: ["CIRCLECI_TOKEN", "CIRCLE_TOKEN"], g: () => hex(40), h: "Circle-Token", u: "https://circleci.com/api/v2/me" });
  add({ s: "Jenkins", f: "API token 11+<32 hex>", pl: true, k: "secret", n: ["JENKINS_API_TOKEN", "JENKINS_TOKEN"], g: () => "11" + hex(32) });
  add({ s: "Sentry", f: "user auth token sntryu_<64 hex>", n: ["SENTRY_AUTH_TOKEN"], g: () => "sntryu_" + hex(64), u: "https://sentry.io/api/0/organizations/" });
  add({ s: "npm", f: "npm_<36>", n: ["NPM_TOKEN", "NODE_AUTH_TOKEN"], g: () => "npm_" + rs(AN, 36), u: "https://registry.npmjs.org/-/whoami" });
  add({ s: "PyPI", f: "API token pypi-AgEIcHlwaS5vcmc…", k: "secret", n: ["PYPI_TOKEN", "TWINE_PASSWORD", "UV_PUBLISH_TOKEN"], g: () => "pypi-" + "AgEIcHlwaS5v" + "cmc" + rs(B64U, int(150, 180)), cli: ["twine upload -u __token__ -p {v} dist/*"] });
  add({ s: "RubyGems", f: "rubygems_<48 hex>", n: ["GEM_HOST_API_KEY"], g: () => "rubygems_" + hex(48), h: "Authorization", u: "https://rubygems.org/api/v1/gems" });
  add({ s: "NuGet", f: "oy2<43 lowercase alnum>", n: ["NUGET_API_KEY"], g: () => "oy2" + rs(LAN, 43), h: "X-NuGet-ApiKey", u: "https://www.nuget.org/api/v2/package", cli: ["dotnet nuget push bin/Release/*.nupkg --api-key {v} --source https://api.nuget.org/v3/index.json"] });
  add({ s: "Docker Hub", f: "PAT dckr_pat_<27>", k: "secret", n: ["DOCKERHUB_TOKEN", "DOCKER_PASSWORD"], g: () => "dckr_" + "pat_" + rs(B64U, 27), cli: ["docker login -u acmebot -p {v}", "echo {v} | docker login -u acmebot --password-stdin"] });
  add({ s: "JFrog Artifactory", f: "API key AKCp<69>", ax: true, n: ["ARTIFACTORY_API_KEY"], g: () => "AKCp" + rs(AN, 69), h: "X-JFrog-Art-Api", u: "https://acme.jfrog.io/artifactory/api/repositories" });
  add({ s: "SonarQube", f: "user token squ_<40 hex>", n: ["SONAR_TOKEN"], g: () => "squ_" + hex(40), u: "https://sonar.example.com/api/authentication/validate", cli: ["sonar-scanner -Dsonar.token={v}"] });
  add({ s: "Snyk", f: "API token UUID", pl: true, n: ["SNYK_TOKEN"], g: uuid, h: "Authorization: token", u: "https://api.snyk.io/rest/self?version=2024-10-15", cli: ["snyk auth {v}"] });
  add({ s: "Codecov", f: "upload token UUID", pl: true, k: "secret", n: ["CODECOV_TOKEN"], g: uuid, cli: ["codecovcli upload-process -t {v}"] });
  add({ s: "Atlassian", f: "API token ATATT3…", ax: true, k: "secret", n: ["JIRA_API_TOKEN", "ATLASSIAN_API_TOKEN", "CONFLUENCE_API_TOKEN"], g: () => "ATATT3" + rs(B64U, 180) + "=" + hex(8).toUpperCase() });
  add({ s: "Linear", f: "lin_api_<40>", n: ["LINEAR_API_KEY"], g: () => "lin_" + "api_" + rs(AN, 40), h: "Authorization", u: "https://api.linear.app/graphql" });
  add({ s: "Notion", f: "integration token ntn_<46>", ax: true, n: ["NOTION_TOKEN", "NOTION_API_KEY"], g: () => "ntn_" + rs(AN, 46), u: "https://api.notion.com/v1/users/me" });
  add({ s: "Notion", f: "legacy integration token secret_<43>", n: ["NOTION_TOKEN"], g: () => "secret_" + rs(AN, 43), u: "https://api.notion.com/v1/search" });
  add({ s: "Figma", f: "PAT figd_<…>", ax: true, n: ["FIGMA_TOKEN", "FIGMA_ACCESS_TOKEN"], g: () => "figd_" + rs(B64U, 40), h: "X-Figma-Token", u: "https://api.figma.com/v1/me" });
  add({ s: "Airtable", f: "PAT pat<14>.<64 hex>", n: ["AIRTABLE_API_KEY", "AIRTABLE_TOKEN"], g: () => "pat" + rs(AN, 14) + "." + hex(64), u: "https://api.airtable.com/v0/meta/whoami" });
  add({ s: "Postman", f: "PMAK-<24 hex>-<34 hex>", n: ["POSTMAN_API_KEY"], g: () => "PMAK-" + hex(24) + "-" + hex(34), h: "X-Api-Key", u: "https://api.getpostman.com/me" });

  // ── Observability ──
  add({ s: "Grafana", f: "service account token glsa_<32>_<8 hex>", n: ["GRAFANA_TOKEN", "GRAFANA_SERVICE_ACCOUNT_TOKEN"], g: () => "glsa_" + rs(AN, 32) + "_" + hex(8), u: "https://grafana.example.com/api/search" });
  add({ s: "New Relic", f: "user key NRAK-<27>", n: ["NEW_RELIC_API_KEY"], g: () => "NRAK-" + rs(UAN, 27), h: "Api-Key", u: "https://api.newrelic.com/graphql" });
  add({ s: "New Relic", f: "license key <36 hex>NRAL", k: "secret", n: ["NEW_RELIC_LICENSE_KEY"], g: () => hex(36) + "NRAL" });
  add({ s: "Dynatrace", f: "dt0c01.<24>.<64>", n: ["DT_API_TOKEN", "DYNATRACE_API_TOKEN"], g: () => "dt0c01." + rs(UAN, 24) + "." + rs(UAN, 64), h: "Authorization: Api-Token", u: "https://abc12345.live.dynatrace.com/api/v2/metrics" });
  add({ s: "Datadog", f: "API key 32 hex", pl: true, n: ["DD_API_KEY", "DATADOG_API_KEY"], g: () => hex(32), h: "DD-API-KEY", u: "https://api.datadoghq.com/api/v1/validate" });
  add({ s: "Datadog", f: "application key 40 hex", pl: true, n: ["DD_APP_KEY", "DATADOG_APP_KEY"], g: () => hex(40), h: "DD-APPLICATION-KEY", u: "https://api.datadoghq.com/api/v1/dashboard" });
  add({ s: "PagerDuty", f: "REST API key 20 chars", pl: true, ax: true, n: ["PAGERDUTY_TOKEN", "PD_API_KEY"], g: () => rs(AN + "_-", 20), h: "Authorization: Token token=", u: "https://api.pagerduty.com/users" });
  add({ s: "Splunk", f: "HEC token UUID", pl: true, n: ["SPLUNK_HEC_TOKEN"], g: () => uuid().toUpperCase(), h: "Authorization: Splunk", u: "https://splunk.example.com:8088/services/collector/event" });
  add({ s: "Mapbox", f: "secret token sk.eyJ1…", n: ["MAPBOX_SECRET_TOKEN", "MAPBOX_DOWNLOADS_TOKEN"], g: () => mapboxToken("sk"), h: "", q: "access_token", u: "https://api.mapbox.com/tokens/v2" });

  // ── Commerce / payments ──
  add({ s: "Shopify", f: "Admin API token shpat_<32 hex>", n: ["SHOPIFY_ACCESS_TOKEN", "SHOPIFY_ADMIN_TOKEN"], g: () => "shpat_" + hex(32), h: "X-Shopify-Access-Token", u: "https://acme-store.myshopify.com/admin/api/2024-10/shop.json" });
  add({ s: "Shopify", f: "custom app token shpca_<32 hex>", n: ["SHOPIFY_ACCESS_TOKEN"], g: () => "shpca_" + hex(32), h: "X-Shopify-Access-Token", u: "https://acme-store.myshopify.com/admin/api/2024-10/orders.json" });
  add({ s: "Shopify", f: "app shared secret shpss_<32 hex>", k: "secret", n: ["SHOPIFY_API_SECRET"], g: () => "shpss_" + hex(32) });
  add({ s: "Stripe", f: "secret key sk_live_<24|99>", n: ["STRIPE_SECRET_KEY", "STRIPE_API_KEY"], g: () => "sk_" + "live_" + (chance(0.4) ? rs(AN, 24) : "51" + rs(AN, 97)), u: "https://api.stripe.com/v1/charges" });
  add({ s: "Stripe", f: "restricted key rk_live_…", n: ["STRIPE_RESTRICTED_KEY"], g: () => "rk_" + "live_" + "51" + rs(AN, 97), u: "https://api.stripe.com/v1/customers" });
  add({ s: "Stripe", f: "webhook signing secret whsec_<32>", k: "secret", n: ["STRIPE_WEBHOOK_SECRET"], g: () => "whsec_" + rs(AN, 32) });
  add({ s: "PayPal Braintree", f: "access_token$production$<16>$<32 hex>", k: "secret", n: ["BRAINTREE_ACCESS_TOKEN", "PAYPAL_ACCESS_TOKEN"], g: () => "access_token" + "$production$" + rs(LAN, 16) + "$" + hex(32) });
  add({ s: "Square", f: "access token EAAA<60>", n: ["SQUARE_ACCESS_TOKEN"], g: () => "EAAA" + rs(B64U, 60), u: "https://connect.squareup.com/v2/locations" });
  add({ s: "Square", f: "OAuth secret sq0csp-<43>", k: "secret", n: ["SQUARE_APPLICATION_SECRET"], g: () => "sq0csp-" + rs(B64U, 43) });
  add({ s: "Paystack", f: "secret key sk_live_<40 hex>", n: ["PAYSTACK_SECRET_KEY"], g: () => "sk_" + "live_" + hex(40), u: "https://api.paystack.co/transaction" });
  add({ s: "Flutterwave", f: "FLWSECK-<32 hex>-X", n: ["FLW_SECRET_KEY"], g: () => "FLWSECK-" + hex(32) + "-X", u: "https://api.flutterwave.com/v3/transactions" });
  add({ s: "Mollie", f: "live_<30>", n: ["MOLLIE_API_KEY"], g: () => "live_" + rs(AN, 30), u: "https://api.mollie.com/v2/payments" });
  add({ s: "Razorpay", f: "key secret 24 alnum", pl: true, k: "secret", n: ["RAZORPAY_KEY_SECRET"], g: () => rs(AN, 24) });
  add({ s: "Plaid", f: "secret 30 hex", pl: true, k: "secret", n: ["PLAID_SECRET"], g: () => hex(30) });
  add({ s: "Shippo", f: "shippo_live_<40 hex>", n: ["SHIPPO_API_KEY", "SHIPPO_TOKEN"], g: () => "shippo_" + "live_" + hex(40), h: "Authorization: ShippoToken", u: "https://api.goshippo.com/shipments/" });
  add({ s: "EasyPost", f: "EZAK<54>", ax: true, k: "secret", n: ["EASYPOST_API_KEY"], g: () => "EZAK" + rs(AN, 54) });
  add({ s: "Binance", f: "API secret 64 alnum", pl: true, k: "secret", n: ["BINANCE_API_SECRET", "BINANCE_SECRET_KEY"], g: () => rs(AN, 64) });

  // ── Messaging / e-mail / social ──
  add({ s: "Twilio", f: "auth token 32 hex", pl: true, k: "secret", n: ["TWILIO_AUTH_TOKEN"], g: () => hex(32) });
  add({ s: "SendGrid", f: "SG.<22>.<43>", n: ["SENDGRID_API_KEY"], g: () => "SG." + rs(B64U, 22) + "." + rs(B64U, 43), u: "https://api.sendgrid.com/v3/mail/send" });
  add({ s: "Mailgun", f: "key-<32 hex>", k: "secret", n: ["MAILGUN_API_KEY"], g: () => "key-" + hex(32) });
  add({ s: "Mailgun", f: "<32 hex>-<8 hex>-<8 hex>", pl: true, k: "secret", n: ["MAILGUN_API_KEY", "MAILGUN_SENDING_KEY"], g: () => hex(32) + "-" + hex(8) + "-" + hex(8) });
  add({ s: "Mailchimp", f: "<32 hex>-us<N>", k: "secret", n: ["MAILCHIMP_API_KEY"], g: () => hex(32) + "-us" + int(1, 21) });
  add({ s: "Brevo", f: "xkeysib-<64 hex>-<16>", n: ["BREVO_API_KEY", "SENDINBLUE_API_KEY"], g: () => "xkeysib-" + hex(64) + "-" + rs(AN, 16), h: "api-key", u: "https://api.brevo.com/v3/account" });
  add({ s: "Resend", f: "re_<8>_<24>", ax: true, n: ["RESEND_API_KEY"], g: () => "re_" + rs(AN, 8) + "_" + rs(AN, 24), u: "https://api.resend.com/emails" });
  add({ s: "Postmark", f: "server token UUID", pl: true, n: ["POSTMARK_SERVER_TOKEN", "POSTMARK_API_TOKEN"], g: uuid, h: "X-Postmark-Server-Token", u: "https://api.postmarkapp.com/email" });
  add({ s: "Mailjet", f: "secret key 32 hex", pl: true, k: "secret", n: ["MAILJET_API_SECRET", "MJ_APIKEY_PRIVATE"], g: () => hex(32) });
  add({ s: "Vonage", f: "API secret 16 alnum", pl: true, k: "secret", n: ["VONAGE_API_SECRET", "NEXMO_API_SECRET"], g: () => rs(AN, 16) });
  add({ s: "Slack", f: "bot token xoxb-…", n: ["SLACK_BOT_TOKEN"], g: () => "xoxb-" + digits(11) + "-" + digits(13) + "-" + rs(AN, 24), u: "https://slack.com/api/chat.postMessage" });
  add({ s: "Slack", f: "user token xoxp-…", n: ["SLACK_USER_TOKEN"], g: () => "xoxp-" + digits(11) + "-" + digits(11) + "-" + digits(13) + "-" + hex(32), u: "https://slack.com/api/users.list" });
  add({ s: "Slack", f: "app-level token xapp-1-…", k: "secret", n: ["SLACK_APP_TOKEN"], g: () => "xapp-1-A" + rs(UAN, 10) + "-" + digits(13) + "-" + hex(64) });
  add({ s: "Slack", f: "signing secret 32 hex", pl: true, k: "secret", n: ["SLACK_SIGNING_SECRET"], g: () => hex(32) });
  conn("Slack", "incoming webhook URL (token segment)", ["SLACK_WEBHOOK_URL"], () => { const t = rs(AN, 24); return { value: "https://hooks.slack.com/services/T" + rs(UAN, 8) + "/B" + rs(UAN, 10) + "/" + t, secrets: [t] }; }, false);
  add({ s: "Discord", f: "bot token <b64 id>.<6>.<38>", n: ["DISCORD_TOKEN", "DISCORD_BOT_TOKEN"], g: () => enc64url("1" + digits(18)) + "." + rs(B64U, 6) + "." + rs(B64U, 38), h: "Authorization: Bot", u: "https://discord.com/api/v10/users/@me" });
  conn("Discord", "webhook URL (token segment)", ["DISCORD_WEBHOOK_URL"], () => { const t = rs(B64U, 68); return { value: "https://discord.com/api/webhooks/1" + digits(18) + "/" + t, secrets: [t] }; }, false);
  add({ s: "Telegram", f: "bot token <digits>:AA<33>", k: "secret", n: ["TELEGRAM_BOT_TOKEN", "TG_BOT_TOKEN", "BOT_TOKEN"], g: () => digits(int(9, 10)) + ":AA" + rs(B64U, 33) });
  add({ s: "Twitter/X", f: "app bearer token AAAA…%3D…", ax: true, n: ["TWITTER_BEARER_TOKEN", "X_BEARER_TOKEN"], g: () => "A".repeat(22) + rs(AN, 20) + "%3D" + rs(AN, 50), u: "https://api.twitter.com/2/tweets/search/recent" });
  add({ s: "Twitter/X", f: "API key secret 50 alnum", pl: true, k: "secret", n: ["TWITTER_API_SECRET", "TWITTER_CONSUMER_SECRET"], g: () => rs(AN, 50) });
  add({ s: "Meta/Facebook", f: "access token EAA…", ax: true, n: ["FB_ACCESS_TOKEN", "META_ACCESS_TOKEN", "WHATSAPP_TOKEN"], g: () => "EAA" + rs(AN, int(160, 200)), q: "access_token", u: "https://graph.facebook.com/v21.0/me" });
  add({ s: "Meta/Facebook", f: "app secret 32 hex", pl: true, k: "secret", n: ["FACEBOOK_APP_SECRET", "META_APP_SECRET"], g: () => hex(32) });
  add({ s: "Spotify", f: "client secret 32 hex", pl: true, k: "secret", n: ["SPOTIFY_CLIENT_SECRET"], g: () => hex(32) });
  add({ s: "Twitch", f: "client secret 30 lowercase alnum", pl: true, k: "secret", n: ["TWITCH_CLIENT_SECRET"], g: () => rs(LAN, 30) });
  add({ s: "Dropbox", f: "short-lived token sl.<…>", ax: true, n: ["DROPBOX_ACCESS_TOKEN"], g: () => "sl." + rs(B64U, 136), u: "https://api.dropboxapi.com/2/users/get_current_account" });
  add({ s: "Pusher", f: "app secret 20 hex", pl: true, k: "secret", n: ["PUSHER_APP_SECRET", "PUSHER_SECRET"], g: () => hex(20) });

  // ── Identity / SaaS ──
  add({ s: "Okta", f: "API token 00<40>", ax: true, n: ["OKTA_API_TOKEN", "OKTA_CLIENT_TOKEN"], g: () => "00" + rs(B64U, 40), h: "Authorization: SSWS", u: "https://acme.okta.com/api/v1/users?limit=25" });
  add({ s: "Auth0", f: "client secret 64 base64url", pl: true, k: "secret", n: ["AUTH0_CLIENT_SECRET"], g: () => rs(B64U, 64) });
  add({ s: "OAuth2 (generic)", f: "client_secret 40–48 base64url", pl: true, src: "common", k: "secret", n: ["OAUTH_CLIENT_SECRET", "CLIENT_SECRET", "OIDC_CLIENT_SECRET"], g: () => rs(B64U, int(40, 48)) });
  add({ s: "HubSpot", f: "private app token pat-na1-<uuid>", n: ["HUBSPOT_ACCESS_TOKEN", "HUBSPOT_PRIVATE_APP_TOKEN"], g: () => "pat-" + pick(["na1", "eu1"]) + "-" + uuid(), u: "https://api.hubapi.com/crm/v3/objects/contacts" });
  add({ s: "Databricks", f: "dapi<32 hex>", n: ["DATABRICKS_TOKEN"], g: () => "dapi" + hex(32), u: "https://adb-1234567890123456.7.azuredatabricks.net/api/2.0/clusters/list" });
  add({ s: "Contentful", f: "CMA token CFPAT-<43>", n: ["CONTENTFUL_MANAGEMENT_TOKEN"], g: () => "CFPAT-" + rs(B64U, 43), u: "https://api.contentful.com/spaces" });
  add({ s: "Algolia", f: "admin API key 32 hex", pl: true, n: ["ALGOLIA_ADMIN_KEY", "ALGOLIA_ADMIN_API_KEY"], g: () => hex(32), h: "X-Algolia-API-Key", u: "https://ABCDEF1234.algolia.net/1/indexes" });
  add({ s: "Zendesk", f: "API token 40 alnum", pl: true, k: "secret", n: ["ZENDESK_API_TOKEN"], g: () => rs(AN, 40) });
  add({ s: "MongoDB Atlas", f: "API private key UUID", pl: true, k: "secret", n: ["MONGODB_ATLAS_PRIVATE_KEY", "ATLAS_PRIVATE_KEY"], g: uuid });
  add({ s: "Confluent Cloud", f: "API secret 64 base64", pl: true, k: "secret", n: ["CONFLUENT_CLOUD_API_SECRET", "KAFKA_API_SECRET"], g: () => rs(AN + "+/", 64) });
  conn("Cloudinary", "API secret inside cloudinary:// URL", ["CLOUDINARY_URL"], () => { const s = rs(B64U, 27); return { value: "cloudinary://" + digits(15) + ":" + s + "@" + pick(["acme-media", "dx3kq9pzl", "shop-cdn"]), secrets: [s] }; });
  add({ s: "Cloudinary", f: "API secret 27 base64url", pl: true, k: "secret", n: ["CLOUDINARY_API_SECRET"], g: () => rs(B64U, 27) });
  add({ s: "Infura", f: "API key secret 32 hex", pl: true, k: "secret", n: ["INFURA_API_SECRET", "INFURA_PROJECT_SECRET"], g: () => hex(32) });
  add({ s: "Alchemy", f: "API key 32 chars", pl: true, k: "secret", n: ["ALCHEMY_API_KEY"], g: () => rs(AN + "_-", 32) });
  add({ s: "Etherscan", f: "API key 34 upper alnum", pl: true, n: ["ETHERSCAN_API_KEY"], g: () => rs(UAN, 34), h: "", q: "apikey", u: "https://api.etherscan.io/api?module=account&action=balance" });
  add({ s: "Gitea/Forgejo", f: "access token 40 hex", pl: true, n: ["GITEA_TOKEN"], g: () => hex(40), h: "Authorization: token", u: "https://git.example.com/api/v1/user" });
  add({ s: "Internal service", f: "X-API-Key 32 alnum", pl: true, src: "common", n: ["INTERNAL_API_KEY", "SERVICE_API_KEY", "PARTNER_API_KEY"], g: () => rs(AN, 32), h: "X-API-Key", u: "https://partners.example.com/v1/orders" });
  add({ s: "HTTP Basic", f: "Authorization: Basic base64(user:pass)", pl: true, src: "std", n: ["BASIC_AUTH", "API_BASIC_AUTH"], g: () => enc64(pick(["admin", "api", "svc-reports", "jenkins"]) + ":" + anyPassword()), h: "Authorization: Basic", u: "https://reports.example.com/api/export" });
  add({ s: "Age", f: "AGE-SECRET-KEY-1<58>", k: "secret", n: ["SOPS_AGE_KEY", "AGE_SECRET_KEY"], g: () => "AGE-SECRET-" + "KEY-1" + rs(BECH.toUpperCase(), 58) });
  add({ s: "1Password", f: "service account token ops_eyJ…", ax: true, k: "secret", n: ["OP_SERVICE_ACCOUNT_TOKEN"], g: () => "ops_" + "eyJ" + rs(B64U, 600) });
  add({ s: "Tailscale", f: "auth key tskey-auth-…", ax: true, k: "secret", n: ["TS_AUTHKEY", "TAILSCALE_AUTHKEY"], g: () => "tskey-" + "auth-" + rs(AN, 12) + "CNTRL-" + rs(AN, 33), cli: ["tailscale up --authkey={v}"] });
  add({ s: "PlanetScale", f: "password pscale_pw_<43>", k: "secret", n: ["DATABASE_PASSWORD", "PLANETSCALE_PASSWORD"], g: () => "pscale_" + "pw_" + rs(B64U, 43) });
  add({ s: "PlanetScale", f: "service token pscale_tkn_<43>", k: "secret", n: ["PLANETSCALE_SERVICE_TOKEN"], g: () => "pscale_" + "tkn_" + rs(B64U, 43) });
  add({ s: "Prefect", f: "pnu_<36>", n: ["PREFECT_API_KEY"], g: () => "pnu_" + rs(AN, 36), u: "https://api.prefect.cloud/api/me/" });
  add({ s: "Clojars", f: "CLOJARS_<60 hex>", k: "secret", n: ["CLOJARS_PASSWORD", "CLOJARS_TOKEN"], g: () => "CLOJARS_" + hex(60) });
  add({ s: "Yandex Cloud", f: "API key AQVN<…>", ax: true, n: ["YC_API_KEY", "YANDEX_API_KEY"], g: () => "AQVN" + rs(B64U, 36), h: "Authorization: Api-Key", u: "https://llm.api.cloud.yandex.net/foundationModels/v1/completion" });
  add({ s: "Trello", f: "token ATTA<64 hex><8 hex>", ax: true, n: ["TRELLO_TOKEN"], g: () => "ATTA" + hex(64) + hex(8).toUpperCase(), h: "", q: "token", u: "https://api.trello.com/1/members/me/boards?fields=name" });
  add({ s: "Ngrok", f: "authtoken 2<26>_<21>", ax: true, k: "secret", n: ["NGROK_AUTHTOKEN"], g: () => "2" + rs(AN, 26) + "_" + rs(AN, 21), cli: ["ngrok config add-authtoken {v}"] });

  // ── Crypto wallets ──
  add({ s: "Ethereum", f: "private key 64 hex (0x optional)", pl: true, k: "secret", n: ["PRIVATE_KEY", "DEPLOYER_PRIVATE_KEY", "WALLET_PRIVATE_KEY"], g: () => (chance(0.5) ? "0x" : "") + hex(64) });
  add({ s: "Bitcoin BIP-32", f: "extended private key xprv…(111)", src: "std", k: "secret", n: ["HD_WALLET_XPRV", "MASTER_XPRV"], g: () => "xp" + "rv" + "9s21ZrQH143K" + rs(B58, 95) });
  add({ s: "BIP-39", f: "12-word mnemonic", pl: true, src: "std", ax: true, k: "phrase", n: ["MNEMONIC", "SEED_PHRASE", "WALLET_MNEMONIC"], g: () => Array.from({ length: 12 }, () => pick(BIP39)).join(" ") });

  // ── Application secrets ──
  add({ s: "Django", f: "SECRET_KEY 50 chars", pl: true, src: "common", k: "secret", n: ["DJANGO_SECRET_KEY", "SECRET_KEY"], g: () => rs(LO + DG + "!@*(-_=+)", 50) });
  add({ s: "Rails", f: "secret_key_base 128 hex", pl: true, src: "common", k: "secret", n: ["SECRET_KEY_BASE"], g: () => hex(128) });
  add({ s: "Rails", f: "master.key 32 hex", pl: true, src: "common", k: "secret", n: ["RAILS_MASTER_KEY"], g: () => hex(32) });
  add({ s: "NextAuth/Auth.js", f: "AUTH_SECRET base64(32 bytes)", pl: true, src: "common", k: "secret", n: ["NEXTAUTH_SECRET", "AUTH_SECRET"], g: () => b64bytes(32) });
  add({ s: "Laravel", f: "APP_KEY base64:<44>", src: "common", k: "secret", n: ["APP_KEY"], g: () => "base64:" + b64bytes(32) });
  add({ s: "JWT", f: "HMAC signing secret 64 hex", pl: true, src: "common", k: "secret", n: ["JWT_SECRET", "JWT_SIGNING_KEY", "ACCESS_TOKEN_SECRET"], g: () => hex(64) });
  add({ s: "Flask", f: "SECRET_KEY token_urlsafe(32)", pl: true, src: "common", k: "secret", n: ["FLASK_SECRET_KEY", "SECRET_KEY"], g: () => b64urlBytes(32) });
  add({ s: "Express", f: "session/cookie secret 32 alnum", pl: true, src: "common", k: "secret", n: ["SESSION_SECRET", "COOKIE_SECRET"], g: () => rs(AN, 32) });
  add({ s: "AES-256", f: "encryption key base64(32 bytes)", pl: true, src: "common", k: "secret", n: ["ENCRYPTION_KEY", "DATA_ENCRYPTION_KEY", "FIELD_ENCRYPTION_KEY"], g: () => b64bytes(32) });
  add({ s: "AES-256", f: "encryption key 64 hex", pl: true, src: "common", k: "secret", n: ["ENCRYPTION_KEY", "MASTER_KEY", "CRYPTO_KEY"], g: () => hex(64) });
  add({ s: "Fernet", f: "urlsafe base64 key, 44 chars (Airflow)", pl: true, k: "secret", n: ["FERNET_KEY", "AIRFLOW__CORE__FERNET_KEY"], g: () => b64bytes(32).replace(/\+/g, "-").replace(/\//g, "_") });
  add({ s: "Webhooks (generic)", f: "HMAC webhook secret 32–40 alnum", pl: true, src: "common", k: "secret", n: ["WEBHOOK_SECRET", "GITHUB_WEBHOOK_SECRET", "SIGNING_SECRET"], g: () => rs(AN, int(32, 40)) });
  add({ s: "Kubernetes", f: "service account token (RS256 JWT)", src: "std", n: ["K8S_TOKEN", "KUBE_TOKEN"], g: k8sJwt, u: "https://k8s.example.com:6443/api/v1/namespaces" });
  add({ s: "JWT", f: "signed access token eyJ… (HS256/HS512)", src: "std", n: ["ACCESS_TOKEN", "AUTH_TOKEN", "BEARER_TOKEN"], g: userJwt, u: "https://api.example.com/v1/profile" });
  pw("Hasura", "admin secret", ["HASURA_GRAPHQL_ADMIN_SECRET"]);

  // ── Passwords (no prefix) ──
  pw("PostgreSQL", "database password", ["POSTGRES_PASSWORD", "DB_PASSWORD", "PGPASSWORD"]);
  pw("MySQL", "root/user password", ["MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD"]);
  pw("MongoDB", "root password", ["MONGO_INITDB_ROOT_PASSWORD", "MONGODB_PASSWORD"]);
  pw("Redis", "requirepass password", ["REDIS_PASSWORD"]);
  pw("RabbitMQ", "default user password", ["RABBITMQ_DEFAULT_PASS", "RABBITMQ_PASSWORD"]);
  pw("Elasticsearch", "elastic user password", ["ELASTIC_PASSWORD", "ES_PASSWORD"]);
  pw("SMTP", "mail account password", ["SMTP_PASSWORD", "MAIL_PASSWORD", "EMAIL_HOST_PASSWORD"]);
  pw("Gmail", "app password 16 lowercase letters", ["GMAIL_APP_PASSWORD", "SMTP_PASSWORD"], () => rs(LO, 16));
  pw("Keycloak", "admin password", ["KEYCLOAK_ADMIN_PASSWORD", "KC_BOOTSTRAP_ADMIN_PASSWORD"]);
  pw("Grafana", "admin password", ["GF_SECURITY_ADMIN_PASSWORD"]);
  pw("LDAP", "bind password", ["LDAP_BIND_PASSWORD", "LDAP_ADMIN_PASSWORD"]);
  pw("Docker registry", "registry password", ["REGISTRY_PASSWORD", "CI_REGISTRY_PASSWORD"]);
  pw("MSSQL", "SA password", ["MSSQL_SA_PASSWORD", "SA_PASSWORD"]);
  pw("Ansible", "become/SSH password", ["ANSIBLE_BECOME_PASSWORD", "ANSIBLE_SSH_PASS"]);
  pw("Snowflake", "user password", ["SNOWFLAKE_PASSWORD"]);
  pw("MinIO", "root password", ["MINIO_ROOT_PASSWORD", "MINIO_SECRET_KEY"]);
  pw("Jenkins", "admin password", ["JENKINS_ADMIN_PASSWORD"]);
  pw("WordPress", "DB password", ["WORDPRESS_DB_PASSWORD"]);
  pw("Generic", "service password, word-based", ["SERVICE_PASSWORD", "ADMIN_PASSWORD"], wordPassword);

  // ── Connection strings / URLs with embedded password ──
  const u = (): string => pick(USERS);
  conn("PostgreSQL", "password in postgresql:// URL", ["DATABASE_URL", "POSTGRES_URL", "SQLALCHEMY_DATABASE_URI"], () => { const p = strongPassword(); return { value: pick(["postgresql", "postgres", "postgresql+psycopg2", "postgresql+asyncpg"]) + "://" + u() + ":" + p + "@" + pick(["db.prod.internal", "10.0.12.7", "pg-main.cluster-c8x2abcd.eu-central-1.rds.amazonaws.com", "postgres"]) + ":5432/" + pick(DBS) + pick(["", "?sslmode=require", "?schema=public"]), secrets: [p] }; });
  conn("MySQL", "password in mysql:// URL", ["DATABASE_URL", "MYSQL_URL"], () => { const p = strongPassword(); return { value: pick(["mysql", "mysql2", "mysql+pymysql"]) + "://" + u() + ":" + p + "@" + pick(["mysql.internal", "127.0.0.1", "db"]) + ":3306/" + pick(DBS), secrets: [p] }; });
  conn("MongoDB", "password in mongodb+srv:// URL", ["MONGODB_URI", "MONGO_URL"], () => { const p = strongPassword(); return { value: "mongodb+srv://" + u() + ":" + p + "@cluster0." + rs(LAN, 5) + ".mongodb.net/" + pick(DBS) + "?retryWrites=true&w=majority", secrets: [p] }; });
  conn("Redis", "password in redis:// URL", ["REDIS_URL", "CELERY_BROKER_URL"], () => { const p = strongPassword(); return { value: pick(["redis://default:" + p + "@redis-" + digits(5) + ".c" + int(1, 300) + ".eu-west-1-1.ec2.cloud.redislabs.com:" + digits(5), "rediss://:" + p + "@cache.internal:6380/0"]), secrets: [p] }; });
  conn("RabbitMQ", "password in amqp:// URL", ["AMQP_URL", "RABBITMQ_URL", "BROKER_URL"], () => { const p = strongPassword(); return { value: pick(["amqp", "amqps"]) + "://" + u() + ":" + p + "@rabbit.internal:" + pick(["5672", "5671"]) + "/" + pick(["prod", "orders", "%2F"]), secrets: [p] }; });
  conn("PostgreSQL", "password in JDBC URL", ["SPRING_DATASOURCE_URL", "JDBC_URL"], () => { const p = strongPassword(); return { value: "jdbc:postgresql://db.internal:5432/" + pick(DBS) + "?user=" + u() + "&password=" + p + "&ssl=true", secrets: [p] }; });
  conn("MySQL", "password in JDBC URL", ["SPRING_DATASOURCE_URL", "JDBC_URL"], () => { const p = strongPassword(); return { value: "jdbc:mysql://mysql.internal:3306/" + pick(DBS) + "?user=" + u() + "&password=" + p + "&useSSL=true", secrets: [p] }; });
  conn("SQL Server", "password in JDBC URL", ["JDBC_URL", "DB_URL"], () => { const p = strongPassword(); return { value: "jdbc:sqlserver://sql.internal:1433;databaseName=" + pick(DBS) + ";user=" + u() + ";password=" + p + ";encrypt=true", secrets: [p] }; });
  conn("SQL Server", "Password= in ADO.NET connection string", ["ConnectionStrings__Default", "SQL_CONNECTION_STRING"], () => { const p = strongPassword(); return { value: "Server=tcp:" + pick(["acme-sql", "orders-db"]) + ".database.windows.net,1433;Initial Catalog=" + pick(DBS) + ";User ID=" + u() + ";Password=" + p + ";Encrypt=True;TrustServerCertificate=False;", secrets: [p] }; });
  conn("SQL Server", "password in sqlserver:// URL", ["DATABASE_URL", "MSSQL_URL"], () => { const p = strongPassword(); return { value: "sqlserver://sa:" + p + "@sql.internal:1433?database=" + pick(DBS), secrets: [p] }; });
  conn("SMTP", "password in smtp:// URL", ["SMTP_URL", "MAILER_DSN", "EMAIL_URL"], () => { const p = strongPassword(); return { value: pick(["smtp", "smtps"]) + "://" + pick(["alerts", "noreply", "mailer"]) + "%40example.com:" + p + "@smtp." + pick(["mailgun.org", "sendgrid.net", "office365.com"]) + ":" + pick(["587", "465"]), secrets: [p] }; });
  conn("Git", "password in remote URL", ["GIT_REMOTE_URL", "REPO_URL"], () => { const p = strongPassword(); return { value: "https://" + u() + ":" + p + "@git." + pick(["example.com", "corp.internal"]) + "/" + pick(["platform", "web"]) + "/" + pick(["api", "infra", "site"]) + ".git", secrets: [p] }; });
  conn("FTP", "password in ftp:// URL", ["FTP_URL", "DEPLOY_FTP_URL"], () => { const p = strongPassword(); return { value: pick(["ftp", "ftps", "sftp"]) + "://" + u() + ":" + p + "@ftp.example.com/" + pick(["uploads", "www", "backups"]), secrets: [p] }; });
  conn("Elasticsearch", "password in https:// URL", ["ELASTICSEARCH_URL", "ES_URL"], () => { const p = strongPassword(); return { value: "https://elastic:" + p + "@es.internal:9200", secrets: [p] }; });
  conn("HTTP proxy", "password in proxy URL", ["HTTP_PROXY", "HTTPS_PROXY"], () => { const p = strongPassword(); return { value: "http://" + u() + ":" + p + "@proxy.corp.example:3128", secrets: [p] }; });

  // ── Config files with embedded secrets ──
  fileFmt("npm", ".npmrc _auth base64(user:pass)", true, [".npmrc", "~/.npmrc"], () => {
    const a = enc64(pick(USERS) + ":" + strongPassword()); const host = pick(["npm.acme.io", "nexus.corp.example/repository/npm-private"]);
    return { value: "registry=https://registry.npmjs.org/\n@acme:registry=https://" + host + "/\n//" + host + "/:_auth=" + a + "\nalways-auth=true\n", secrets: [a] };
  });
  fileFmt("npm", ".npmrc _password base64(password)", true, [".npmrc", "~/.npmrc"], () => {
    const a = enc64(strongPassword()); const h = "//nexus.corp.example/repository/npm-group/";
    return { value: "registry=https:" + h + "\n" + h + ":username=ci-bot\n" + h + ":_password=" + a + "\n" + h + ":email=ci@example.com\n", secrets: [a] };
  });
  fileFmt("PyPI", ".pypirc password (private index)", true, ["~/.pypirc"], () => {
    const p = strongPassword();
    return { value: "[distutils]\nindex-servers =\n    pypi\n    internal\n\n[internal]\nrepository = https://pypi.acme.internal/simple/\nusername = deploy\npassword = " + p + "\n", secrets: [p] };
  });
  fileFmt("Maven", "settings.xml <password>", true, ["~/.m2/settings.xml"], () => {
    const p = strongPassword();
    return { value: '<settings xmlns="http://maven.apache.org/SETTINGS/1.0.0">\n  <servers>\n    <server>\n      <id>nexus-releases</id>\n      <username>deployer</username>\n      <password>' + p + "</password>\n    </server>\n  </servers>\n</settings>\n", secrets: [p] };
  });
  fileFmt("Gradle", "gradle.properties repository password", true, ["~/.gradle/gradle.properties", "gradle.properties"], () => {
    const p = strongPassword();
    return { value: "org.gradle.jvmargs=-Xmx2g\norg.gradle.parallel=true\nmavenUser=ci\nmavenPassword=" + p + "\n", secrets: [p] };
  });
  fileFmt("netrc", ".netrc password", true, ["~/.netrc", "~/_netrc"], () => {
    const p = strongPassword(); const host = pick(["api.example.com", "git.corp.internal", "artifacts.acme.io"]);
    return { value: "machine " + host + "\n  login " + pick(USERS) + "\n  password " + p + "\n", secrets: [p] };
  });
  fileFmt("Docker", "config.json auths.auth base64(user:pass)", true, ["~/.docker/config.json"], () => {
    const a = enc64(pick(["ci-bot", "deploy", "gitlab-ci-token"]) + ":" + strongPassword()); const reg = pick(["registry.gitlab.com", "ghcr.io", "registry.corp.example:5000", "https://index.docker.io/v1/"]);
    return { value: JSON.stringify({ auths: { [reg]: { auth: a } }, credsStore: "" }, null, 2) + "\n", secrets: [a] };
  });
  fileFmt("PostgreSQL", ".pgpass password", true, ["~/.pgpass"], () => {
    const p = strongPassword();
    return { value: "db.prod.internal:5432:" + pick(DBS) + ":" + pick(USERS) + ":" + p + "\nlocalhost:5432:*:postgres:" + "*\n", secrets: [p] };
  });
  fileFmt("MySQL", "my.cnf [client] password", true, ["~/.my.cnf", "/etc/mysql/conf.d/client.cnf"], () => {
    const p = strongPassword();
    return { value: "[client]\nuser=root\npassword=" + p + "\nhost=127.0.0.1\n\n[mysqld]\nbind-address = 0.0.0.0\n", secrets: [p] };
  });
  fileFmt("Redis", "redis.conf requirepass", true, ["redis.conf", "/etc/redis/redis.conf"], () => {
    const p = strongPassword();
    return { value: "bind 0.0.0.0\nport 6379\nprotected-mode yes\nrequirepass " + p + "\nmaxmemory 256mb\nmaxmemory-policy allkeys-lru\n", secrets: [p] };
  });
  fileFmt("WireGuard", "PrivateKey / PresharedKey 44 base64", true, ["/etc/wireguard/wg0.conf", "wg0.conf"], () => {
    const pk = b64bytes(32); const psk = b64bytes(32);
    return { value: "[Interface]\nPrivateKey = " + pk + "\nAddress = 10.8.0." + int(2, 250) + "/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = " + b64bytes(32) + "\nPresharedKey = " + psk + "\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n", secrets: [pk, psk] };
  });
  fileFmt("Kubernetes", "kubeconfig client-key-data (base64 PEM)", false, ["~/.kube/config", "kubeconfig.yaml"], () => {
    const key = enc64(rsaPkcs1() + "\n");
    return { value: "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: " + enc64(certPem() + "\n") + "\n    server: https://k8s.example.com:6443\n  name: prod\ncontexts:\n- context:\n    cluster: prod\n    user: admin\n  name: prod\ncurrent-context: prod\nkind: Config\nusers:\n- name: admin\n  user:\n    client-certificate-data: " + enc64(certPem() + "\n") + "\n    client-key-data: " + key + "\n", secrets: [key] };
  });
  fileFmt("Kubernetes", "kubeconfig user token (service-account JWT)", false, ["~/.kube/config", "ci-kubeconfig.yaml"], () => {
    const t = k8sJwt();
    return { value: "apiVersion: v1\nkind: Config\nclusters:\n- name: staging\n  cluster:\n    server: https://10.20.0.1:6443\n    insecure-skip-tls-verify: true\nusers:\n- name: ci\n  user:\n    token: " + t + "\ncontexts:\n- name: ci@staging\n  context:\n    cluster: staging\n    user: ci\ncurrent-context: ci@staging\n", secrets: [t] };
  }, "std");
  fileFmt("Git", ".git-credentials URL password", true, ["~/.git-credentials"], () => {
    const p = strongPassword();
    return { value: "https://" + pick(USERS) + ":" + p + "@git.corp.internal\n", secrets: [p] };
  });
  fileFmt("WordPress", "wp-config.php salts (AUTH_KEY …)", true, ["wp-config.php"], () => {
    const cs = AN + "!@#%^*()-_=+[]{}|;:,.?~";
    const names = ["AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY"]; const vals = names.map(() => rs(cs, 64));
    return { value: "<?php\n" + names.map((n, i) => "define( '" + n + "', '" + vals[i] + "' );").join("\n") + "\n\n$table_prefix = 'wp_';\n", secrets: vals };
  }, "common");
  fileFmt("WordPress", "wp-config.php DB_PASSWORD", true, ["wp-config.php"], () => {
    const p = anyPassword();
    return { value: "<?php\ndefine( 'DB_NAME', 'wordpress' );\ndefine( 'DB_USER', 'wp_user' );\ndefine( 'DB_PASSWORD', '" + p + "' );\ndefine( 'DB_HOST', 'localhost' );\ndefine( 'DB_CHARSET', 'utf8mb4' );\n", secrets: [p] };
  }, "common");
  fileFmt("Postfix", "sasl_passwd with Gmail app password", true, ["/etc/postfix/sasl_passwd"], () => {
    const p = rs(LO, 16);
    return { value: "[smtp.gmail.com]:587 " + pick(["alerts", "noreply", "monitoring"]) + "@example.com:" + p + "\n", secrets: [p] };
  });
  fileFmt("Terraform", "terraform.tfstate plaintext DB password", true, ["terraform.tfstate"], () => {
    const p = strongPassword();
    return { value: JSON.stringify({ version: 4, terraform_version: "1.9.8", serial: int(3, 90), resources: [{ mode: "managed", type: "aws_db_instance", name: "main", provider: 'provider["registry.terraform.io/hashicorp/aws"]', instances: [{ attributes: { identifier: "orders-prod", engine: "postgres", username: "app", password: p, port: 5432 } }] }] }, null, 2) + "\n", secrets: [p] };
  }, "common");
  fileFmt("systemd", "unit Environment= with password", true, ["/etc/systemd/system/app.service"], () => {
    const p = strongPassword();
    return { value: "[Unit]\nDescription=Orders API\nAfter=network.target\n\n[Service]\nUser=app\nEnvironment=\"NODE_ENV=production\"\nEnvironment=\"DB_PASSWORD=" + p + "\"\nExecStart=/usr/bin/node /opt/app/server.js\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\n", secrets: [p] };
  }, "common");
  fileFmt("FileZilla", "sitemanager.xml base64 password", true, ["sitemanager.xml"], () => {
    const p = enc64(strongPassword());
    return { value: '<?xml version="1.0" encoding="UTF-8"?>\n<FileZilla3>\n  <Servers>\n    <Server>\n      <Host>ftp.example.com</Host>\n      <Port>21</Port>\n      <Protocol>0</Protocol>\n      <User>deploy</User>\n      <Pass encoding="base64">' + p + "</Pass>\n      <Name>prod</Name>\n    </Server>\n  </Servers>\n</FileZilla3>\n", secrets: [p] };
  }, "ui", true);
  fileFmt("Postman", "environment JSON secret value", true, ["postman/prod.postman_environment.json"], () => {
    const t = rs(AN, 40);
    return { value: JSON.stringify({ id: uuid(), name: "prod", values: [{ key: "baseUrl", value: "https://api.example.com", type: "default", enabled: true }, { key: "apiKey", value: t, type: "secret", enabled: true }], _postman_variable_scope: "environment" }, null, 2) + "\n", secrets: [t] };
  }, "ui");
  fileFmt("VS Code", "settings.json sqltools connection password", true, [".vscode/settings.json"], () => {
    const p = strongPassword();
    return { value: JSON.stringify({ "editor.formatOnSave": true, "sqltools.connections": [{ name: "prod-ro", driver: "PostgreSQL", server: "db.prod.internal", port: 5432, database: pick(DBS), username: "readonly", password: p }] }, null, 2) + "\n", secrets: [p] };
  }, "ui");
  fileFmt("Ansible", "inventory ansible_password", true, ["inventory/hosts.ini", "hosts"], () => {
    const p = strongPassword();
    return { value: "[web]\nweb1 ansible_host=10.0.4.21 ansible_user=deploy ansible_password=" + p + "\nweb2 ansible_host=10.0.4.22 ansible_user=deploy\n\n[web:vars]\nansible_python_interpreter=/usr/bin/python3\n", secrets: [p] };
  });
  fileFmt("Helm", "values.yaml postgresql auth.password", true, ["charts/app/values.yaml", "values-prod.yaml"], () => {
    const p = strongPassword();
    return { value: "replicaCount: 2\nimage:\n  repository: ghcr.io/acme/api\n  tag: \"1.8.2\"\npostgresql:\n  enabled: true\n  auth:\n    username: app\n    password: \"" + p + "\"\n    database: " + pick(DBS) + "\n", secrets: [p] };
  });
  fileFmt("Spring", "application.yml datasource password", true, ["src/main/resources/application.yml", "application-prod.yml"], () => {
    const p = strongPassword();
    return { value: "spring:\n  datasource:\n    url: jdbc:postgresql://db.internal:5432/" + pick(DBS) + "\n    username: app\n    password: " + p + "\n  jpa:\n    hibernate:\n      ddl-auto: validate\n", secrets: [p] };
  });

  // ── Private keys (multi-line) ──
  const sshFiles = ["~/.ssh/id_rsa", "~/.ssh/deploy_key", "keys/github-actions"];
  const tlsFiles = ["certs/server.key", "nginx/ssl/privkey.pem", "deploy/key.pem"];
  pemFmt("RSA", "PKCS#1 RSA private key", sshFiles.concat(tlsFiles), rsaPkcs1);
  pemFmt("RSA", "PKCS#1 encrypted (Proc-Type: 4,ENCRYPTED)", tlsFiles, () => pemBlock("RSA " + PK, wrap(b64body("", 1600, 0), 64), "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC," + hex(32).toUpperCase() + "\n\n"));
  pemFmt("EC", "SEC1 P-256 private key (optionally after EC PARAMETERS)", tlsFiles, () => {
    const key = pemBlock("EC " + PK, wrap(b64body("MHcCAQEEI", 164, 0), 64));
    if (chance(0.4)) return { value: pemBlock("EC PARAMETERS", "BggqhkjOPQMBBw==") + "\n" + key, secrets: [key] };
    return key;
  });
  pemFmt("OpenSSH", "ed25519 openssh-key-v1", ["~/.ssh/id_ed25519", "keys/deploy_ed25519"], () => pemBlock("OPENSSH " + PK, wrap(b64body("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW", 400, 0), 70)));
  pemFmt("OpenSSH", "RSA openssh-key-v1", ["~/.ssh/id_rsa", "keys/bastion"], () => pemBlock("OPENSSH " + PK, wrap(b64body("b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn", 2600, 0), 70)));
  pemFmt("PKCS#8", "RSA private key (BEGIN PRIVATE KEY)", tlsFiles, rsaPkcs8);
  pemFmt("PKCS#8", "Ed25519 private key (single line body)", tlsFiles, () => pemBlock(PK, b64body("MC4CAQAwBQYDK2VwBCIEI", 64, 0)));
  pemFmt("PKCS#8", "encrypted private key", tlsFiles, () => pemBlock("ENCRYPTED " + PK, wrap(b64body("MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQI", 1772, 0), 64)), true);
  pemFmt("DSA", "DSA private key", sshFiles, () => pemBlock("DSA " + PK, wrap(b64body("MIIBuwIBAAKBgQ", 596, 0), 64)), true);
  pemFmt("PGP", "PGP private key block", ["private.asc", "keys/release-signing.asc"], () => pemBlock("PGP " + PK + " BLOCK", "\n" + wrap(b64body("lQWGBG", 2600, 0), 64) + "\n=" + rs(B64C, 4)), true);
  pemFmt("OpenVPN", "static key V1 (2048-bit hex)", ["ta.key", "/etc/openvpn/static.key"], () => {
    const lines: string[] = []; for (let i = 0; i < 16; i++) lines.push(hex(32));
    const block = pemBlock("OpenVPN Static key V1", lines.join("\n"));
    return { value: "#\n# 2048 bit OpenVPN static key\n#\n" + block, secrets: [block] };
  });
  pemFmt("PuTTY", "PPK v3 ed25519 (whole file)", ["keys/deploy.ppk", "C:/Users/dev/.ssh/server.ppk"], () =>
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: eddsa-key-2026" + digits(4) + "\nPublic-Lines: 2\nAAAAC3NzaC1lZDI1NTE5AAAAI" + rs(B64C, 39) + "\n" + rs(B64C, 4) + "\nPrivate-Lines: 1\nAAAAI" + rs(B64C, 43) + "\nPrivate-MAC: " + hex(64), true);
}

// ───────────────────────── contexts ─────────────────────────
interface Out { text: string; secrets: string[] }
type CtxFn = (f: Fmt, g: Gen, N: string) => Out | null;

function envLine(N: string, v: string): string {
  if (/[\s#]/.test(v)) return N + '="' + v + '"';
  if (v.includes("$")) return N + "='" + v + "'";
  const st = int(0, 3);
  return st === 0 ? N + '="' + v + '"' : st === 1 ? N + "='" + v + "'" : N + "=" + v;
}
function envFile(N: string, v: string): string {
  const lines = shuffle(ENV_FILL.slice()).slice(0, int(2, 5));
  lines.splice(int(0, lines.length), 0, envLine(N, v));
  return lines.join("\n") + "\n";
}
function yq(v: string): string { return /^[A-Za-z0-9][A-Za-z0-9._\/+=-]*$/.test(v) && chance(0.5) ? v : '"' + v + '"'; }
function shq(v: string): string { return /[$!`\s]/.test(v) ? "'" + v + "'" : pick(['"' + v + '"', "'" + v + "'", v]); }
function rootPath(path: string): string {
  if (path.startsWith("~/")) return pick(["/home/dev/", "/Users/marina/", "/root/"]) + path.slice(2);
  if (/^[A-Z]:\//.test(path) || path.startsWith("/")) return path;
  return pick(ROOTS) + "/" + path;
}
function same(g: Gen): string[] { return g.secrets; }
function fill(tpl: string, v: string): string { return tpl.replace("{uuid}", uuid()).replace("{uuid2}", uuid()).split("{v}").join(v); }

function toolWrite(path: string, content: string, secrets: string[]): Out {
  const full = rootPath(path);
  const multi = secrets.some((s) => s.includes("\n"));
  const style = multi ? pick([0, 2, 3]) : int(0, 3);
  if (style === 0) {
    const obj = { type: "tool_use", id: "toolu_01" + rs(AN, 22), name: "Write", input: { file_path: full, content } };
    return { text: chance(0.5) ? JSON.stringify(obj) : JSON.stringify(obj, null, 2), secrets: secrets.map(jsonEsc) };
  }
  if (style === 1) {
    const patch = "*** Begin Patch\n*** Add File: " + path + "\n" + content.replace(/\n$/, "").split("\n").map((l) => "+" + l).join("\n") + "\n*** End Patch\n";
    const obj = { type: "function_call", name: "apply_patch", call_id: "call_" + rs(AN, 24), arguments: JSON.stringify({ input: patch }) };
    return { text: JSON.stringify(obj), secrets: secrets.map((s) => jsonEsc(jsonEsc(s))) };
  }
  if (style === 2) {
    const obj = { name: "edit_file", arguments: { target_file: path, instructions: pick(["Create the config file", "Add credentials for the local run", "Set up the environment"]), code_edit: content } };
    return { text: JSON.stringify(obj, null, 2), secrets: secrets.map(jsonEsc) };
  }
  const body = content.replace(/\n$/, "");
  return { text: "● Write(" + path + ")\n  ⎿  Wrote " + body.split("\n").length + " lines to " + path + "\n" + FENCE + "\n" + body + "\n" + FENCE, secrets };
}
function toolRead(path: string, content: string, secrets: string[]): Out | null {
  if (secrets.some((s) => s.includes("\n"))) return null;
  const lines = content.replace(/\n$/, "").split("\n");
  if (chance(0.6)) {
    const body = lines.map((l, i) => String(i + 1).padStart(6, " ") + "\t" + l).join("\n");
    return { text: JSON.stringify({ type: "tool_result", tool_use_id: "toolu_01" + rs(AN, 22), content: body }), secrets: secrets.map(jsonEsc) };
  }
  const out = JSON.stringify({ output: content, metadata: { exit_code: 0, duration_seconds: Math.round(R() * 50) / 100 } });
  return { text: JSON.stringify({ type: "function_call_output", call_id: "call_" + rs(AN, 24), output: out }), secrets: secrets.map((s) => jsonEsc(jsonEsc(s))) };
}
function header(f: Fmt, v: string): [string, string] | null {
  const h = f.hdr;
  if (!h) return null;
  const i = h.indexOf(":");
  if (i < 0) return [h, v];
  const pre = h.slice(i + 1).trim();
  return [h.slice(0, i).trim(), pre.endsWith("=") ? pre + v : pre + " " + v];
}
function apiUrl(f: Fmt): string { return f.url; }
function svcId(f: Fmt): string { return slug(f.service).replace(/-/g, "_"); }
function lang(file: string): string {
  const m = file.match(/\.(\w+)$/); const e = m ? m[1] : "";
  return ({ json: "json", yml: "yaml", yaml: "yaml", xml: "xml", php: "php", ini: "ini", conf: "ini", properties: "properties", tfstate: "json", service: "ini" } as Record<string, string>)[e] ?? "";
}

const CTX: Record<string, CtxFn> = {
  // agent tool calls / results
  tool_write_env: (f, g, N) => toolWrite(pick([".env", ".env.local", ".env.production", "deploy/.env.staging", "backend/.env"]), envFile(N, g.value), same(g)),
  tool_read_env: (f, g, N) => toolRead(pick([".env", ".env.local", "config/.env.production"]), envFile(N, g.value), same(g)),
  // terminal output
  term_cat_env: (f, g, N) => ({ text: pick(PROMPTS) + pick(["cat ", "less ", "bat --plain "]) + pick([".env", ".env.local", ".env.production", "config/app.env"]) + "\n" + envFile(N, g.value), secrets: same(g) }),
  term_env_grep: (f, g, N) => {
    const v = g.value; const part = N.split("_").slice(-1)[0];
    const t = int(0, 2);
    if (t === 0) return { text: "$ env | grep -i " + part.toLowerCase() + "\n" + N + "=" + v + "\n" + pick(["KEYMAP=us", "GPG_AGENT_INFO=/run/user/1000/gnupg/S.gpg-agent:0:1", "HISTCONTROL=ignoredups"]) + "\n", secrets: same(g) };
    if (t === 1) return { text: "$ printenv " + N + "\n" + v + "\n", secrets: same(g) };
    return { text: "PS C:\\Users\\dev> Get-ChildItem Env:" + N + "\n\nName                           Value\n----                           -----\n" + N.padEnd(31, " ") + v + "\n", secrets: same(g) };
  },
  shell_export: (f, g, N) => {
    const q = shq(g.value);
    const t = int(0, 2);
    if (t === 0) return { text: "# " + pick(["~/.bashrc", "~/.zshrc", "~/.profile"]) + "\nexport PATH=\"$HOME/.local/bin:$PATH\"\nexport " + N + "=" + q + "\nalias k=kubectl\n", secrets: same(g) };
    if (t === 1) return { text: "#!/usr/bin/env bash\nset -euo pipefail\nexport " + N + "=" + q + "\nnpm run " + pick(["deploy", "migrate", "start"]) + "\n", secrets: same(g) };
    return { text: "$ export " + N + "=" + q + " && " + pick(["npm run dev", "python manage.py runserver", "go run ./cmd/api"]), secrets: same(g) };
  },
  win_cmd: (f, g, N) => {
    const v = g.value; const t = int(0, 2);
    if (t === 0) return { text: "C:\\Users\\dev\\src> set " + (/\s/.test(v) ? '"' + N + "=" + v + '"' : N + "=" + v) + "\nC:\\Users\\dev\\src> npm start", secrets: same(g) };
    if (t === 1) return { text: "C:\\> setx " + N + ' "' + v + '"\n\nSUCCESS: Specified value was saved.', secrets: same(g) };
    return { text: "@echo off\nREM run-local.bat\nset " + N + "=" + v + "\nset PORT=8080\ncall npm run start", secrets: same(g) };
  },
  powershell_env: (f, g, N) => {
    const v = g.value; const q = v.includes("$") ? "'" + v + "'" : pick(['"' + v + '"', "'" + v + "'"]);
    return { text: pick(["PS C:\\src\\api> $env:" + N + " = " + q + "\nPS C:\\src\\api> dotnet run", "[System.Environment]::SetEnvironmentVariable('" + N + "', " + q + ", 'User')", "# profile.ps1\n$env:" + N + " = " + q + "\nSet-Location C:\\src"]), secrets: same(g) };
  },
  // YAML family
  yaml_app: (f, g, N) => ({ text: "# config/settings.yaml\n" + svcId(f) + ":\n  base_url: " + apiUrl(f) + "\n  " + snake(N) + ": " + yq(g.value) + "\n  timeout_seconds: " + int(5, 60) + "\n", secrets: same(g) }),
  yaml_compose: (f, g, N) => {
    const head = "services:\n  " + pick(["api", "worker", "app", "backend"]) + ":\n    image: " + pick(["node:20-alpine", "python:3.12-slim", "ghcr.io/acme/api:1.8.2"]) + "\n    environment:\n";
    if (chance(0.5) && !/\s/.test(g.value)) return { text: head + "      - " + N + "=" + g.value + "\n      - PORT=8080\n    ports:\n      - \"8080:8080\"\n", secrets: same(g) };
    return { text: head + "      " + N + ": " + yq(g.value) + "\n      LOG_LEVEL: info\n", secrets: same(g) };
  },
  yaml_gha: (f, g, N) => ({ text: "name: Deploy\non:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: ubuntu-latest\n    env:\n      " + N + ": " + yq(g.value) + "\n      NODE_VERSION: 20\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci && npm run deploy\n", secrets: same(g) }),
  yaml_k8s_env: (f, g, N) => {
    if (chance(0.5)) return { text: "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          image: ghcr.io/acme/api:1.8.2\n          env:\n            - name: " + N + "\n              value: " + yq(g.value) + "\n", secrets: same(g) };
    return { text: "# values.yaml (helm)\nreplicaCount: 2\nsecrets:\n  " + camel(N) + ": " + yq(g.value) + "\nservice:\n  port: 80\n", secrets: same(g) };
  },
  yaml_ansible: (f, g, N) => ({ text: "---\n# group_vars/production/vars.yml\napp_user: deploy\n" + snake(N) + ": " + yq(g.value) + "\napp_port: 8080\n", secrets: same(g) }),
  yaml_spring: (f, g, N) => ({ text: "spring:\n  application:\n    name: " + pick(["billing-service", "orders", "gateway"]) + "\n" + slug(f.service) + ":\n  " + kebab(N) + ": " + yq(g.value) + "\n  connect-timeout: 5s\n", secrets: same(g) }),
  // other config syntaxes
  json_config: (f, g, N) => {
    const v = g.value; const t = int(0, 2);
    let obj: object;
    if (t === 0) obj = { Logging: { LogLevel: { Default: "Information" } }, [pascal(svcId(f))]: { [pascal(N)]: v, TimeoutSeconds: 30 }, AllowedHosts: "*" };
    else if (t === 1) obj = { [camel(N)]: v, region: pick(REGIONS), retries: 3 };
    else obj = { mcpServers: { [slug(f.service)]: { command: "npx", args: ["-y", "@acme/" + slug(f.service) + "-mcp"], env: { [N]: v } } } };
    return { text: JSON.stringify(obj, null, 2), secrets: g.secrets.map(jsonEsc) };
  },
  toml_config: (f, g, N) => {
    const v = g.value;
    if (chance(0.5)) return { text: "[" + svcId(f) + "]\n" + snake(N) + ' = "' + v + '"\ntimeout = 30\n', secrets: same(g) };
    return { text: "[mcp_servers." + svcId(f) + ']\ncommand = "npx"\nargs = ["-y", "' + slug(f.service) + '-mcp"]\nenv = { "' + N + '" = "' + v + '" }\n', secrets: same(g) };
  },
  ini_config: (f, g, N) => ({ text: "[" + svcId(f) + "]\n" + snake(N) + " = " + g.value + "\nretries = 3\nverify_ssl = true\n", secrets: same(g) }),
  xml_appsettings: (f, g, N) => {
    if (/[&<"]/.test(g.value)) return null;
    return { text: '<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <appSettings>\n    <add key="Environment" value="Production" />\n    <add key="' + pascal(N) + '" value="' + g.value + '" />\n  </appSettings>\n</configuration>\n', secrets: same(g) };
  },
  properties: (f, g, N) => (chance(0.5)
    ? { text: "server.port=8080\n" + slug(f.service).replace(/-/g, ".") + "." + kebab(N) + "=" + g.value + "\nlogging.level.root=INFO\n", secrets: same(g) }
    : { text: "# gradle.properties\norg.gradle.jvmargs=-Xmx2g\n" + camel(N) + "=" + g.value + "\n", secrets: same(g) }),
  hcl_tfvars: (f, g, N) => {
    const v = g.value; const key = /PASS/.test(N) ? "password" : pick(["token", "api_key", "api_token"]);
    return { text: pick(["# terraform.tfvars\nregion      = \"" + pick(REGIONS) + "\"\nenvironment = \"prod\"\n" + snake(N) + " = \"" + v + "\"\n", "provider \"" + slug(f.service).split("-")[0] + "\" {\n  " + key + " = \"" + v + "\"\n}\n", "module \"app\" {\n  source = \"./modules/app\"\n  " + snake(N) + " = \"" + v + "\"\n}\n"]), secrets: same(g) };
  },
  // code
  code_python: (f, g, N) => {
    const v = g.value;
    return { text: pick(["import os\nimport httpx\n\n" + N + ' = "' + v + '"\n\nclient = httpx.Client(timeout=' + int(5, 60) + ")\n", "# settings.py\nDEBUG = False\nALLOWED_HOSTS = [\"api.example.com\"]\n" + N + " = '" + v + "'\n", 'os.environ["' + N + '"] = "' + v + '"  # TODO: move to secret manager\n', "def make_client():\n    return Client(\n        " + (/PASS/.test(N) ? "password" : "api_key") + '="' + v + '",\n        timeout=30,\n    )\n']), secrets: same(g) };
  },
  code_js: (f, g, N) => {
    const v = g.value;
    return { text: pick(["const " + camel(N) + ' = "' + v + '";\n', "export default {\n  " + camel(N) + ": '" + v + "',\n  region: \"" + pick(REGIONS) + "\",\n};\n", "process.env." + N + ' ??= "' + v + '";\n', "const client = new Client({\n  " + pick(["apiKey", "token", "auth"]) + ': "' + v + '",\n  maxRetries: 2,\n});\n']), secrets: same(g) };
  },
  code_go: (f, g, N) => ({ text: pick(["\t" + camel(N) + ' := "' + g.value + '"\n', "const " + pascal(N) + ' = "' + g.value + '"\n', "cfg := Config{\n\t" + pascal(N) + ': "' + g.value + '",\n\tTimeout: 30 * time.Second,\n}\n']), secrets: same(g) }),
  code_java: (f, g, N) => ({ text: pick(["public final class Secrets {\n    private static final String " + N + ' = "' + g.value + '";\n}\n', 'props.put("' + dotted(N) + '", "' + g.value + '");\n']), secrets: same(g) }),
  code_csharp: (f, g, N) => ({ text: pick(["private const string " + pascal(N) + ' = "' + g.value + '";\n', "var " + camel(N) + ' = "' + g.value + '";\n', 'Environment.SetEnvironmentVariable("' + N + '", "' + g.value + '");\n']), secrets: same(g) }),
  code_ruby: (f, g, N) => ({ text: pick([N + " = '" + g.value + "'.freeze\n", "Rails.application.configure do\n  config." + snake(N) + " = '" + g.value + "'\nend\n"]), secrets: same(g) }),
  code_php: (f, g, N) => ({ text: pick(["<?php\n\nreturn [\n    '" + snake(N) + "' => '" + g.value + "',\n    'timeout' => 30,\n];\n", "define('" + N + "', '" + g.value + "');\n", "$" + camel(N) + " = '" + g.value + "';\n"]), secrets: same(g) }),
  // HTTP
  http_curl: (f, g) => {
    const hp = header(f, g.value); if (!hp) return null;
    const q = hp[1].includes("'") ? '"' : pick(['"', "'"]);
    return { text: "$ curl -sS " + pick(["", "-X POST "]) + apiUrl(f) + " \\\n  -H " + q + hp[0] + ": " + hp[1] + q + " \\\n  -H 'Content-Type: application/json'", secrets: same(g) };
  },
  http_wget: (f, g) => { const hp = header(f, g.value); if (!hp) return null; return { text: 'wget --header="' + hp[0] + ": " + hp[1] + '" -O out.json "' + apiUrl(f) + '"', secrets: same(g) }; },
  http_httpie: (f, g) => { const hp = header(f, g.value); if (!hp) return null; return { text: "$ http GET " + apiUrl(f) + " " + hp[0] + ":'" + hp[1] + "'", secrets: same(g) }; },
  http_requests: (f, g) => {
    const hp = header(f, g.value); if (!hp) return null;
    return { text: "import requests\n\nresp = requests.get(\n    \"" + apiUrl(f) + "\",\n    headers={\"" + hp[0] + "\": \"" + hp[1] + "\"},\n    timeout=30,\n)\nresp.raise_for_status()\n", secrets: same(g) };
  },
  http_fetch: (f, g) => {
    const hp = header(f, g.value); if (!hp) return null;
    return { text: "const res = await fetch(\"" + apiUrl(f) + "\", {\n  method: \"" + pick(["GET", "POST"]) + "\",\n  headers: {\n    \"" + hp[0] + "\": \"" + hp[1] + "\",\n    \"Content-Type\": \"application/json\",\n  },\n});\n", secrets: same(g) };
  },
  url_query: (f, g) => {
    if (!f.urlSafe) return null;
    const p = f.q || pick(["api_key", "token", "access_token", "key", "apikey"]);
    const url = apiUrl(f) + (apiUrl(f).includes("?") ? "&" : "?") + p + "=" + g.value + pick(["", "&limit=20", "&format=json"]);
    const t = int(0, 2);
    if (t === 0) return { text: "10.0.3." + int(2, 250) + ' - - [17/Nov/2026:09:' + int(10, 59) + ':' + int(10, 59) + ' +0000] "GET ' + url.replace(/^https?:\/\/[^/]+/, "") + ' HTTP/1.1" ' + pick(["200", "401", "403"]) + " " + int(90, 9000) + ' "-" "python-requests/2.32.3"', secrets: same(g) };
    if (t === 1) return { text: '$ curl -s "' + url + '" | jq .', secrets: same(g) };
    return { text: "Открываю в браузере " + url + " — и получаю пустой ответ. Это нормально?", secrets: same(g) };
  },
  // conversational
  md_question_ru: (f, g, N) => {
    const v = g.value; const s = f.service;
    return { text: pick(["Вот мой ключ " + s + ": `" + v + "`\nПочему запрос возвращает 401 Unauthorized? Делаю всё по документации.", "Помоги разобраться. В .env прописал\n" + FENCE + "\n" + N + "=" + v + "\n" + FENCE + "\nа сервис падает с «invalid credentials». Что не так?", "не работает авторизация в " + s + ", значение " + v + ", ошибка 403. что делать??", "## Проблема\nПосле деплоя приложение не видит `" + N + "`.\n\nЛокально всё ок, значение: **" + v + "**\n\nКак прокинуть его в контейнер?"]), secrets: same(g) };
  },
  md_question_en: (f, g, N) => {
    const v = g.value; const s = f.service;
    return { text: pick(["Here's my " + s + " key: `" + v + "` — why do I keep getting 401?", "I set this in my .env:\n" + FENCE + "\n" + N + "=" + v + "\n" + FENCE + "\nbut the client still says the credentials are invalid. What am I missing?", "quick q: is `" + v + "` the right format for " + N + "? the SDK rejects it", "### Bug\n`" + N + "` is ignored in production.\n\nValue I use: " + v + "\n\nSteps to reproduce: run `docker compose up` and call /health."]), secrets: same(g) };
  },
  inline_ru: (f, g) => ({ text: pick(["Ок, поставь в прод " + g.value + " как ключ " + f.service + ", старый я отозвал.", "кстати для стейджа используй " + g.value + " — потом поменяем", "Задача: обновить секрет на " + g.value + " во всех окружениях и перезапустить воркеры."]), secrets: same(g) }),
  inline_en: (f, g) => ({ text: pick(["Use " + g.value + " for now — I'll rotate it after the demo.", "the new " + f.service + " credential is " + g.value + ", please update the CI variables", "Replace the old value with " + g.value + " and redeploy."]), secrets: same(g) }),
  error_log: (f, g, N) => {
    const v = g.value;
    if (f.kind === "conn") {
      return { text: pick([
        "sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) could not connect to server: Connection timed out\n[SQL: SELECT 1]\nengine url: " + v + "\n(Background on this error at: https://sqlalche.me/e/20/e3q8)",
        "MongoServerSelectionError: connect ECONNREFUSED 10.0.0.12:27017\n    at Timeout._onTimeout (/app/node_modules/mongodb/lib/sdam/topology.js:278:38)\n    at listOnTimeout (node:internal/timers:573:17) {\n  uri: '" + v + "'\n}",
        "org.springframework.beans.factory.BeanCreationException: Error creating bean with name 'dataSource'\nCaused by: java.lang.IllegalStateException: cannot open connection to " + v + "\n\tat com.zaxxer.hikari.pool.HikariPool.checkFailFast(HikariPool.java:576)\n\tat com.zaxxer.hikari.HikariDataSource.<init>(HikariDataSource.java:81)",
      ]), secrets: same(g) };
    }
    const hp = header(f, v);
    if (hp && chance(0.7)) {
      if (chance(0.5)) return { text: "Traceback (most recent call last):\n  File \"/app/" + pick(["client", "sync", "worker"]) + ".py\", line " + int(20, 300) + ", in " + pick(["fetch_page", "run", "call_api"]) + "\n    resp.raise_for_status()\n  File \"/usr/local/lib/python3.12/site-packages/requests/models.py\", line 1024, in raise_for_status\n    raise HTTPError(http_error_msg, response=self)\nrequests.exceptions.HTTPError: 401 Client Error: Unauthorized for url: " + apiUrl(f) + "\nDEBUG request headers: {'User-Agent': 'python-requests/2.32.3', '" + hp[0] + "': '" + hp[1] + "', 'Accept': '*/*'}", secrets: same(g) };
      return { text: "AxiosError: Request failed with status code " + pick(["401", "403"]) + "\n    at settle (/app/node_modules/axios/dist/node/axios.cjs:2019:12)\n    at IncomingMessage.handleStreamEnd (/app/node_modules/axios/dist/node/axios.cjs:3135:11) {\n  code: 'ERR_BAD_REQUEST',\n  config: {\n    url: '" + apiUrl(f) + "',\n    method: 'post',\n    headers: Object [AxiosHeaders] {\n      Accept: 'application/json, text/plain, */*',\n      '" + hp[0] + "': '" + hp[1] + "'\n    }\n  }\n}", secrets: same(g) };
    }
    return { text: pick([
      "pydantic_core._pydantic_core.ValidationError: 1 validation error for Settings\n" + snake(N) + "\n  Value error, unexpected format [type=value_error, input_value='" + v + "', input_type=str]\n    For further information visit https://errors.pydantic.dev/2.9/v/value_error",
      "Exception in thread \"main\" java.lang.IllegalStateException: invalid credentials (" + camel(N) + "=" + v + ")\n\tat com.acme.config.ClientFactory.create(ClientFactory.java:" + int(20, 200) + ")\n\tat com.acme.Main.main(Main.java:" + int(10, 90) + ")",
      "panic: " + snake(N) + ": authentication failed for \"" + v + "\"\n\ngoroutine 1 [running]:\nmain.mustClient(...)\n\t/app/cmd/server/main.go:" + int(20, 200) + " +0x1a5\nmain.main()\n\t/app/cmd/server/main.go:" + int(10, 90) + " +0x3c\nexit status 2",
    ]), secrets: same(g) };
  },
  // VCS / containers
  git_diff: (f, g, N) => {
    const v = g.value;
    if (chance(0.5)) {
      const p = pick([".env.production", "config/.env", "deploy/staging.env"]);
      return { text: "diff --git a/" + p + " b/" + p + "\nindex " + hex(7) + ".." + hex(7) + " 100644\n--- a/" + p + "\n+++ b/" + p + "\n@@ -1,3 +1,4 @@\n NODE_ENV=production\n+" + envLine(N, v) + "\n PORT=8080\n LOG_LEVEL=info\n", secrets: same(g) };
    }
    const p = pick(["src/config.ts", "lib/client.js"]);
    return { text: "diff --git a/" + p + " b/" + p + "\nindex " + hex(7) + ".." + hex(7) + " 100644\n--- a/" + p + "\n+++ b/" + p + "\n@@ -4,7 +4,7 @@ export const config = {\n   region: \"eu-west-1\",\n-  " + camel(N) + ": process.env." + N + ",\n+  " + camel(N) + ": \"" + v + "\",\n   retries: 3,\n };\n", secrets: same(g) };
  },
  docker_inspect: (f, g, N) => {
    const env = ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", N + "=" + g.value, "NODE_VERSION=20.11.1", "YARN_VERSION=1.22.19"];
    if (chance(0.5)) return { text: "$ docker inspect " + pick(["api", "worker-1", "app_web_1"]) + " --format '{{json .Config.Env}}'\n" + JSON.stringify(env), secrets: g.secrets.map(jsonEsc) };
    return { text: "$ docker inspect api\n[\n    {\n        \"Id\": \"" + hex(64) + "\",\n        \"Config\": {\n            \"Hostname\": \"" + hex(12) + "\",\n            \"Env\": " + JSON.stringify(env, null, 4).split("\n").join("\n            ") + "\n        }\n    }\n]", secrets: g.secrets.map(jsonEsc) };
  },
  k8s_secret: (f, g, N) => {
    if (g.secrets.length !== 1 || g.secrets[0] !== g.value) return null;
    const b = enc64(g.value); const key = kebab(N); const name = slug(f.service) + "-credentials";
    const t = int(0, 2);
    if (t === 0) return { text: "$ kubectl get secret " + name + " -n prod -o yaml\napiVersion: v1\ndata:\n  " + key + ": " + b + "\nkind: Secret\nmetadata:\n  creationTimestamp: \"2026-10-02T11:20:33Z\"\n  name: " + name + "\n  namespace: prod\n  resourceVersion: \"" + digits(8) + "\"\n  uid: " + uuid() + "\ntype: Opaque\n", secrets: [b] };
    if (t === 1) return { text: "# k8s/secret.yaml\napiVersion: v1\nkind: Secret\nmetadata:\n  name: " + name + "\ntype: Opaque\ndata:\n  " + key + ": " + b + "\n", secrets: [b] };
    return { text: "$ kubectl get secret " + name + " -o jsonpath='{.data." + key + "}'\n" + b + "\n$ kubectl get secret " + name + " -o jsonpath='{.data." + key + "}' | base64 -d\n" + g.value + "\n", secrets: [b, g.value] };
  },
  dockerfile_env: (f, g, N) => {
    const v = /\s/.test(g.value) ? '"' + g.value + '"' : g.value;
    return { text: "FROM " + pick(["node:20-alpine", "python:3.12-slim", "eclipse-temurin:21-jre"]) + "\nWORKDIR /app\n" + pick(["ENV ", "ARG "]) + N + "=" + v + "\nCOPY . .\nRUN " + pick(["npm ci --omit=dev", "pip install -r requirements.txt", "true"]) + "\nCMD [\"" + pick(["node", "python", "java"]) + "\", \"" + pick(["server.js", "app.py", "-jar"]) + "\"]\n", secrets: same(g) };
  },
  cli_flag: (f, g) => {
    const v = g.value; let tpls: string[] = f.cli;
    if (!tpls.length) {
      if (f.kind === "password") tpls = ["mysql -h db.internal -u root -p{v} " + pick(DBS), "docker login registry.example.com -u ci-bot -p {v}", "redis-cli -h cache.internal -a {v} ping", "sshpass -p '{v}' ssh deploy@10.0.4.21", "mongosh \"mongodb://db.internal:27017\" --username admin --password {v}", "java -jar app.jar --spring.datasource.password={v}"];
      else tpls = [slug(f.service) + "-cli login --token {v}", "./scripts/sync.sh --api-key={v} --dry-run", "python tools/export.py --token \"{v}\" --since 2026-11-01", "terraform apply -var \"" + pick(["api_token", "secret"]) + "={v}\""];
    }
    return { text: pick(PROMPTS) + fill(pick(tpls), v), secrets: same(g) };
  },
  curl_u: (f, g) => ({ text: "$ curl -u " + pick(USERS) + ":" + g.value + " https://" + pick(["jenkins.internal/api/json", "es.internal:9200/_cluster/health", "registry.corp.example/v2/_catalog"]), secrets: same(g) }),
  pg_env: (f, g) => ({ text: pick(["$ PGPASSWORD=" + shq(g.value) + " psql -h db.internal -U app -d " + pick(DBS) + " -c 'select 1'", "$ PGPASSWORD=" + shq(g.value) + " pg_dump -h db.internal -U app " + pick(DBS) + " > dump.sql"]), secrets: same(g) }),
  // whole files
  tool_write_file: (f, g) => toolWrite(g.file ?? "config.txt", g.value.endsWith("\n") ? g.value : g.value + "\n", same(g)),
  tool_read_file: (f, g) => toolRead(g.file ?? "config.txt", g.value, same(g)),
  term_cat_file: (f, g) => ({ text: pick(PROMPTS) + "cat " + (g.file ?? "config.txt") + "\n" + g.value, secrets: same(g) }),
  md_file_ru: (f, g) => ({ text: "Вот мой `" + (g.file ?? "config") + "`:\n" + FENCE + lang(g.file ?? "") + "\n" + g.value.replace(/\n$/, "") + "\n" + FENCE + "\n" + pick(["Почему не подключается?", "Что здесь не так? Получаю отказ в доступе.", "Можно ли так хранить? Проверь, пожалуйста."]), secrets: same(g) }),
  md_file_en: (f, g) => ({ text: "This is my `" + (g.file ?? "config") + "`:\n\n" + FENCE + lang(g.file ?? "") + "\n" + g.value.replace(/\n$/, "") + "\n" + FENCE + "\n\n" + pick(["Why does authentication fail?", "Can you spot the problem?", "Is this format correct?"]), secrets: same(g) }),
  git_diff_file: (f, g) => {
    if (g.secrets.some((s) => s.includes("\n"))) return null;
    const p = (g.file ?? "config.txt").replace(/^~\//, "home/");
    const lines = g.value.replace(/\n$/, "").split("\n");
    return { text: "diff --git a/" + p + " b/" + p + "\nnew file mode 100644\nindex 0000000.." + hex(7) + "\n--- /dev/null\n+++ b/" + p + "\n@@ -0,0 +1," + lines.length + " @@\n" + lines.map((l) => "+" + l).join("\n") + "\n", secrets: same(g) };
  },
  yaml_block: (f, g) => {
    const ind = pick(["    ", "  "]);
    const body = g.value.split("\n").join("\n" + ind);
    const head = ind === "    " ? "apiVersion: v1\nkind: Secret\nmetadata:\n  name: tls-cert\ntype: kubernetes.io/tls\nstringData:\n  tls.key: |\n" : "# group_vars/all/vault.yml\ndeploy_user: deploy\nssh_private_key: |\n";
    return { text: head + ind + body + "\n", secrets: g.secrets.map((s) => s.split("\n").join("\n" + ind)) };
  },
  json_string: (f, g) => ({ text: JSON.stringify({ name: pick(["deploy-key", "signing", "bastion"]), type: "ssh", privateKey: g.value, passphrase: null }, null, 2), secrets: g.secrets.map(jsonEsc) }),
  env_multiline: (f, g) => ({ text: "NODE_ENV=production\nGIT_SSH_HOST=github.com\n" + pick(["SSH_PRIVATE_KEY", "TLS_KEY", "SIGNING_KEY"]) + '="' + g.value + '"\nPORT=3000\n', secrets: same(g) }),
};

const BASE = ["tool_write_env", "tool_read_env", "term_cat_env", "term_env_grep", "shell_export", "win_cmd", "powershell_env", "yaml_app", "yaml_compose", "yaml_gha", "yaml_k8s_env", "yaml_ansible", "yaml_spring", "json_config", "toml_config", "ini_config", "xml_appsettings", "properties", "hcl_tfvars", "code_python", "code_js", "code_go", "code_java", "code_csharp", "code_ruby", "code_php", "md_question_ru", "md_question_en", "error_log", "inline_ru", "inline_en", "git_diff", "docker_inspect", "k8s_secret", "dockerfile_env", "cli_flag"];
const HTTP = ["http_curl", "http_wget", "http_httpie", "http_requests", "http_fetch", "url_query"];
const POOLS: Record<Kind, string[]> = {
  api: BASE,
  secret: BASE,
  password: BASE.concat(["curl_u", "pg_env"]),
  conn: ["tool_write_env", "tool_read_env", "term_cat_env", "term_env_grep", "shell_export", "powershell_env", "yaml_compose", "yaml_app", "yaml_k8s_env", "json_config", "properties", "toml_config", "code_python", "code_js", "code_go", "code_csharp", "md_question_ru", "md_question_en", "error_log", "docker_inspect", "git_diff", "dockerfile_env", "inline_en", "inline_ru"],
  file: ["tool_write_file", "tool_read_file", "term_cat_file", "md_file_ru", "md_file_en", "git_diff_file"],
  pem: ["tool_write_file", "term_cat_file", "md_file_ru", "md_file_en", "yaml_block", "json_string", "env_multiline"],
  phrase: ["tool_write_env", "term_cat_env", "shell_export", "md_question_ru", "md_question_en", "inline_ru", "inline_en", "code_js", "code_python", "json_config"],
};
const VARIANTS = 3;

function applicable(c: string, f: Fmt): boolean {
  if (HTTP.includes(c)) return c === "url_query" ? f.urlSafe : f.hdr !== "";
  if (c === "xml_appsettings") return f.kind !== "phrase";
  return true;
}

function buildPositives(): BlindPositive[] {
  const out: BlindPositive[] = [];
  FORMATS.forEach((f, fi) => {
    let safe = true;
    for (let i = 0; i < 6; i++) { const g = f.gen(); if (g.secrets.length !== 1 || g.value !== g.secrets[0] || !/^[A-Za-z0-9._~-]+$/.test(g.value)) safe = false; }
    f.urlSafe = safe && f.kind !== "phrase";
    let pool = POOLS[f.kind].filter((c) => applicable(c, f));
    if (f.kind === "password" || f.kind === "secret" || f.kind === "phrase") pool = pool.filter((c) => !HTTP.includes(c));
    const chosen: string[] = [];
    if (f.kind === "api") {
      const http = HTTP.filter((c) => applicable(c, f));
      if (http.length) chosen.push(pick(http));
    }
    const rest = shuffle(pool.filter((c) => !chosen.includes(c)));
    const k = int(3, 4);
    while (chosen.length < k && rest.length) chosen.push(rest.shift() as string);
    f.contexts = chosen.slice();
    const fid = "p" + String(fi).padStart(3, "0");
    for (const c of chosen) {
      for (let v = 0; v < VARIANTS; v++) {
        let o: Out | null = null;
        for (let tries = 0; tries < 5 && !o; tries++) o = CTX[c](f, f.gen(), pick(f.names));
        if (!o) throw new Error("context " + c + " not applicable to " + f.service + " / " + f.format);
        out.push({ id: fid + "-" + c + "-" + v, service: f.service, format: f.format, prefixless: f.prefixless, context: c, text: o.text, secrets: uniq(o.secrets) });
      }
    }
  });
  return out;
}

// ───────────────────────── hard negatives ─────────────────────────
interface Neg { context: string; text: string }
const SVARS = ["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DATABASE_URL", "DB_PASSWORD", "STRIPE_SECRET_KEY", "GITHUB_TOKEN", "JWT_SECRET", "AWS_SECRET_ACCESS_KEY", "SLACK_BOT_TOKEN", "REDIS_PASSWORD", "SENDGRID_API_KEY", "SESSION_SECRET", "NPM_TOKEN", "SMTP_PASSWORD", "GOOGLE_API_KEY", "HF_TOKEN", "MISTRAL_API_KEY", "DATADOG_API_KEY", "TWILIO_AUTH_TOKEN", "CLOUDFLARE_API_TOKEN", "POSTGRES_PASSWORD", "ENCRYPTION_KEY"];
function nv(): string { return pick(SVARS); }
function wrapFile(path: string, text: string, ctx: string): Neg {
  const r = R();
  if (r < 0.2) return { context: ctx + "+tool_write", text: JSON.stringify({ type: "tool_use", id: "toolu_01" + rs(AN, 22), name: "Write", input: { file_path: rootPath(path), content: text } }) };
  if (r < 0.35) return { context: ctx + "+terminal", text: "$ cat " + path + "\n" + text };
  return { context: ctx, text };
}
function sha40(): string { return hex(40); }
function b64lines(nbytes: number, w: number): string { return wrap(b64bytes(nbytes), w); }

const NEG: Array<[string, () => Neg]> = [
  ["env_ref_js", () => { const N = nv(), c = camel(N); return wrapFile(pick(["src/config.ts", "lib/client.js", "server/env.mjs", "app/api/chat/route.ts"]), pick([
    "const " + c + " = process.env." + N + ";\nif (!" + c + ") {\n  throw new Error(\"Missing " + N + "\");\n}\n",
    "const client = new ApiClient({\n  apiKey: process.env." + N + " ?? \"\",\n  baseURL: process.env.API_BASE_URL,\n  timeout: " + int(5, 60) + "_000,\n});\n",
    "export const config = {\n  " + c + ": process.env[\"" + N + "\"],\n  port: Number(process.env.PORT ?? " + pick([3000, 8080, 4000]) + "),\n};\n",
    "const res = await fetch(url, {\n  headers: { Authorization: `Bearer ${process.env." + N + "}` },\n});\n",
    "const { " + N + ", NODE_ENV } = process.env;\nlogger.info({ env: NODE_ENV, hasKey: Boolean(" + N + ") }, \"boot\");\n",
    "const " + c + " = Deno.env.get(\"" + N + "\");\n",
    "const " + c + " = Bun.env." + N + "!;\n",
    "export const env = createEnv({\n  server: { " + N + ": z.string().min(1) },\n  runtimeEnv: { " + N + ": process.env." + N + " },\n});\n"]), "code:js"); }],
  ["env_ref_py", () => { const N = nv(); return wrapFile(pick(["app/settings.py", "config.py", "src/client.py"]), pick([
    snake(N) + " = os.getenv(\"" + N + "\")\nif not " + snake(N) + ":\n    raise RuntimeError(\"" + N + " is required\")\n",
    "client = Client(api_key=os.environ[\"" + N + "\"], timeout=" + int(5, 60) + ")\n",
    "class Settings(BaseSettings):\n    " + snake(N) + ": SecretStr\n    debug: bool = False\n\n    model_config = SettingsConfigDict(env_file=\".env\")\n",
    "SECRET_KEY = env(\"DJANGO_SECRET_KEY\")\nDATABASES = {\"default\": env.db(\"DATABASE_URL\")}\n",
    "token = os.environ.get(\"" + N + "\", \"\")\nheaders = {\"Authorization\": f\"Bearer {token}\"}\n",
    "@lru_cache\ndef get_settings() -> Settings:\n    return Settings(" + snake(N) + "=os.environ[\"" + N + "\"])\n"]), "code:python"); }],
  ["env_ref_other_lang", () => { const N = nv(); return pick([
    { context: "code:go", text: "key := os.Getenv(\"" + N + "\")\nif key == \"\" {\n\tlog.Fatal(\"" + N + " not set\")\n}\n" },
    { context: "code:java", text: "String " + camel(N) + " = System.getenv(\"" + N + "\");\nObjects.requireNonNull(" + camel(N) + ", \"" + N + "\");\n" },
    { context: "code:csharp", text: "var " + camel(N) + " = Environment.GetEnvironmentVariable(\"" + N + "\")\n    ?? throw new InvalidOperationException(\"" + N + " missing\");\n" },
    { context: "code:csharp", text: "var key = builder.Configuration[\"" + pascal(N.split("_")[0]) + ":" + pascal(N.split("_").slice(1).join("_")) + "\"];\n" },
    { context: "code:ruby", text: snake(N) + " = ENV.fetch(\"" + N + "\")\n" },
    { context: "code:php", text: "'" + snake(N) + "' => env('" + N + "'),\n" },
    { context: "code:php", text: "$" + camel(N) + " = getenv('" + N + "') ?: $_ENV['" + N + "'];\n" },
    { context: "code:rust", text: "let " + snake(N) + " = std::env::var(\"" + N + "\").expect(\"" + N + " must be set\");\n" },
    { context: "code:kotlin", text: "val " + camel(N) + " = System.getenv(\"" + N + "\") ?: error(\"missing " + N + "\")\n" }]); }],
  ["ci_secret_ref", () => { const N = nv(); return wrapFile(pick([".github/workflows/deploy.yml", ".gitlab-ci.yml", "azure-pipelines.yml", "Jenkinsfile"]), pick([
    "jobs:\n  deploy:\n    runs-on: ubuntu-latest\n    env:\n      " + N + ": ${{ secrets." + N + " }}\n      GH_TOKEN: ${{ github.token }}\n    steps:\n      - run: ./deploy.sh\n",
    "deploy:\n  stage: deploy\n  script:\n    - docker login -u gitlab-ci-token -p $CI_JOB_TOKEN $CI_REGISTRY\n    - ./deploy.sh --token \"$" + N + "\"\n",
    "steps:\n- script: ./migrate.sh\n  env:\n    " + N + ": $(" + pascal(N) + ")\n",
    "withCredentials([string(credentialsId: '" + kebab(N) + "', variable: '" + N + "')]) {\n  sh './deploy.sh'\n}\n",
    "- name: Publish\n  run: npm publish\n  env:\n    NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}\n",
    "environment {\n  " + N + " = credentials('" + kebab(N) + "')\n}\n"]), "yaml:ci"); }],
  ["shell_var_ref", () => { const N = nv(); return { context: "terminal", text: pick([
    "$ curl -H \"Authorization: Bearer $" + N + "\" https://api.example.com/v1/me",
    "export " + N + "=\"${" + N + ":-}\"\n[ -z \"$" + N + "\" ] && echo \"" + N + " is empty\" && exit 1",
    "$ mysql -h db.internal -u app -p\"$DB_PASSWORD\" orders",
    "$ PGPASSWORD=\"$PGPASS\" psql -h db.internal -U app -d orders",
    "$ echo \"$" + N + "\" | docker login ghcr.io -u ci --password-stdin",
    "read -rsp \"Enter " + N + ": \" " + N + "\nexport " + N]) }; }],
  ["win_var_ref", () => { const N = nv(); return { context: "terminal:windows", text: pick([
    "C:\\src> echo %" + N + "%\n%" + N + "%",
    "set \"CONN=Server=db;User Id=app;Password=%DB_PASSWORD%\"",
    "PS C:\\src> Invoke-RestMethod -Uri https://api.example.com/me -Headers @{ Authorization = \"Bearer $env:" + N + "\" }",
    "if not defined " + N + " (\n  echo " + N + " is not set\n  exit /b 1\n)",
    "PS C:\\src> $token = [Environment]::GetEnvironmentVariable('" + N + "', 'User')"]) }; }],
  ["template_ref", () => { const N = nv(); return pick([
    { context: "yaml:helm", text: "env:\n  - name: " + N + "\n    value: {{ .Values." + camel(N) + " | quote }}\n  - name: DB_PASSWORD\n    value: {{ .Values.postgresql.auth.password | quote }}\n" },
    { context: "yaml:ansible", text: "- name: Render config\n  template:\n    src: app.env.j2\n    dest: /opt/app/.env\n  vars:\n    " + snake(N) + ": \"{{ vault_" + snake(N) + " }}\"\n" },
    { context: "hcl", text: "resource \"aws_db_instance\" \"main\" {\n  username = \"app\"\n  password = var.db_password\n}\n\nvariable \"db_password\" {\n  type      = string\n  sensitive = true\n}\n" },
    { context: "yaml:compose", text: "services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?required}\n      " + N + ": ${" + N + "}\n" },
    { context: "properties", text: "spring.datasource.url=jdbc:postgresql://db:5432/app\nspring.datasource.password=${DB_PASSWORD}\n" + dotted(N) + "=${" + N + "}\n" },
    { context: "hcl", text: "provider \"cloudflare\" {\n  api_token = data.vault_generic_secret.cf.data[\"token\"]\n}\n" },
    { context: "text:jinja", text: "DATABASE_URL=postgresql://{{ db_user }}:{{ db_password }}@{{ db_host }}:5432/{{ db_name }}\n" }]); }],
  ["k8s_secret_ref", () => { const N = nv(); return wrapFile("k8s/deployment.yaml", pick([
    "env:\n  - name: " + N + "\n    valueFrom:\n      secretKeyRef:\n        name: " + pick(["app-secrets", "db-creds", "api-keys"]) + "\n        key: " + kebab(N) + "\n",
    "envFrom:\n  - secretRef:\n      name: " + pick(["app-secrets", "prod-env"]) + "\n  - configMapRef:\n      name: app-config\n",
    "apiVersion: external-secrets.io/v1beta1\nkind: ExternalSecret\nmetadata:\n  name: app\nspec:\n  secretStoreRef:\n    name: vault-backend\n    kind: ClusterSecretStore\n  data:\n    - secretKey: " + kebab(N) + "\n      remoteRef:\n        key: secret/data/prod/app\n        property: " + snake(N) + "\n",
    "volumes:\n  - name: tls\n    secret:\n      secretName: " + pick(["api-tls", "ingress-cert"]) + "\n      defaultMode: 0400\n"]), "yaml:k8s"); }],
  ["config_object_ref", () => { const N = nv(); return pick([
    { context: "code:js", text: "const client = new Stripe(config.stripe.secretKey, { apiVersion: \"2024-06-20\" });\n" },
    { context: "code:python", text: "openai.api_key = settings.OPENAI_API_KEY\n" },
    { context: "code:ruby", text: "Stripe.api_key = Rails.application.credentials.dig(:stripe, :secret_key)\n" },
    { context: "code:python", text: "app.secret_key = app.config[\"SECRET_KEY\"]\n" },
    { context: "code:ts", text: "const secret = this.configService.get<string>('" + N + "');\n" },
    { context: "code:csharp", text: "services.Configure<SmtpOptions>(Configuration.GetSection(\"Smtp\"));\nvar pwd = options.Value.Password;\n" },
    { context: "code:go", text: "client := api.New(cfg.APIKey, api.WithTimeout(cfg.Timeout))\n" },
    { context: "code:js", text: "const " + camel(N) + " = config.get(\"" + dotted(N) + "\");\nconst client = createClient({ " + pick(["apiKey", "token", "password"]) + ": " + camel(N) + ", retries: " + int(1, 5) + " });\n" },
    { context: "code:python", text: "conn = connect(host=cfg.db.host, user=cfg.db.user, password=cfg.db.password, port=" + pick([5432, 3306, 6379]) + ")\n" + snake(N) + " = secrets_client.get(\"" + kebab(N) + "\")\n" },
    { context: "code:java", text: "@Value(\"${" + dotted(N) + "}\")\nprivate String " + camel(N) + ";\n" }]); }],
  ["placeholder_angle", () => { const N = nv(); const ph = pick(["<your-api-key>", "<API_KEY>", "<YOUR_" + N + ">", "[YOUR_TOKEN]", "{{" + camel(N) + "}}", "{" + N + "}", "<paste-token-here>", "<db-password>", "<redacted>"]);
    return pick([
      wrapFile(".env.example", "# copy to .env and fill in\n" + N + "=" + ph + "\nPORT=3000\n", "env_file"),
      { context: "markdown", text: "## Setup\n\n1. Get a key from the dashboard\n2. Run:\n" + FENCE + "bash\nexport " + N + "=" + ph + "\n" + FENCE + "\n" },
      { context: "http", text: "GET {{baseUrl}}/v1/items\nAuthorization: Bearer " + ph + "\nAccept: application/json\n" },
      { context: "code:python", text: "client = Client(api_key=\"" + ph + "\")  # replace before running\n" }]); }],
  ["placeholder_words", () => { const N = nv(); const ph = pick(["changeme", "CHANGE_ME", "change-me-in-production", "xxx", "xxxxxxxx", "YOUR_API_KEY", "YOUR_TOKEN_HERE", "your-secret-key", "your_password_here", "REPLACE_ME", "REPLACE_WITH_REAL_KEY", "TODO", "dummy-value", "not-set", ""]);
    return pick([
      wrapFile(".env.example", N + "=" + ph + "\n" + pick(["LOG_LEVEL=debug", "PORT=8080"]) + "\n", "env_file"),
      { context: "yaml", text: "# values.example.yaml\n" + camel(N) + ": \"" + ph + "\"\n" },
      { context: "code:js", text: "const " + camel(N) + " = process.env." + N + " || \"" + ph + "\"; // dev fallback, never used in prod\n" },
      { context: "json", text: JSON.stringify({ [camel(N)]: ph, enabled: false }, null, 2) }]); }],
  ["placeholder_xfilled", () => { const x = (n: number): string => pick(["x", "X", "0", "*"]).repeat(n); const v = pick([
    "sk-" + x(48), "sk-" + "proj-" + x(40), "sk-" + "ant-" + "api03-" + x(20), "ghp_" + x(36), "AK" + "IA" + x(16), "xoxb-" + x(10) + "-" + x(13) + "-" + x(24), "glpat-" + x(20), "hf_" + x(34), "AI" + "za" + x(35), "00000000-0000-0000-0000-000000000000", "sk_" + "live_" + x(24), "SG." + x(22) + "." + x(43)]);
    return pick([
      { context: "markdown", text: "Set the key like this (example value):\n" + FENCE + "\nAPI_KEY=" + v + "\n" + FENCE },
      { context: "env_file", text: "# .env.sample\nAPI_KEY=" + v + "\n" },
      { context: "code:js", text: "// format: " + v + "\nconst KEY_FORMAT_EXAMPLE = \"" + v + "\";\n" }]); }],
  ["masked_display", () => { const tail = rs(AN, 4); const v = pick(["sk-" + "proj-...", "sk-...", "ghp_" + "*".repeat(32), "********", "[REDACTED]", "••••••••••••" + tail, "sk-" + "ant-" + "…" + tail, "****" + tail, "<hidden>", "[FILTERED]"]);
    return pick([
      { context: "terminal", text: "$ vercel env ls\n  name                 value         environments\n  " + nv().padEnd(20) + " Encrypted     Production, Preview\n" },
      { context: "log", text: "INFO  auth: using key " + v + " (source=env)\n" },
      { context: "json", text: JSON.stringify({ name: "default", key: v, created_at: "2026-10-0" + int(1, 9) + "T10:00:00Z", last_used: null }, null, 2) },
      { context: "terminal", text: "$ gh secret list\n" + nv() + "\tUpdated 2026-11-0" + int(1, 9) + "\n" + nv() + "\tUpdated 2026-10-1" + int(0, 9) + "\n" },
      { context: "markdown", text: "Ключ в дашборде отображается как `" + v + "`, где взять полный?" }]); }],
  ["field_names_types", () => pick([
    { context: "json", text: JSON.stringify({ access_token_type: "bearer", token_type: "Bearer", expires_in: pick([3600, 7200, 86400]), scope: "read:user repo" }, null, 2) },
    { context: "json", text: JSON.stringify({ model: "claude-sonnet-4-5", max_tokens: pick([1024, 4096, 8192]), temperature: 0.2, stop_sequences: ["\n\nHuman:"] }, null, 2) },
    { context: "yaml", text: "auth:\n  password_field: \"pwd\"\n  username_field: \"login\"\n  secretName: " + pick(["db-creds", "api-tls", "app-secrets"]) + "\n  apiKeyHeader: \"X-API-Key\"\n  tokenUrl: https://auth.example.com/oauth/token\n" },
    { context: "code:ts", text: "export interface Credentials {\n  apiKey?: string;\n  password: string;\n  token: string | null;\n  secretRef: { name: string; key: string };\n}\n" },
    { context: "sql", text: "CREATE TABLE users (\n  id BIGSERIAL PRIMARY KEY,\n  email TEXT NOT NULL UNIQUE,\n  password_hash TEXT NOT NULL,\n  api_token_last4 CHAR(4),\n  reset_token_expires_at TIMESTAMPTZ\n);\n" },
    { context: "html", text: "<label for=\"password\">Password</label>\n<input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"current-password\" minlength=\"" + int(8, 14) + "\" required>\n" },
    { context: "code:js", text: "const UserSchema = new Schema({\n  email: { type: String, required: true },\n  password: { type: String, required: true, select: false },\n  apiKey: { type: String, index: true },\n});\n" },
    { context: "code:python", text: "class LoginForm(forms.Form):\n    username = forms.CharField(max_length=150)\n    password = forms.CharField(widget=forms.PasswordInput)\n    remember_token = forms.BooleanField(required=False)\n" },
    { context: "yaml", text: "tokenizer: cl100k_base\ncontext_window_tokens: " + pick([128000, 200000]) + "\nmax_output_tokens: " + pick([4096, 16384]) + "\nsecret_scanning: enabled\n" },
    (() => { const N = nv(); return { context: "markdown", text: "| Variable | Required | Description |\n|---|---|---|\n| `" + N + "` | yes | " + pick(["API key from the dashboard", "Database password", "Signing secret"]) + " |\n| `PORT` | no | default " + pick([3000, 8080]) + " |\n" }; })(),
    (() => { const N = nv(); return { context: "code:go", text: "type Config struct {\n\t" + pascal(N) + " string `env:\"" + N + ",required\" json:\"-\"`\n\tTimeout  time.Duration `env:\"TIMEOUT\" envDefault:\"" + int(5, 60) + "s\"`\n}\n" }; })()]) ],
  ["env_nonsecret_settings", () => { const pool = ["JWT_ALGORITHM=HS256", "JWT_EXPIRES_IN=15m", "TOKEN_TTL_SECONDS=3600", "PASSWORD_MIN_LENGTH=12", "API_KEY_HEADER=X-API-Key", "SECRET_ROTATION_DAYS=90", "SESSION_COOKIE_NAME=sid", "CSRF_HEADER_NAME=X-CSRF-Token", "OPENAI_MODEL=gpt-4o-mini", "ANTHROPIC_BASE_URL=https://api.anthropic.com", "AWS_REGION=" + pick(REGIONS), "DB_USER=app", "DB_NAME=" + pick(DBS), "SMTP_HOST=smtp.example.com", "SMTP_PORT=587", "SECRETS_BACKEND=vault", "VAULT_ADDR=https://vault.internal:8200", "KMS_KEY_ALIAS=alias/app-prod", "MAX_TOKENS=4096", "TOKENIZERS_PARALLELISM=false", "GIT_TERMINAL_PROMPT=0", "NODE_OPTIONS=--max-old-space-size=4096", "PASSWORD_HASHER=argon2id", "OAUTH_CALLBACK_URL=https://app.example.com/auth/callback", "AUTH_PROVIDER=github", "KEY_ROTATION_ENABLED=true", "PASSWORD_RESET_URL=https://app.example.com/reset", "SECRET_MANAGER_PREFIX=/prod/app/"];
    return wrapFile(pick([".env", ".env.production", "config/app.env"]), shuffle(pool.slice()).slice(0, int(5, 10)).join("\n") + "\n", "env_file"); }],
  ["git_sha", () => pick([
    { context: "terminal:git", text: "$ git log -3 --format='%H %s'\n" + sha40() + " fix: retry on 502\n" + sha40() + " feat: add export\n" + sha40() + " chore: bump deps\n" },
    { context: "terminal:git", text: "$ git rev-parse HEAD\n" + sha40() + "\n" },
    { context: "terminal:git", text: "commit " + sha40() + "\nAuthor: Dev <dev@example.com>\nDate:   Mon Nov 16 14:0" + int(0, 9) + ":11 2026 +0100\n\n    refactor: split config loader\n" },
    { context: "terminal:git", text: "$ git submodule status\n " + sha40() + " vendor/proto (v1.4.2)\n " + sha40() + " third_party/zlib (v1.3.1)\n" },
    { context: "terminal:git", text: "$ git ls-remote origin\n" + sha40() + "\tHEAD\n" + sha40() + "\trefs/heads/main\n" + sha40() + "\trefs/tags/v2." + int(0, 20) + ".0\n" },
    { context: "text", text: "# pack-refs with: peeled fully-peeled sorted\n" + sha40() + " refs/remotes/origin/main\n" + sha40() + " refs/tags/v1." + int(0, 9) + ".0\n" }]) ],
  ["checksum_sha256", () => pick([
    { context: "terminal", text: "$ sha256sum dist/*\n" + hex(64) + "  dist/app-linux-amd64\n" + hex(64) + "  dist/app-darwin-arm64\n" },
    { context: "text", text: "# SHA256SUMS\n" + hex(64) + "  terraform_1.9.8_linux_amd64.zip\n" + hex(64) + "  terraform_1.9.8_windows_amd64.zip\n" },
    { context: "hcl:lock", text: "provider \"registry.terraform.io/hashicorp/aws\" {\n  version     = \"5." + int(40, 80) + ".0\"\n  constraints = \"~> 5.0\"\n  hashes = [\n    \"h1:" + b64bytes(32) + "\",\n    \"zh:" + hex(64) + "\",\n    \"zh:" + hex(64) + "\",\n  ]\n}\n" },
    { context: "terminal", text: "$ md5sum backup.tar.gz\n" + hex(32) + "  backup.tar.gz\n" },
    { context: "terminal", text: "$ shasum -a 1 release.zip\n" + sha40() + "  release.zip\n" },
    { context: "dockerfile", text: "ARG NODE_SHA256=" + hex(64) + "\nRUN echo \"${NODE_SHA256}  node.tar.xz\" | sha256sum -c -\n" }]) ],
  ["lockfile_integrity", () => pick([
    { context: "lockfile:npm", text: "\"node_modules/" + pick(["lodash", "axios", "react", "zod"]) + "\": {\n  \"version\": \"" + int(1, 18) + "." + int(0, 20) + "." + int(0, 9) + "\",\n  \"resolved\": \"https://registry.npmjs.org/x/-/x-1.0.0.tgz\",\n  \"integrity\": \"sha512-" + b64bytes(64) + "\"\n}" },
    { context: "lockfile:yarn", text: pick(["lodash", "debug", "ms"]) + "@^4.0.0:\n  version \"4.17.21\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#" + sha40() + "\"\n  integrity sha512-" + b64bytes(64) + "\n" },
    { context: "lockfile:go", text: "github.com/" + pick(["stretchr/testify", "spf13/cobra", "google/uuid"]) + " v1." + int(1, 9) + ".0 h1:" + b64bytes(32) + "\ngithub.com/" + pick(["stretchr/testify", "spf13/cobra"]) + " v1." + int(1, 9) + ".0/go.mod h1:" + b64bytes(32) + "\n" },
    { context: "lockfile:cargo", text: "[[package]]\nname = \"" + pick(["serde", "tokio", "rand"]) + "\"\nversion = \"1." + int(0, 40) + ".0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"" + hex(64) + "\"\n" },
    { context: "lockfile:poetry", text: "files = [\n    {file = \"requests-2.32.3-py3-none-any.whl\", hash = \"sha256:" + hex(64) + "\"},\n    {file = \"requests-2.32.3.tar.gz\", hash = \"sha256:" + hex(64) + "\"},\n]\n" },
    { context: "lockfile:pip", text: "requests==2.32.3 \\\n    --hash=sha256:" + hex(64) + " \\\n    --hash=sha256:" + hex(64) + "\n" },
    { context: "lockfile:composer", text: "\"source\": {\n    \"type\": \"git\",\n    \"url\": \"https://github.com/laravel/framework.git\",\n    \"reference\": \"" + sha40() + "\"\n}," },
    { context: "lockfile:pnpm", text: "  /zod@3.23." + int(0, 9) + ":\n    resolution: {integrity: sha512-" + b64bytes(64) + "}\n    dev: false\n" }]) ],
  ["http_ids_etag", () => { const t = int(0, 3);
    if (t === 0) return { context: "http:headers", text: "HTTP/2 200\ncontent-type: application/json\netag: \"" + hex(32) + "\"\nx-request-id: " + uuid() + "\ncf-ray: " + hex(16) + "-FRA\n" };
    if (t === 1) return { context: "http:headers", text: "HTTP/1.1 200 OK\nx-amz-request-id: " + rs(UAN, 16) + "\nx-amz-id-2: " + b64bytes(56) + "\nETag: \"" + hex(32) + "\"\nContent-MD5: " + b64bytes(16) + "\n" };
    if (t === 2) return { context: "html", text: "<script src=\"https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js\" integrity=\"sha384-" + b64bytes(48) + "\" crossorigin=\"anonymous\"></script>" };
    return { context: "http:headers", text: "via: 1.1 " + hex(32) + ".cloudfront.net (CloudFront)\nx-amz-cf-pop: FRA56-P5\nx-amz-cf-id: " + b64urlBytes(42) + "==\nETag: W/\"" + hex(8) + "-" + rs(B64U, 27) + "\"\n" }; }],
  ["docker_digest", () => pick([
    { context: "yaml:k8s", text: "containers:\n  - name: api\n    image: ghcr.io/acme/api@sha256:" + hex(64) + "\n" },
    { context: "terminal:docker", text: "$ docker pull node:20-alpine\n20-alpine: Pulling from library/node\nDigest: sha256:" + hex(64) + "\nStatus: Downloaded newer image for node:20-alpine\n" },
    { context: "terminal:docker", text: "$ docker ps --no-trunc --format '{{.ID}} {{.Names}}'\n" + hex(64) + " api\n" + hex(64) + " worker\n" },
    { context: "terminal:docker", text: "$ docker images --digests\nREPOSITORY   TAG       DIGEST                                                                    IMAGE ID       SIZE\npostgres     16        sha256:" + hex(64) + "   " + hex(12) + "   432MB\n" },
    { context: "dockerfile", text: "FROM python:3.12-slim@sha256:" + hex(64) + "\nRUN pip install --no-cache-dir uv\n" }]) ],
  ["uuid_ids", () => pick([
    { context: "log", text: "2026-11-17T08:" + int(10, 59) + ":13.512Z INFO request_id=" + uuid() + " user_id=" + uuid() + " path=/v1/orders status=200 duration_ms=" + int(5, 900) + "\n" },
    { context: "json", text: JSON.stringify({ id: uuid(), order_id: uuid(), customer_id: uuid(), status: "paid", amount: int(100, 99999) }, null, 2) },
    { context: "log", text: "traceparent: 00-" + hex(32) + "-" + hex(16) + "-01\nx-correlation-id: " + uuid() + "\n" },
    { context: "json", text: JSON.stringify({ tenantId: uuid(), subscriptionId: uuid(), resourceGroup: "rg-prod-weu", location: "westeurope" }, null, 2) },
    { context: "url", text: "https://app.example.com/projects/" + uuid() + "/runs/" + uuid() + "?tab=logs" },
    { context: "sql", text: "UPDATE jobs SET status = 'done' WHERE id = '" + uuid() + "';" }]) ],
  ["oauth_public_client_id", () => pick([
    { context: "code:tsx", text: "<GoogleOAuthProvider clientId=\"" + digits(12) + "-" + rs(LAN, 32) + ".apps.googleusercontent.com\">\n  <App />\n</GoogleOAuthProvider>\n" },
    { context: "code:js", text: "const msalConfig = {\n  auth: {\n    clientId: \"" + uuid() + "\",\n    authority: \"https://login.microsoftonline.com/" + uuid() + "\",\n    redirectUri: \"http://localhost:3000\",\n  },\n};\n" },
    { context: "env_file", text: "GITHUB_APP_ID=" + int(100000, 999999) + "\nGITHUB_CLIENT_ID=Iv1." + hex(16) + "\nGITHUB_CALLBACK_URL=https://app.example.com/auth/github/callback\n" },
    { context: "code:js", text: "const auth0 = await createAuth0Client({\n  domain: \"acme.eu.auth0.com\",\n  clientId: \"" + rs(AN, 32) + "\",\n  authorizationParams: { redirect_uri: window.location.origin },\n});\n" },
    { context: "url", text: "https://accounts.google.com/o/oauth2/v2/auth?client_id=" + digits(12) + "-" + rs(LAN, 32) + ".apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&scope=openid%20email&state=" + hex(16) }]) ],
  ["public_key_pem", () => { const t = int(0, 4);
    if (t === 0) return wrapFile("keys/jwt-public.pem", pemBlock("PUBLIC KEY", wrap(b64body("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA", 392, 0), 64)) + "\n", "pem:public");
    if (t === 1) return wrapFile("certs/fullchain.pem", certPem() + "\n" + certPem() + "\n", "pem:cert");
    if (t === 2) return wrapFile("keys/release.pub.asc", pemBlock("PGP PUBLIC KEY BLOCK", "\n" + wrap(b64body("mQINBG", 1800, 0), 64) + "\n=" + rs(B64C, 4)) + "\n", "pem:pgp-public");
    if (t === 3) return wrapFile("certs/server.csr", pemBlock("CERTIFICATE REQUEST", wrap(b64body("MIIC", 1000, 0), 64)) + "\n", "pem:csr");
    return { context: "pem:public", text: pemBlock("RSA PUBLIC KEY", wrap(b64body("MIIBCgKCAQEA", 360, 0), 64)) }; }],
  ["ssh_public", () => pick([
    { context: "file:authorized_keys", text: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + rs(B64C, 43) + " " + pick(["anna@laptop", "deploy@ci", "ivan@workstation"]) + "\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ" + rs(B64C, 519) + " backup@nas\n" },
    { context: "terminal", text: "$ cat ~/.ssh/id_ed25519.pub\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + rs(B64C, 43) + " dev@example.com\n" },
    { context: "terminal", text: "$ ssh-keygen -lf ~/.ssh/id_ed25519.pub\n256 SHA256:" + rs(B64C, 43) + " dev@example.com (ED25519)\n" },
    { context: "file:known_hosts", text: "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + rs(B64C, 43) + "\n|1|" + b64bytes(20) + "|" + b64bytes(20) + " ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBB" + rs(B64C, 87) + "=\n" },
    { context: "hcl", text: "resource \"aws_key_pair\" \"deploy\" {\n  key_name   = \"deploy\"\n  public_key = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + rs(B64C, 43) + " deploy\"\n}\n" }]) ],
  ["publishable_keys", () => pick([
    { context: "code:js", text: "const stripePromise = loadStripe(\"pk_" + pick(["live_", "test_"]) + "51" + rs(AN, 97) + "\");\n" },
    { context: "env_file", text: "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_" + "live_" + "51" + rs(AN, 97) + "\nNEXT_PUBLIC_APP_URL=https://shop.example.com\n" },
    { context: "code:js", text: "mapboxgl.accessToken = \"" + mapboxToken("pk") + "\";\nconst map = new mapboxgl.Map({ container: \"map\", style: \"mapbox://styles/mapbox/streets-v12\" });\n" },
    { context: "html", text: "<script async src=\"https://www.googletagmanager.com/gtag/js?id=G-" + rs(UAN, 10) + "\"></script>\n<script>gtag('config', 'G-" + rs(UAN, 10) + "');</script>\n" },
    { context: "code:js", text: "posthog.init('phc_" + rs(AN, 43) + "', { api_host: 'https://eu.i.posthog.com', person_profiles: 'identified_only' });\n" },
    { context: "env_file", text: "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=pk_" + "live_" + enc64("clerk." + pick(["example.com", "shop.example.com"]) + "$") + "\nNEXT_PUBLIC_POSTHOG_HOST=https://eu.i.posthog.com\n" },
    { context: "env_file", text: "VITE_PUBLIC_API_URL=https://api.example.com\nNEXT_PUBLIC_SITE_NAME=Acme\nNEXT_PUBLIC_GTM_ID=GTM-" + rs(UAN, 7) + "\n" }]) ],
  ["base64_media", () => pick([
    { context: "css", text: ".logo {\n  background-image: url(\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAA" + b64bytes(int(150, 600)) + "\");\n}\n" },
    { context: "css", text: "@font-face {\n  font-family: \"Inter\";\n  src: url(data:font/woff2;base64,d09GMgABAAAAA" + b64bytes(int(400, 900)) + ") format(\"woff2\");\n}\n" },
    { context: "html", text: "<img alt=\"icon\" src=\"data:image/svg+xml;base64," + enc64("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\"><path d=\"M" + int(1, 20) + " " + int(1, 20) + "l" + int(1, 9) + " " + int(1, 9) + "z\" fill=\"#" + hex(6) + "\"/></svg>") + "\">" },
    { context: "json", text: JSON.stringify({ filename: "avatar.jpg", mime: "image/jpeg", data: "/9j/4AAQSkZJRgABAQ" + b64bytes(int(200, 500)) }) },
    { context: "html", text: "<link rel=\"icon\" href=\"data:image/gif;base64,R0lGODlhEAAQAI" + b64bytes(int(60, 200)) + "\">" }]) ],
  ["minified_js", () => { const id = (): string => rs(LO, 1) + (chance(0.5) ? rs(LO + UP, 1) : ""); const a = id(), b = id(), c = id(), d = id(), e = id();
    return pick([
      { context: "code:min-js", text: "!function(" + a + "," + b + "){\"object\"==typeof exports&&\"undefined\"!=typeof module?module.exports=" + b + "():\"function\"==typeof define&&define.amd?define(" + b + "):(" + a + "=\"undefined\"!=typeof globalThis?globalThis:" + a + "||self)." + cap(pick(WORDS)) + "=" + b + "()}(this,function(){\"use strict\";var " + c + "=function(" + d + "," + e + "){return " + d + ".map(function(t){return t[" + e + "]})};return{pluck:" + c + ",version:\"" + int(1, 9) + "." + int(0, 20) + "." + int(0, 9) + "\"}});" },
      { context: "code:min-js", text: "(self.webpackChunk_N_E=self.webpackChunk_N_E||[]).push([[" + int(100, 999) + "],{" + int(1000, 99999) + ":function(" + a + "," + b + "," + c + "){\"use strict\";" + c + ".d(" + b + ",{Z:function(){return " + d + "}});var " + e + "=" + c + "(" + int(1000, 99999) + ")," + d + "=function(){return(0," + e + ".jsx)(\"div\",{className:\"" + rs(LO, 6) + "_" + rs(AN, 5) + "\"})}}}]);" },
      { context: "code:min-js", text: "var " + a + "=Object.defineProperty," + b + "=(" + d + "," + e + ")=>{for(var t in " + e + ")" + a + "(" + d + ",t,{get:" + e + "[t],enumerable:!0})};const " + c + "=\"" + rs(LAN, 8) + "\";export{" + c + " as k,"+ b + " as _};" }]); }],
  ["sourcemap", () => { const seg = (): string => rs("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", int(4, 6)); const lines: string[] = []; for (let i = 0; i < int(4, 10); i++) lines.push(Array.from({ length: int(3, 9) }, seg).join(","));
    const json = JSON.stringify({ version: 3, file: "main.js", sources: ["../src/index.ts", "../src/util.ts"], names: ["render", "props", "state"], mappings: lines.join(";") });
    return chance(0.5) ? { context: "json:sourcemap", text: json } : { context: "code:js", text: "export{a as default};\n//# sourceMappingURL=data:application/json;base64," + enc64(json) }; }],
  ["long_identifiers", () => pick([
    { context: "code:java", text: "org.springframework.aop.framework.AbstractSingletonProxyFactoryBean\ncom.acme.billing.infrastructure.persistence.JpaInvoiceLineItemRepositoryAdapter" + int(1, 9) + "\n" },
    { context: "html", text: "<button class=\"Button_primary__" + rs(AN, 5) + " sc-" + rs(LO + UP, 6) + " inline-flex items-center justify-center rounded-md bg-indigo-600 px-3.5 py-2.5 text-sm font-semibold\">Save</button>" },
    { context: "terminal:k8s", text: "$ kubectl get pods\nNAME                        READY   STATUS    RESTARTS   AGE\napi-" + rs(LAN, 10) + "-" + rs(LAN, 5) + "    1/1     Running   0          3d\nworker-" + rs(LAN, 9) + "-" + rs(LAN, 5) + " 1/1     Running   2          3d\n" },
    { context: "html", text: "<div _ngcontent-ng-c" + digits(10) + " class=\"mat-mdc-card mdc-card\"></div>" },
    { context: "text", text: "module.vpc.aws_route_table_association.private[\"eu-central-1a\"]\nmodule.eks.aws_eks_node_group.this[\"general_purpose_" + int(1, 5) + "\"]\n" },
    { context: "code:python", text: "class TransformerEncoderLayerWithRotaryPositionalEmbeddingAndGatedLinearUnit" + int(1, 9) + "(nn.Module):\n    pass\n" }]) ],
  ["css_design_tokens", () => pick([
    { context: "css", text: ":root {\n  --color-primary-500: #" + hex(6) + ";\n  --color-gray-900: #" + hex(6) + ";\n  --shadow-lg: 0 10px 15px -3px rgba(0, 0, 0, 0." + int(1, 9) + ");\n}\n" },
    { context: "css", text: ".hero { background: linear-gradient(135deg, #" + hex(6) + " 0%, #" + hex(6) + " 50%, #" + hex(6) + " 100%); color: hsl(" + int(0, 359) + " 70% 40%); }" },
    { context: "json", text: JSON.stringify({ colors: { brand: { 50: "#" + hex(6), 500: "#" + hex(6), 900: "#" + hex(6) }, accent: "#" + hex(8) } }, null, 2) },
    { context: "code:swift", text: "static let brand = UIColor(red: 0x" + hex(2) + "/255, green: 0x" + hex(2) + "/255, blue: 0x" + hex(2) + "/255, alpha: 1)\n" }]) ],
  ["versions_timestamps", () => pick([
    { context: "json:package", text: JSON.stringify({ name: "web", version: int(0, 9) + "." + int(0, 30) + "." + int(0, 20), dependencies: { next: "15." + int(0, 5) + "." + int(0, 9), react: "19.0.0", zod: "^3.23." + int(0, 9) }, engines: { node: ">=20.11" } }, null, 2) },
    { context: "log", text: "[" + new Date(Date.UTC(2026, 10, int(1, 17), int(0, 23), int(0, 59), int(0, 59))).toISOString() + "] server listening on 0.0.0.0:" + pick([3000, 8080, 5173, 8443]) + " (pid " + int(1000, 65000) + ", build " + int(20260101, 20261117) + "." + int(1, 20) + ")\n" },
    { context: "http:headers", text: "Date: Tue, 17 Nov 2026 0" + int(0, 9) + ":" + int(10, 59) + ":13 GMT\nLast-Modified: Mon, " + int(10, 16) + " Nov 2026 22:01:44 GMT\nX-Response-Time: " + int(1, 900) + "ms\n" },
    { context: "json", text: JSON.stringify({ created_at: 1731832933000 + int(0, 99999999), updated_at: 1731832933000 + int(0, 99999999), ttl: 86400, port: 5432, retries: 3 }, null, 2) },
    { context: "terminal", text: "$ node -v && npm -v && python3 --version\nv24.11.1\n10.9." + int(0, 4) + "\nPython 3.12." + int(0, 9) + "\n" }]) ],
  ["urls_no_password", () => pick([
    wrapFile(".env", "DATABASE_URL=postgresql://" + pick(USERS) + "@" + pick(["localhost", "db.internal"]) + ":5432/" + pick(DBS) + "\nREDIS_URL=redis://localhost:6379/0\nAMQP_URL=amqp://rabbitmq:5672\n", "env_file"),
    { context: "json", text: JSON.stringify({ ConnectionStrings: { Default: "Server=sql.internal;Database=" + pick(DBS) + ";Integrated Security=true;TrustServerCertificate=True" } }, null, 2) },
    { context: "properties", text: "spring.datasource.url=jdbc:postgresql://db.internal:5432/" + pick(DBS) + "\nspring.datasource.username=app\n" },
    { context: "text", text: "git clone https://github.com/" + pick(["acme", "octo-org"]) + "/" + pick(["api", "web"]) + ".git\ngit remote add upstream git@github.com:acme/api.git\n" },
    { context: "url", text: "https://api.example.com/v1/users?page=" + int(1, 50) + "&per_page=50&sort=created_at&order=desc" },
    { context: "env_file", text: "MONGO_URL=mongodb://mongo:27017/" + pick(DBS) + "?replicaSet=rs0\nELASTICSEARCH_URL=http://es:9200\n" }]) ],
  ["doc_examples_aws", () => { const id = "AK" + "IAIOSFODNN7EXAMPLE"; const sk = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"; const id2 = "AK" + "IAI44QH8DHBEXAMPLE"; const sk2 = "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY"; const reg = pick(REGIONS); const prof = pick(["default", "dev", "example", "test-profile"]);
    return pick([
      { context: "file:aws-credentials", text: "[" + prof + "]\naws_access_key_id = " + id + "\naws_secret_access_key = " + sk + "\nregion = " + reg + "\n" },
      { context: "terminal", text: "$ aws configure --profile " + prof + "\nAWS Access Key ID [None]: " + id + "\nAWS Secret Access Key [None]: " + sk + "\nDefault region name [None]: " + reg + "\nDefault output format [None]: json\n" },
      { context: "markdown", text: "Example from the AWS docs (" + reg + "):\n" + FENCE + "\nexport AWS_ACCESS_KEY_ID=" + id2 + "\nexport AWS_SECRET_ACCESS_KEY=" + sk2 + "\n" + FENCE + "\n" },
      { context: "code:python", text: "# docs example, not real\nsession = boto3.Session(\n    aws_access_key_id=\"" + id + "\",\n    aws_secret_access_key=\"" + sk + "\",\n    region_name=\"" + reg + "\",\n)\n" }]); }],
  ["test_cards", () => { const card = pick(["4242424242424242", "4000056655665556", "5555555555554444", "2223003122003222", "378282246310005", "6011111111111117", "4111111111111111", "4000000000000002"]); const exp = int(1, 12) + "/" + int(27, 34);
    return pick([
      { context: "code:cypress", text: "cy.get('[data-testid=card-number]').type('" + card + "');\ncy.get('[data-testid=card-expiry]').type('" + exp + "');\ncy.get('[data-testid=card-cvc]').type('" + digits(3) + "');\n" },
      { context: "markdown", text: "| Card | Scenario |\n|---|---|\n| " + card + " | success |\n| 4000000000000002 | declined |\n" },
      { context: "json", text: JSON.stringify({ number: card, exp_month: int(1, 12), exp_year: int(2027, 2034), cvc: digits(3), note: "stripe test card" }, null, 2) }]); }],
  ["secret_manager_paths", () => pick([
    { context: "text", text: "arn:aws:secretsmanager:" + pick(REGIONS) + ":" + digits(12) + ":secret:prod/" + pick(DBS) + "/db-" + rs(AN, 6) + "\n" },
    { context: "terminal", text: "$ gcloud secrets versions access latest --secret=db-password --project=" + pick(["acme-prod", "shop-backend"]) + "-" + digits(6) + " > /dev/null\n" },
    { context: "terminal", text: "$ vault kv get -field=password secret/data/prod/" + pick(DBS) + "\n" },
    { context: "url", text: "https://kv-" + pick(["prod", "shared"]) + "-weu.vault.azure.net/secrets/db-password/" + hex(32) },
    { context: "yaml", text: "secrets:\n  - name: DB_PASSWORD\n    valueFrom: arn:aws:ssm:" + pick(REGIONS) + ":" + digits(12) + ":parameter/prod/app/db_password\n" },
    { context: "text", text: "projects/" + digits(12) + "/secrets/" + pick(["stripe-key", "jwt-secret", "db-password"]) + "/versions/" + int(1, 40) }]) ],
  ["k8s_secret_listing", () => { const n = pick(["db-credentials", "api-keys", "app-secrets", "registry-auth"]);
    return pick([
      { context: "terminal:k8s", text: "$ kubectl get secrets -n prod\nNAME                  TYPE                             DATA   AGE\n" + n.padEnd(22) + "Opaque                           " + int(1, 6) + "      " + int(1, 99) + "d\napi-tls               kubernetes.io/tls                2      " + int(1, 99) + "d\nregcred               kubernetes.io/dockerconfigjson   1      " + int(1, 99) + "d\n" },
      { context: "terminal:k8s", text: "$ kubectl describe secret " + n + " -n prod\nName:         " + n + "\nNamespace:    prod\nLabels:       app=api\nAnnotations:  <none>\n\nType:  Opaque\n\nData\n====\npassword:  " + int(12, 40) + " bytes\nusername:  " + int(3, 12) + " bytes\n" }]); }],
  ["encrypted_values", () => { const t = int(0, 2);
    if (t === 0) return wrapFile("secrets.enc.yaml", "db_password: ENC[AES256_GCM,data:" + b64bytes(int(10, 24)) + ",iv:" + b64bytes(32) + ",tag:" + b64bytes(16) + ",type:str]\nsops:\n    age:\n        - recipient: age1" + rs(BECH, 58) + "\n    lastmodified: \"2026-10-02T11:20:33Z\"\n    mac: ENC[AES256_GCM,data:" + b64bytes(32) + ",iv:" + b64bytes(32) + ",tag:" + b64bytes(16) + ",type:str]\n    version: 3.9.1\n", "yaml:sops");
    if (t === 1) { const l: string[] = []; for (let i = 0; i < int(5, 10); i++) l.push(hex(80)); return wrapFile("group_vars/prod/vault.yml", "$ANSIBLE_VAULT;1.1;AES256\n" + l.join("\n") + "\n", "ansible-vault"); }
    return wrapFile("k8s/sealed-secret.yaml", "apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: app\nspec:\n  encryptedData:\n    password: AgB" + b64bytes(int(400, 520)) + "\n", "yaml:sealed-secret"); }],
  ["crypto_public", () => pick([
    { context: "json", text: JSON.stringify({ from: "0x" + hex(40), to: "0x" + hex(40), transactionHash: "0x" + hex(64), blockHash: "0x" + hex(64), blockNumber: "0x" + hex(7), status: "0x1" }, null, 2) },
    { context: "env_file", text: "TREASURY_ADDRESS=0x" + hex(40) + "\nCHAIN_ID=" + pick([1, 10, 137, 8453]) + "\n" },
    { context: "text", text: "Payout address: bc1q" + rs(BECH, 38) + "\nWatch-only xpub: xpub6" + rs(B58, 106) + "\n" },
    { context: "log", text: "tx confirmed hash=0x" + hex(64) + " gasUsed=" + int(21000, 300000) + " block=" + int(18000000, 21000000) + "\n" }]) ],
  ["vendor_object_ids", () => pick([
    { context: "json", text: JSON.stringify({ id: "pi_3" + rs(AN, 23), object: "payment_intent", customer: "cus_" + rs(AN, 14), latest_charge: "ch_3" + rs(AN, 23), invoice: "in_1" + rs(AN, 23) }, null, 2) },
    { context: "json", text: JSON.stringify({ items: [{ price: "price_1" + rs(AN, 23), product: "prod_" + rs(AN, 14), subscription: "sub_1" + rs(AN, 23) }], event: "evt_1" + rs(AN, 23) }, null, 2) },
    { context: "json", text: JSON.stringify({ team: "T" + rs(UAN, 8), channel: "C" + rs(UAN, 10), user: "U" + rs(UAN, 10), ts: int(1700000000, 1799999999) + "." + digits(6) }, null, 2) },
    { context: "terminal", text: "$ aws ec2 describe-instances --query 'Reservations[].Instances[].InstanceId'\n[\n    \"i-0" + hex(16) + "\",\n    \"i-0" + hex(16) + "\"\n]\nvpc-0" + hex(16) + " sg-0" + hex(16) + " subnet-0" + hex(16) + "\n" },
    { context: "json", text: JSON.stringify({ guild_id: "1" + digits(18), channel_id: "1" + digits(18), message_id: "1" + digits(18) }, null, 2) },
    { context: "json", text: JSON.stringify({ node_id: "U_kgDO" + rs(AN, 8), login: "octo-" + rs(LO, 5), id: int(1000000, 99999999) }, null, 2) }]) ],
  ["hex_dumps_addresses", () => pick([
    { context: "terminal", text: "$ xxd -l 32 app.bin\n00000000: 7f45 4c46 0201 0100 0000 0000 0000 0000  .ELF............\n00000010: " + hex(4) + " " + hex(4) + " " + hex(4) + " " + hex(4) + " " + hex(4) + " " + hex(4) + " " + hex(4) + " " + hex(4) + "  ................\n" },
    { context: "log", text: "goroutine " + int(1, 900) + " [running]:\nmain.(*Server).handle(0xc000" + hex(6) + ", {0x" + hex(7) + ", 0xc000" + hex(6) + "})\n\t/app/server.go:" + int(10, 400) + " +0x" + hex(3) + "\n" },
    { context: "log", text: "<__main__.Worker object at 0x7f" + hex(10) + ">\nSegmentation fault at address 0x" + hex(12) + "\nException code: 0xc0000005\n" },
    { context: "text", text: "eth0: ether " + [hex(2), hex(2), hex(2), hex(2), hex(2), hex(2)].join(":") + "  inet6 2001:db8::" + hex(4) + ":" + hex(4) + "\n" },
    { context: "text", text: "HKEY_CLASSES_ROOT\\CLSID\\{" + uuid().toUpperCase() + "}\\InprocServer32\n" }]) ],
  ["model_and_image_tags", () => pick([
    { context: "json", text: JSON.stringify({ model: pick(["claude-sonnet-4-5-20250929", "gpt-4o-2024-08-06", "gemini-2.5-pro", "mistral-large-2411", "llama-3.3-70b-versatile"]), stream: true }, null, 2) },
    { context: "yaml:compose", text: "services:\n  db:\n    image: postgres:16." + int(0, 6) + "-alpine3.20\n  cache:\n    image: redis:7." + int(0, 4) + "." + int(0, 9) + "-bookworm\n" },
    { context: "yaml:helm", text: "dependencies:\n  - name: postgresql\n    version: 15.5." + int(0, 40) + "\n    repository: oci://registry-1.docker.io/bitnamicharts\n" },
    { context: "terminal:git", text: "$ git tag --sort=-v:refname | head -3\nv2." + int(10, 30) + "." + int(0, 9) + "\nv2." + int(0, 9) + "." + int(0, 9) + "\nv1." + int(0, 9) + ".0-rc." + int(1, 5) + "\n" }]) ],
  ["regex_validators", () => pick([
    { context: "code:js", text: "const PATTERNS = {\n  githubPat: /^gh[pousr]_[A-Za-z0-9]{36}$/,\n  slackBot: /^xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+$/,\n  awsKeyId: /^(AKIA|ASIA)[A-Z2-7]{16}$/,\n};\n" },
    { context: "code:python", text: "TOKEN_RE = re.compile(r\"^(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}$\")\nUUID_RE = re.compile(r\"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$\")\n" },
    { context: "code:go", text: "var hexKey = regexp.MustCompile(`^[0-9a-f]{" + pick([32, 40, 64]) + "}$`)\n" },
    { context: "yaml", text: "rules:\n  - id: generic-api-key\n    regex: '(?i)(api[_-]?key|token)\\s*[:=]\\s*[\"\\']?[a-z0-9]{" + pick([20, 32]) + ",}'\n" },
    (() => { const N = nv(); return { context: "code:ts", text: "const " + camel(N) + "Pattern = /^[A-Za-z0-9_-]{" + int(16, 64) + "," + int(65, 128) + "}$/;\nif (!" + camel(N) + "Pattern.test(value)) throw new Error(\"invalid " + N + " format\");\n" }; })(),
    (() => { const N = nv(); return { context: "code:python", text: "def validate_" + snake(N) + "(v: str) -> bool:\n    return re.fullmatch(r\"[0-9a-f]{" + pick([32, 40, 64]) + "}\", v) is not None and len(v) >= " + int(16, 64) + "\n" }; })(),
    (() => { const N = nv(); return { context: "json:schema", text: JSON.stringify({ type: "object", properties: { [camel(N)]: { type: "string", minLength: int(8, 40), pattern: "^[A-Za-z0-9_\\-]+$", writeOnly: true } }, required: [camel(N)] }, null, 2) }; })()]) ],
  ["llm_usage_tokens", () => pick([
    { context: "json", text: JSON.stringify({ id: "msg_01" + rs(AN, 22), type: "message", model: "claude-sonnet-4-5", stop_reason: "end_turn", usage: { input_tokens: int(10, 90000), output_tokens: int(10, 8000), cache_creation_input_tokens: int(0, 5000), cache_read_input_tokens: int(0, 50000) } }, null, 2) },
    { context: "json", text: JSON.stringify({ id: "chatcmpl-" + rs(AN, 29), object: "chat.completion", system_fingerprint: "fp_" + hex(10), usage: { prompt_tokens: int(10, 9000), completion_tokens: int(1, 4000), total_tokens: int(100, 13000) } }, null, 2) },
    { context: "http:headers", text: "x-ratelimit-limit-tokens: " + pick([150000, 2000000]) + "\nx-ratelimit-remaining-tokens: " + int(1000, 149000) + "\nx-ratelimit-reset-tokens: " + int(1, 59) + "s\nx-request-id: req_" + hex(32) + "\n" },
    { context: "http:headers", text: "anthropic-ratelimit-input-tokens-limit: 40000\nanthropic-ratelimit-input-tokens-remaining: " + int(0, 40000) + "\nanthropic-ratelimit-tokens-reset: 2026-11-17T09:" + int(10, 59) + ":00Z\nrequest-id: req_011" + rs(AN, 21) + "\n" }]) ],
  ["asset_manifest_hashes", () => pick([
    { context: "json", text: JSON.stringify({ "main.js": "/static/js/main." + hex(8) + ".js", "main.css": "/static/css/main." + hex(8) + ".css", "runtime.js": "/static/js/runtime." + hex(8) + ".js" }, null, 2) },
    { context: "html", text: "<script src=\"/_next/static/chunks/app/page-" + hex(16) + ".js\" async></script>\n<link rel=\"stylesheet\" href=\"/_next/static/css/" + hex(16) + ".css\">" },
    { context: "html", text: "<script type=\"module\" crossorigin src=\"/assets/index-" + rs(AN + "_-", 8) + ".js\"></script>" },
    { context: "html", text: "<link rel=\"stylesheet\" href=\"/assets/application-" + hex(64) + ".css\" data-turbo-track=\"reload\">" }]) ],
  ["jwks_public", () => pick([
    { context: "json:jwks", text: JSON.stringify({ keys: [{ kty: "RSA", use: "sig", kid: hex(16), alg: "RS256", n: b64urlBytes(256), e: "AQAB" }] }, null, 2) },
    { context: "json:jwks", text: JSON.stringify({ keys: [{ kty: "EC", crv: "P-256", kid: uuid(), use: "sig", x: b64urlBytes(32), y: b64urlBytes(32) }] }, null, 2) },
    { context: "json", text: JSON.stringify({ issuer: "https://auth.example.com", jwks_uri: "https://auth.example.com/.well-known/jwks.json", token_endpoint: "https://auth.example.com/oauth/token", id_token_signing_alg_values_supported: ["RS256"] }, null, 2) }]) ],
  ["git_lfs_pointer", () => wrapFile(pick(["assets/hero.mp4", "models/weights.bin", "data/train.parquet"]), "version https://git-lfs.github.com/spec/v1\noid sha256:" + hex(64) + "\nsize " + int(10000, 900000000) + "\n", "git-lfs")],
  ["auth_config_nonsecret", () => pick([
    { context: "code:python", text: "AUTH_PASSWORD_VALIDATORS = [\n    {\"NAME\": \"django.contrib.auth.password_validation.MinimumLengthValidator\", \"OPTIONS\": {\"min_length\": " + int(8, 14) + "}},\n    {\"NAME\": \"django.contrib.auth.password_validation.CommonPasswordValidator\"},\n]\nPASSWORD_HASHERS = [\"django.contrib.auth.hashers.Argon2PasswordHasher\"]\n" },
    { context: "properties", text: "jwt.expiration=" + pick([86400000, 3600000]) + "\njwt.header=Authorization\njwt.prefix=Bearer \nsecurity.password.bcrypt-strength=" + int(10, 14) + "\n" },
    { context: "code:ts", text: "export const authOptions: NextAuthOptions = {\n  session: { strategy: \"jwt\", maxAge: 30 * 24 * 60 * 60 },\n  secret: process.env.NEXTAUTH_SECRET,\n  providers: [GitHub({ clientId: process.env.GITHUB_ID!, clientSecret: process.env.GITHUB_SECRET! })],\n};\n" },
    { context: "yaml", text: "oauth2:\n  grant_type: client_credentials\n  token_endpoint_auth_method: client_secret_basic\n  access_token_lifetime: " + pick([300, 900, 3600]) + "\n  refresh_token_rotation: true\n" },
    { context: "json", text: JSON.stringify({ passwordPolicy: { minLength: int(8, 16), requireUppercase: chance(0.5), requireSymbols: chance(0.5), maxAgeDays: pick([30, 60, 90, 180]), historySize: int(3, 12) }, mfa: pick(["required", "optional"]) }, null, 2) },
    { context: "yaml", text: "session:\n  cookie_name: " + pick(["sid", "__Host-session", "app_session"]) + "\n  ttl_minutes: " + int(15, 720) + "\n  secure: true\n  same_site: " + pick(["lax", "strict"]) + "\napi_keys:\n  header: " + pick(["X-API-Key", "Authorization"]) + "\n  rotation_days: " + int(30, 365) + "\n" }]) ],
  ["ci_cache_keys", () => pick([
    { context: "log:ci", text: "Cache restored successfully\nCache restored from key: node-cache-Linux-x64-npm-" + hex(64) + "\n" },
    { context: "yaml:ci", text: "- uses: actions/cache@v4\n  with:\n    path: ~/.cache/pip\n    key: ${{ runner.os }}-pip-${{ hashFiles('**/requirements.txt') }}\n" },
    { context: "log:ci", text: "Build cache key for task ':app:compileJava' is " + hex(32) + "\nTask :app:compileJava FROM-CACHE\n" },
    { context: "log:ci", text: "• Packages in scope: web, api\n" + pick(["web", "api"]) + ":build: cache hit, replaying logs " + hex(16) + "\n" }]) ],
];
const NEG_PER_KIND = 36;

function buildNegatives(): BlindNegative[] {
  const out: BlindNegative[] = [];
  const seen = new Set<string>();
  for (const [kind, gen] of NEG) {
    let n = 0;
    for (let tries = 0; n < NEG_PER_KIND && tries < NEG_PER_KIND * 15; tries++) {
      const r = gen();
      if (seen.has(r.text)) continue;
      seen.add(r.text);
      out.push({ id: "n-" + kind + "-" + String(n).padStart(2, "0"), kind, context: r.context, text: r.text });
      n++;
    }
  }
  return out;
}

// ───────────────────────── public API ─────────────────────────
export function buildBlindSet(): { positives: BlindPositive[]; negatives: BlindNegative[] } {
  R = mulberry32(SEED);
  FORMATS.length = 0;
  registerFormats();
  const positives = buildPositives();
  R = mulberry32(SEED ^ 0x5bd1e995);
  const negatives = buildNegatives();
  return { positives, negatives };
}
export function listFormats(): FormatInfo[] {
  if (!FORMATS.length || !FORMATS[0].contexts.length) buildBlindSet();
  return FORMATS.map((f) => ({ service: f.service, format: f.format, prefixless: f.prefixless, kind: f.kind, source: f.source, approx: f.approx, contexts: f.contexts.slice() }));
}

if (process.argv[1] && /blind-set\.ts$/.test(process.argv[1])) {
  const s = buildBlindSet();
  console.log("formats:", FORMATS.length, "positives:", s.positives.length, "negatives:", s.negatives.length);
}
