import fs from "node:fs";
import path from "node:path";
import { isValidBase58Keypair64 } from "../solana/rpc.js";
import type { Verdict } from "../solana/preflight.js";

export type FindingSeverity = "CRITICAL" | "HIGH" | "WARN";

export interface SecretFinding {
  severity: FindingSeverity;
  ruleId: string;
  file: string;
  line: number;
  message: string;
  redactedPreview: string;
  remediation: string;
}

export interface SecretScanReport {
  kind: "secret_scan";
  verdict: Verdict;
  rootDir: string;
  filesScanned: number;
  findings: SecretFinding[];
  summary: string;
}

export interface RepoScanOptions {
  ignoreDirs?: string[];
  maxFileBytes?: number;
}

const DEFAULT_IGNORE_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".next",
  "target",
  "coverage",
  ".turbo",
  ".vercel"
]);

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".gz",
  ".tar",
  ".wasm",
  ".so",
  ".dll",
  ".exe",
  ".woff",
  ".woff2",
  ".mp4",
  ".mp3"
]);

function redactSecret(value: string): string {
  const clean = value.replace(/\s+/g, " ").trim();
  if (clean.length <= 12) return "***REDACTED***";
  return `${clean.slice(0, 6)}...${clean.slice(-4)} (len=${clean.length})`;
}

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isExampleFile(filePath: string): boolean {
  const base = path.basename(filePath).toLowerCase();
  return (
    base.includes(".example") ||
    base.includes(".sample") ||
    base.includes(".template")
  );
}

export function scanTextForSolanaSecrets(
  text: string,
  filePath = "<memory>"
): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const example = isExampleFile(filePath);

  // 1. Detect Solana 64-byte JSON keypair arrays: [n0, n1, ..., n63] where each 0 <= n <= 255
  const arrayRegex = /\[\s*(?:\d{1,3}\s*,\s*){63}\d{1,3}\s*\]/g;
  let match: RegExpExecArray | null;
  while ((match = arrayRegex.exec(text)) !== null) {
    const raw = match[0];
    const nums = raw
      .slice(1, -1)
      .split(",")
      .map((s) => Number(s.trim()));
    if (
      nums.length === 64 &&
      nums.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
    ) {
      // Avoid flagging all-zero dummy placeholders like [0, 0, ..., 0]
      const uniqueBytes = new Set(nums).size;
      if (uniqueBytes >= 4) {
        findings.push({
          severity: "CRITICAL",
          ruleId: "SOL_JSON_KEYPAIR_64",
          file: filePath,
          line: lineNumberAt(text, match.index),
          message:
            "Leaked 64-byte Solana JSON keypair array detected (solana-keygen format).",
          redactedPreview: `[${nums[0]}, ${nums[1]}, ... <60 bytes redacted> ..., ${nums[62]}, ${nums[63]}]`,
          remediation:
            "Remove the keypair array immediately, rotate the wallet key, and load secrets from KMS or runtime env outside git."
        });
      }
    }
  }

  // 2. Detect Base58 64-byte Solana private keys in env or code assignments
  const b58KeyRegex =
    /(?:SOLANA_PRIVATE_KEY|PRIVATE_KEY|SECRET_KEY|WALLET_SECRET|PAYER_SECRET|PAYER_PRIVATE_KEY|KEYPAIR_BASE58|SIGNER_SECRET)\s*[:=]\s*["']?([1-9A-HJ-NP-Za-km-z]{80,92})["']?/gi;
  while ((match = b58KeyRegex.exec(text)) !== null) {
    const candidate = match[1];
    if (isValidBase58Keypair64(candidate)) {
      findings.push({
        severity: "CRITICAL",
        ruleId: "SOL_BASE58_PRIVATE_KEY",
        file: filePath,
        line: lineNumberAt(text, match.index),
        message: "Leaked Base58-encoded 64-byte Solana private key detected.",
        redactedPreview: redactSecret(candidate),
        remediation:
          "Revoke and rotate this keypair immediately; never commit base58 private keys in source or .env files."
      });
    }
  }

  // 3. Detect 12-word or 24-word mnemonic phrases in env or code assignments
  const mnemonicRegex =
    /(?:MNEMONIC|SEED_PHRASE|RECOVERY_PHRASE|WALLET_SEED)\s*[:=]\s*["']([a-z]+(?:\s+[a-z]+){11}(?:\s+[a-z]+){0,12})["']/gi;
  while ((match = mnemonicRegex.exec(text)) !== null) {
    const words = match[1].trim().split(/\s+/);
    if ((words.length === 12 || words.length === 24) && !example) {
      findings.push({
        severity: "CRITICAL",
        ruleId: "SOL_MNEMONIC_PHRASE",
        file: filePath,
        line: lineNumberAt(text, match.index),
        message: `Leaked ${words.length}-word wallet mnemonic phrase detected.`,
        redactedPreview: `${words[0]} ${words[1]} ... <${words.length - 3} words redacted> ... ${words[words.length - 1]}`,
        remediation:
          "Remove the seed phrase from the repository and migrate funds to a fresh hardware or KMS-backed wallet."
      });
    }
  }

  // 4. Detect embedded RPC provider API keys (Helius, Alchemy, QuickNode, Triton)
  if (!example) {
    const rpcSecretRegex =
      /(https?:\/\/[^\s"'`]*(?:helius-rpc\.com\/\?api-key=[A-Za-z0-9_-]{12,}|alchemy\.com\/v2\/[A-Za-z0-9_-]{16,}|quiknode\.pro\/[a-fA-F0-9]{20,}))/gi;
    while ((match = rpcSecretRegex.exec(text)) !== null) {
      const fullUrl = match[1];
      if (
        fullUrl.includes("YOUR_") ||
        fullUrl.includes("REPLACE_") ||
        fullUrl.includes("xxx")
      ) {
        continue;
      }
      findings.push({
        severity: "HIGH",
        ruleId: "SOL_RPC_API_KEY_LEAK",
        file: filePath,
        line: lineNumberAt(text, match.index),
        message: "Solana RPC URL with embedded provider API key detected.",
        redactedPreview: redactSecret(fullUrl),
        remediation:
          "Inject RPC credentials via runtime environment variables instead of committing keyed RPC URLs."
      });
    }
  }

  // 5. Detect insecure plain HTTP RPC endpoints (non-localhost) in .env / config
  const baseName = path.basename(filePath).toLowerCase();
  const isEnvOrConfig =
    baseName.startsWith(".env") ||
    baseName.endsWith(".env") ||
    baseName.endsWith(".json") ||
    baseName.endsWith(".toml") ||
    baseName.endsWith(".yaml") ||
    baseName.endsWith(".yml");

  if (isEnvOrConfig && !example) {
    const httpRpcRegex =
      /(?:SOLANA_RPC_URL|RPC_URL|SOLANA_RPC)\s*[:=]\s*["']?(http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0)[^\s"'`]+)["']?/gi;
    while ((match = httpRpcRegex.exec(text)) !== null) {
      findings.push({
        severity: "HIGH",
        ruleId: "SOL_INSECURE_HTTP_RPC",
        file: filePath,
        line: lineNumberAt(text, match.index),
        message:
          "Non-localhost Solana RPC URL uses plaintext http:// instead of https://.",
        redactedPreview: match[1],
        remediation:
          "Switch to an HTTPS RPC endpoint to prevent MITM tampering of blockhashes and transaction responses."
      });
    }

    const publicMainnetRegex =
      /(?:SOLANA_RPC_URL|RPC_URL|SOLANA_RPC)\s*[:=]\s*["']?(https:\/\/api\.mainnet-beta\.solana\.com\/?)["']?/gi;
    while ((match = publicMainnetRegex.exec(text)) !== null) {
      findings.push({
        severity: "WARN",
        ruleId: "SOL_PUBLIC_MAINNET_RPC_IN_ENV",
        file: filePath,
        line: lineNumberAt(text, match.index),
        message:
          "Public rate-limited Solana Mainnet RPC configured in env file.",
        redactedPreview: match[1],
        remediation:
          "Use a dedicated Mainnet RPC provider with failover for production agents to avoid 429 rate-limit drops."
      });
    }
  }

  return findings;
}

export function scanRepoForSolanaSecrets(
  rootDir: string,
  options: RepoScanOptions = {}
): SecretScanReport {
  const resolvedRoot = path.resolve(rootDir);
  const ignoreDirs = new Set([
    ...DEFAULT_IGNORE_DIRS,
    ...(options.ignoreDirs ?? [])
  ]);
  const maxFileBytes = options.maxFileBytes ?? 512 * 1024;
  const findings: SecretFinding[] = [];
  let filesScanned = 0;

  if (!fs.existsSync(resolvedRoot)) {
    return {
      kind: "secret_scan",
      verdict: "FAIL",
      rootDir: resolvedRoot,
      filesScanned: 0,
      findings: [
        {
          severity: "HIGH",
          ruleId: "SCAN_PATH_NOT_FOUND",
          file: resolvedRoot,
          line: 0,
          message: `Target scan path does not exist: ${resolvedRoot}`,
          redactedPreview: "",
          remediation: "Pass a valid directory or file path."
        }
      ],
      summary: `Secret scan FAILED: path ${resolvedRoot} does not exist.`
    };
  }

  const stat = fs.statSync(resolvedRoot);
  if (stat.isFile()) {
    const content = fs.readFileSync(resolvedRoot, "utf8");
    filesScanned = 1;
    findings.push(...scanTextForSolanaSecrets(content, resolvedRoot));
  } else {
    // Check .gitignore hygiene for keypair files if this is a repo root
    const gitignorePath = path.join(resolvedRoot, ".gitignore");
    if (fs.existsSync(gitignorePath)) {
      const gi = fs.readFileSync(gitignorePath, "utf8");
      const ignoresKeypairs =
        gi.includes("id.json") || gi.includes("keypair.json");
      if (!ignoresKeypairs) {
        findings.push({
          severity: "WARN",
          ruleId: "SOL_GITIGNORE_MISSING_KEYPAIR",
          file: ".gitignore",
          line: 1,
          message:
            ".gitignore does not explicitly ignore Solana keypair files (id.json / *-keypair.json).",
          redactedPreview: ".gitignore",
          remediation:
            "Add `id.json` and `*-keypair.json` to .gitignore to prevent accidental keypair commits."
        });
      }
    }

    const walk = (dir: string) => {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (ignoreDirs.has(entry.name)) continue;
          walk(fullPath);
        } else if (entry.isFile()) {
          const ext = path.extname(entry.name).toLowerCase();
          if (BINARY_EXTENSIONS.has(ext)) continue;

          const relPath = path.relative(resolvedRoot, fullPath);
          const lowerName = entry.name.toLowerCase();

          if (
            lowerName === "id.json" ||
            lowerName.endsWith("-keypair.json") ||
            lowerName === "keypair.json"
          ) {
            findings.push({
              severity: "HIGH",
              ruleId: "SOL_KEYPAIR_FILENAME_PRESENT",
              file: relPath,
              line: 1,
              message: `Solana keypair filename "${entry.name}" found inside repository directory.`,
              redactedPreview: relPath,
              remediation:
                "Move keypair JSON files out of the workspace and add them to .gitignore."
            });
          }

          let fileStat: fs.Stats;
          try {
            fileStat = fs.statSync(fullPath);
          } catch {
            continue;
          }
          if (fileStat.size > maxFileBytes) continue;

          let text: string;
          try {
            text = fs.readFileSync(fullPath, "utf8");
          } catch {
            continue;
          }
          if (text.includes("\0")) continue;

          filesScanned++;
          findings.push(...scanTextForSolanaSecrets(text, relPath));
        }
      }
    };

    walk(resolvedRoot);
  }

  const hasCriticalOrHigh = findings.some(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
  );
  const hasWarn = findings.some((f) => f.severity === "WARN");
  const verdict: Verdict = hasCriticalOrHigh
    ? "FAIL"
    : hasWarn
      ? "WARN"
      : "PASS";

  const summary =
    verdict === "PASS"
      ? `Scanned ${filesScanned} file(s): PASS (0 Solana secret or config issues).`
      : `Scanned ${filesScanned} file(s): ${verdict} (${findings.length} finding(s): ${findings.filter((f) => f.severity === "CRITICAL").length} critical, ${findings.filter((f) => f.severity === "HIGH").length} high, ${findings.filter((f) => f.severity === "WARN").length} warn).`;

  return {
    kind: "secret_scan",
    verdict,
    rootDir: resolvedRoot,
    filesScanned,
    findings,
    summary
  };
}
