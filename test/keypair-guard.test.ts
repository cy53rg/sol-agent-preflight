import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  scanRepoForSolanaSecrets,
  scanTextForSolanaSecrets
} from "../src/audit/keypair-guard.js";

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function makeBase58Bytes64(seed: number): string {
  const bytes = new Uint8Array(64);
  for (let i = 0; i < 64; i++) bytes[i] = (seed + i * 13) % 256;
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  const digits: number[] = [0];
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  return (
    "1".repeat(zeros) +
    digits
      .reverse()
      .map((d) => BASE58[d])
      .join("")
  );
}

describe("Solana Keypair & Config Secret Scanner", () => {
  it("detects leaked 64-byte Solana JSON keypair arrays and redacts secret bytes", () => {
    const keyBytes = Array.from({ length: 64 }, (_, i) => (i * 19 + 7) % 256);
    const leaked = `const wallet = ${JSON.stringify(keyBytes)};\n`;
    const findings = scanTextForSolanaSecrets(leaked, "src/wallet.ts");

    expect(findings.some((f) => f.ruleId === "SOL_JSON_KEYPAIR_64")).toBe(true);
    const hit = findings.find((f) => f.ruleId === "SOL_JSON_KEYPAIR_64")!;
    expect(hit.severity).toBe("CRITICAL");
    expect(hit.redactedPreview).toContain("<60 bytes redacted>");
  });

  it("detects base58 64-byte private keys and RPC API key leaks", () => {
    const fakeKey = makeBase58Bytes64(42);
    const fakeHeliusUrl = `https://mainnet.helius-rpc.com/?api-key=${"abcd" + "1234efgh5678ijkl"}`;
    const envContent = [
      `SOLANA_PRIVATE_KEY="${fakeKey}"`,
      `SOLANA_RPC_URL="${fakeHeliusUrl}"`,
      `RPC_URL="http://203.0.113.10:8899"`
    ].join("\n");

    const findings = scanTextForSolanaSecrets(envContent, ".env");
    expect(findings.some((f) => f.ruleId === "SOL_BASE58_PRIVATE_KEY")).toBe(true);
    expect(findings.some((f) => f.ruleId === "SOL_RPC_API_KEY_LEAK")).toBe(true);
    expect(findings.some((f) => f.ruleId === "SOL_INSECURE_HTTP_RPC")).toBe(true);
    // Ensure full key is never echoed in redactedPreview
    for (const f of findings) {
      expect(f.redactedPreview).not.toContain(fakeKey);
    }
  });

  it("scans a repository directory, flags id.json, and returns PASS on clean repos", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sol-scan-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, ".gitignore"),
        "node_modules/\nid.json\n*-keypair.json\n"
      );
      fs.writeFileSync(
        path.join(tmpDir, "index.ts"),
        "export const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';\n"
      );

      const cleanReport = scanRepoForSolanaSecrets(tmpDir);
      expect(cleanReport.verdict).toBe("PASS");
      expect(cleanReport.findings).toHaveLength(0);

      // Now drop a leaked id.json file
      const keyBytes = Array.from({ length: 64 }, (_, i) => (i * 11 + 3) % 256);
      fs.writeFileSync(path.join(tmpDir, "id.json"), JSON.stringify(keyBytes));

      const dirtyReport = scanRepoForSolanaSecrets(tmpDir);
      expect(dirtyReport.verdict).toBe("FAIL");
      expect(dirtyReport.findings.some((f) => f.ruleId === "SOL_KEYPAIR_FILENAME_PRESENT")).toBe(true);
      expect(dirtyReport.findings.some((f) => f.ruleId === "SOL_JSON_KEYPAIR_64")).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
