import os from "node:os";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  preflightSolanaMint,
  preflightSolanaProgram,
  preflightSolanaWallet
} from "../solana/preflight.js";
import type { FetchLike } from "../solana/rpc.js";
import {
  buildSolanaPayUrl,
  createSolanaX402Challenge,
  FileReplayStore,
  MemoryReplayStore,
  ReplayStore,
  verifySolanaX402Payment
} from "../x402/index.js";
import { scanRepoForSolanaSecrets } from "../audit/keypair-guard.js";
import { evaluatePqReadiness } from "../pq/index.js";

export interface McpServerDeps {
  fetchImpl?: FetchLike;
  replayStore?: ReplayStore;
  nowUnix?: () => number;
}

const networkSchema = z
  .enum(["mainnet-beta", "devnet", "testnet"])
  .default("mainnet-beta");

const httpRpcUrlSchema = z
  .string()
  .url()
  .refine(
    (u) => {
      try {
        const parsed = new URL(u);
        return parsed.protocol === "https:" || parsed.protocol === "http:";
      } catch {
        return false;
      }
    },
    { message: "rpcUrl must use http:// or https:// protocol." }
  );

export function validateSafeReplayFilePath(filePath: string): string {
  if (!filePath || typeof filePath !== "string") {
    throw new Error("replayFilePath must be a non-empty string.");
  }
  const segments = filePath.split(/[\\/]+/);
  if (segments.includes("..")) {
    throw new Error("replayFilePath must not contain '..' path traversal segments.");
  }
  if (!filePath.toLowerCase().endsWith(".json")) {
    throw new Error("replayFilePath must end with .json.");
  }
  const resolved = path.resolve(filePath);
  const allowedRoots = [path.resolve(process.cwd()), path.resolve(os.tmpdir())];
  const insideAllowed = allowedRoots.some((root) => {
    const rel = path.relative(root, resolved);
    return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
  });
  if (!insideAllowed) {
    throw new Error(
      "replayFilePath must stay inside the current working directory or system temp directory."
    );
  }
  return resolved;
}

function jsonResult(payload: unknown, isError = false) {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify(payload, null, 2)
      }
    ],
    isError
  };
}

export function createSolanaPreflightMcpServer(
  deps: McpServerDeps = {}
): McpServer {
  const server = new McpServer({
    name: "sol-agent-preflight",
    version: "0.1.0"
  });

  const defaultReplayStore = deps.replayStore ?? new MemoryReplayStore();

  server.tool(
    "sol_preflight_mint",
    "Inspect a Solana SPL Token or Token-2022 mint account for decimals, supply, active mintAuthority/freezeAuthority, and Token-2022 extensions (PermanentDelegate, TransferFee, NonTransferable, TransferHook).",
    {
      mint: z.string().min(1).describe("Base58 Solana SPL or Token-2022 mint address"),
      network: networkSchema.describe("Solana cluster (mainnet-beta, devnet, testnet)"),
      rpcUrl: httpRpcUrlSchema.optional().describe("Optional custom Solana HTTP/HTTPS JSON-RPC URL")
    },
    async ({ mint, network, rpcUrl }) => {
      try {
        const report = await preflightSolanaMint(mint, {
          network,
          rpcUrl,
          fetchImpl: deps.fetchImpl
        });
        return jsonResult(report, report.verdict === "FAIL");
      } catch (err) {
        return jsonResult(
          { error: err instanceof Error ? err.message : String(err) },
          true
        );
      }
    }
  );

  server.tool(
    "sol_preflight_program",
    "Verify a Solana program is executable and inspect BPF Loader Upgradeable programdata authority and deploy slot.",
    {
      programId: z.string().min(1).describe("Base58 Solana program public key"),
      network: networkSchema.describe("Solana cluster (mainnet-beta, devnet, testnet)"),
      rpcUrl: httpRpcUrlSchema.optional().describe("Optional custom Solana HTTP/HTTPS JSON-RPC URL")
    },
    async ({ programId, network, rpcUrl }) => {
      try {
        const report = await preflightSolanaProgram(programId, {
          network,
          rpcUrl,
          fetchImpl: deps.fetchImpl
        });
        return jsonResult(report, report.verdict === "FAIL");
      } catch (err) {
        return jsonResult(
          { error: err instanceof Error ? err.message : String(err) },
          true
        );
      }
    }
  );

  server.tool(
    "sol_preflight_wallet",
    "Check a Solana wallet address validity, SOL gas/rent readiness, and SPL USDC balance.",
    {
      wallet: z.string().min(1).describe("Base58 Solana wallet public key"),
      network: networkSchema.describe("Solana cluster (mainnet-beta, devnet, testnet)"),
      minSol: z.number().min(0).optional().describe("Minimum recommended SOL balance (default 0.005)"),
      minUsdc: z.number().min(0).optional().describe("Minimum required USDC balance (default 0)"),
      usdcMint: z.string().optional().describe("Optional custom SPL token mint to check instead of cluster USDC"),
      rpcUrl: httpRpcUrlSchema.optional().describe("Optional custom Solana HTTP/HTTPS JSON-RPC URL")
    },
    async ({ wallet, network, minSol, minUsdc, usdcMint, rpcUrl }) => {
      try {
        const report = await preflightSolanaWallet(wallet, {
          network,
          minSol,
          minUsdc,
          usdcMint,
          rpcUrl,
          fetchImpl: deps.fetchImpl
        });
        return jsonResult(report, report.verdict === "FAIL");
      } catch (err) {
        return jsonResult(
          { error: err instanceof Error ? err.message : String(err) },
          true
        );
      }
    }
  );

  server.tool(
    "sol_x402_challenge",
    "Generate a Solana x402 HTTP 402 Payment Required challenge payload, headers, and Solana Pay URL.",
    {
      recipient: z.string().min(1).describe("Recipient Solana wallet pubkey"),
      minAmountAtomic: z.string().min(1).describe("Minimum required payment amount in atomic units (lamports or token base units)"),
      asset: z.string().optional().describe('"SOL" or SPL token mint address (defaults to cluster USDC)'),
      decimals: z.number().int().min(0).max(18).optional().describe("Token decimals (defaults to 9 for SOL, 6 for USDC)"),
      network: networkSchema.describe("Solana cluster (mainnet-beta, devnet, testnet)"),
      resource: z.string().optional().describe("HTTP resource path protected by x402"),
      description: z.string().optional().describe("Human-readable payment description"),
      reference: z.string().optional().describe("Optional Solana Pay reference pubkey"),
      maxTxAgeSeconds: z.number().int().positive().optional().describe("Max accepted transaction age in seconds (default 300)")
    },
    async (args) => {
      try {
        const challenge = createSolanaX402Challenge(args);
        return jsonResult(challenge, false);
      } catch (err) {
        return jsonResult(
          { error: err instanceof Error ? err.message : String(err) },
          true
        );
      }
    }
  );

  server.tool(
    "sol_x402_verify",
    "Verify a confirmed Solana transaction signature for x402 payment settlement (SPL transfer/transferChecked or native SOL transfer, destination, mint, amount, blockTime freshness, and replay protection).",
    {
      signature: z.string().min(1).describe("Base58 Solana transaction signature"),
      expectedRecipient: z.string().min(1).describe("Expected recipient wallet pubkey"),
      minAmountAtomic: z.string().min(1).describe("Minimum required atomic amount"),
      asset: z.string().optional().describe('"SOL" or SPL mint address (defaults to cluster USDC)'),
      expectedReference: z.string().optional().describe("Optional Solana Pay reference pubkey required in accountKeys"),
      maxTxAgeSeconds: z.number().int().positive().optional().describe("Max accepted tx age in seconds (default 300)"),
      replayFilePath: z.string().optional().describe("Optional file path for crash-safe persistent replay store"),
      network: networkSchema.describe("Solana cluster (mainnet-beta, devnet, testnet)"),
      rpcUrl: httpRpcUrlSchema.optional().describe("Optional custom Solana HTTP/HTTPS JSON-RPC URL")
    },
    async (args) => {
      try {
        const replayStore = args.replayFilePath
          ? new FileReplayStore(validateSafeReplayFilePath(args.replayFilePath))
          : defaultReplayStore;
        const result = await verifySolanaX402Payment({
          signature: args.signature,
          expectedRecipient: args.expectedRecipient,
          minAmountAtomic: args.minAmountAtomic,
          asset: args.asset,
          expectedReference: args.expectedReference,
          maxTxAgeSeconds: args.maxTxAgeSeconds,
          network: args.network,
          rpcUrl: args.rpcUrl,
          replayStore,
          nowUnix: deps.nowUnix ? deps.nowUnix() : undefined,
          fetchImpl: deps.fetchImpl
        });
        return jsonResult(result, !result.valid);
      } catch (err) {
        return jsonResult(
          { error: err instanceof Error ? err.message : String(err) },
          true
        );
      }
    }
  );

  server.tool(
    "sol_build_pay_url",
    "Build a spec-compliant Solana Pay transfer request URL (solana:<recipient>?amount=...&spl-token=...&reference=...).",
    {
      recipient: z.string().min(1).describe("Recipient Solana wallet pubkey"),
      amount: z.string().optional().describe("Decimal transfer amount (e.g. 1.5)"),
      splToken: z.string().optional().describe("Optional SPL token mint address"),
      references: z.array(z.string()).optional().describe("Optional array of reference pubkeys"),
      label: z.string().optional().describe("Merchant or agent display label"),
      message: z.string().optional().describe("Payment message"),
      memo: z.string().optional().describe("On-chain SPL memo text")
    },
    async (args) => {
      try {
        const url = buildSolanaPayUrl(args);
        return jsonResult({ url, recipient: args.recipient, splToken: args.splToken ?? "SOL" }, false);
      } catch (err) {
        return jsonResult(
          { error: err instanceof Error ? err.message : String(err) },
          true
        );
      }
    }
  );

  server.tool(
    "sol_scan_repo_secrets",
    "Scan a local repository or file for leaked Solana 64-byte JSON keypair arrays, Base58 private keys, mnemonics, and .env RPC/wallet misconfigurations.",
    {
      path: z.string().min(1).describe("Directory or file path to scan"),
      ignoreDirs: z.array(z.string()).optional().describe("Additional directory names to ignore")
    },
    async ({ path: targetPath, ignoreDirs }) => {
      try {
        const report = scanRepoForSolanaSecrets(targetPath, { ignoreDirs });
        return jsonResult(report, report.verdict === "FAIL");
      } catch (err) {
        return jsonResult(
          { error: err instanceof Error ? err.message : String(err) },
          true
        );
      }
    }
  );

  server.tool(
    "sol_pq_readiness",
    "Evaluate post-quantum readiness for a Solana Ed25519 wallet, BPF Loader upgrade authority, or x402 integration and return a deterministic PASS/WARN/FAIL score and migration guidance.",
    {
      address: z.string().optional(),
      chain: z.string().default("solana-mainnet"),
      outboundTxCount: z.number().int().nonnegative().default(0),
      isSmartAccount: z.boolean().default(false),
      staticUpgradeAdmin: z.boolean().default(false),
      hardcodedEcrecoverOrBn254: z.boolean().default(false),
      hasHybridReceipts: z.boolean().default(false),
      hasCbom: z.boolean().default(false),
      tlsHybridKex: z.boolean().default(false)
    },
    async (args) => {
      const report = evaluatePqReadiness({ ...args, chain: args.chain ?? "solana-mainnet" });
      return jsonResult(report, report.pqReadiness === "FAIL");
    }
  );

  return server;
}

export async function runStdioMcpServer(deps: McpServerDeps = {}): Promise<void> {
  const server = createSolanaPreflightMcpServer(deps);
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
