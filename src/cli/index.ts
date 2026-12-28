#!/usr/bin/env node
import {
  preflightSolanaMint,
  preflightSolanaProgram,
  preflightSolanaWallet
} from "../solana/preflight.js";
import type { SolanaNetwork } from "../solana/rpc.js";
import {
  buildSolanaPayUrl,
  createSolanaX402Challenge,
  FileReplayStore,
  verifySolanaX402Payment
} from "../x402/index.js";
import { scanRepoForSolanaSecrets } from "../audit/keypair-guard.js";
import { runStdioMcpServer } from "../mcp/server.js";

const VERSION = "0.1.0";

const BOOLEAN_FLAGS = new Set(["json", "help", "h", "version", "v"]);

function printHelp(): void {
  const help = `sol-agent-preflight v${VERSION}
Zero-custody Solana preflight verifier, x402 + Solana Pay rail, secret scanner, and MCP server.

Usage:
  sol-agent-preflight mint <mintAddress> [--network mainnet-beta|devnet|testnet] [--rpc <url>] [--json]
  sol-agent-preflight program <programId> [--network mainnet-beta|devnet|testnet] [--rpc <url>] [--json]
  sol-agent-preflight wallet <walletAddress> [--network mainnet-beta|devnet|testnet] [--min-sol 0.005] [--min-usdc 0] [--rpc <url>] [--json]
  sol-agent-preflight pay-url --recipient <addr> [--amount <decimal>] [--spl-token <mint>] [--reference <addr> ...] [--label <text>] [--message <text>] [--memo <text>]
  sol-agent-preflight x402-challenge --recipient <addr> --amount <atomic> [--asset SOL|<mint>] [--decimals 6] [--network mainnet-beta|devnet] [--resource /api/pay]
  sol-agent-preflight x402-verify --signature <sig> --recipient <addr> --min-amount <atomic> [--asset SOL|<mint>] [--reference <addr>] [--max-age 300] [--replay-file <path>] [--network mainnet-beta|devnet] [--rpc <url>]
  sol-agent-preflight scan [path] [--json]
  sol-agent-preflight mcp
`;
  process.stdout.write(help);
}

export interface ParsedArgs {
  positional: string[];
  flags: Record<string, string | boolean | string[]>;
}

export function parseArgs(argv: string[]): ParsedArgs {
  const positional: string[] = [];
  const flags: Record<string, string | boolean | string[]> = {};

  const setFlag = (key: string, value: string | boolean) => {
    const existing = flags[key];
    if (existing === undefined) {
      flags[key] = value;
    } else if (Array.isArray(existing)) {
      if (typeof value === "string") existing.push(value);
    } else if (typeof existing === "string" && typeof value === "string") {
      flags[key] = [existing, value];
    } else {
      flags[key] = value;
    }
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "-v") {
      setFlag(arg.slice(1), true);
      continue;
    }
    if (arg.startsWith("--")) {
      const raw = arg.slice(2);
      const eqIdx = raw.indexOf("=");
      if (eqIdx !== -1) {
        const key = raw.slice(0, eqIdx);
        const val = raw.slice(eqIdx + 1);
        setFlag(key, BOOLEAN_FLAGS.has(key) ? val !== "false" : val);
        continue;
      }
      const key = raw;
      if (BOOLEAN_FLAGS.has(key)) {
        setFlag(key, true);
        continue;
      }
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        setFlag(key, next);
        i++;
      } else {
        setFlag(key, true);
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function parseNetworkFlag(
  value: string | boolean | string[] | undefined
): { ok: true; network: SolanaNetwork } | { ok: false; error: string } {
  if (value === undefined) return { ok: true, network: "mainnet-beta" };
  if (typeof value !== "string") {
    return {
      ok: false,
      error: "Invalid --network flag. Expected mainnet-beta, devnet, or testnet."
    };
  }
  if (value === "mainnet-beta" || value === "devnet" || value === "testnet") {
    return { ok: true, network: value };
  }
  return {
    ok: false,
    error: `Unknown --network "${value}". Expected mainnet-beta, devnet, or testnet.`
  };
}

function asString(
  value: string | boolean | string[] | undefined
): string | undefined {
  if (typeof value === "string") return value;
  if (Array.isArray(value)) return value[value.length - 1];
  return undefined;
}

function asStringArray(
  value: string | boolean | string[] | undefined
): string[] | undefined {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value;
  return undefined;
}

function parseNumericFlag(
  name: string,
  raw: string | boolean | string[] | undefined,
  opts: { integer?: boolean; positive?: boolean; min?: number; max?: number } = {}
): { ok: true; value: number | undefined } | { ok: false; error: string } {
  if (raw === undefined) return { ok: true, value: undefined };
  if (typeof raw !== "string" || raw.trim() === "") {
    return { ok: false, error: `Invalid --${name} flag: expected a numeric value.` };
  }
  const num = Number(raw);
  if (!Number.isFinite(num)) {
    return { ok: false, error: `Invalid --${name} "${raw}": must be a finite number.` };
  }
  if (opts.integer && !Number.isInteger(num)) {
    return { ok: false, error: `Invalid --${name} "${raw}": must be an integer.` };
  }
  if (opts.positive && num <= 0) {
    return { ok: false, error: `Invalid --${name} "${raw}": must be > 0.` };
  }
  if (opts.min !== undefined && num < opts.min) {
    return { ok: false, error: `Invalid --${name} "${raw}": must be >= ${opts.min}.` };
  }
  if (opts.max !== undefined && num > opts.max) {
    return { ok: false, error: `Invalid --${name} "${raw}": must be <= ${opts.max}.` };
  }
  return { ok: true, value: num };
}

function printHumanReport(report: {
  verdict?: string;
  summary?: string;
  checks?: Array<{ id: string; status: string; message: string }>;
  findings?: Array<{
    severity: string;
    ruleId: string;
    file: string;
    line: number;
    message: string;
  }>;
}): void {
  if (report.verdict) {
    process.stdout.write(`[${report.verdict}] ${report.summary ?? ""}\n`);
  }
  if (Array.isArray(report.checks)) {
    for (const c of report.checks) {
      process.stdout.write(`  - [${c.status}] ${c.id}: ${c.message}\n`);
    }
  }
  if (Array.isArray(report.findings)) {
    for (const f of report.findings) {
      process.stdout.write(
        `  - [${f.severity}] ${f.ruleId} (${f.file}:${f.line}): ${f.message}\n`
      );
    }
  }
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    printHelp();
    return 0;
  }
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const [command, ...rest] = argv;
  const { positional, flags } = parseArgs(rest);
  const jsonOutput = Boolean(flags.json);
  const netParsed = parseNetworkFlag(flags.network);
  if (!netParsed.ok) {
    process.stderr.write(`Error: ${netParsed.error}\n`);
    return 2;
  }
  const network = netParsed.network;
  const rpcUrl = asString(flags.rpc);

  try {
    switch (command) {
      case "mint": {
        const mint = positional[0];
        if (!mint) {
          process.stderr.write("Error: missing <mintAddress>\n");
          return 2;
        }
        const report = await preflightSolanaMint(mint, { network, rpcUrl });
        if (jsonOutput) {
          process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        } else {
          printHumanReport(report);
        }
        return report.verdict === "FAIL" ? 1 : 0;
      }

      case "program": {
        const programId = positional[0];
        if (!programId) {
          process.stderr.write("Error: missing <programId>\n");
          return 2;
        }
        const report = await preflightSolanaProgram(programId, { network, rpcUrl });
        if (jsonOutput) {
          process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        } else {
          printHumanReport(report);
        }
        return report.verdict === "FAIL" ? 1 : 0;
      }

      case "wallet": {
        const wallet = positional[0];
        if (!wallet) {
          process.stderr.write("Error: missing <walletAddress>\n");
          return 2;
        }
        const minSolParsed = parseNumericFlag("min-sol", flags["min-sol"], { min: 0 });
        if (!minSolParsed.ok) {
          process.stderr.write(`Error: ${minSolParsed.error}\n`);
          return 2;
        }
        const minUsdcParsed = parseNumericFlag("min-usdc", flags["min-usdc"], { min: 0 });
        if (!minUsdcParsed.ok) {
          process.stderr.write(`Error: ${minUsdcParsed.error}\n`);
          return 2;
        }
        const usdcMint = asString(flags["usdc-mint"]);
        const report = await preflightSolanaWallet(wallet, {
          network,
          rpcUrl,
          minSol: minSolParsed.value,
          minUsdc: minUsdcParsed.value,
          usdcMint
        });
        if (jsonOutput) {
          process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        } else {
          printHumanReport(report);
        }
        return report.verdict === "FAIL" ? 1 : 0;
      }

      case "pay-url": {
        const recipient = asString(flags.recipient);
        if (!recipient) {
          process.stderr.write("Error: missing --recipient <addr>\n");
          return 2;
        }
        const references = asStringArray(flags.reference);
        const url = buildSolanaPayUrl({
          recipient,
          amount: asString(flags.amount),
          splToken: asString(flags["spl-token"]),
          references,
          label: asString(flags.label),
          message: asString(flags.message),
          memo: asString(flags.memo)
        });
        process.stdout.write(
          jsonOutput ? `${JSON.stringify({ url }, null, 2)}\n` : `${url}\n`
        );
        return 0;
      }

      case "x402-challenge": {
        const recipient = asString(flags.recipient);
        const amount = asString(flags.amount);
        if (!recipient || !amount) {
          process.stderr.write("Error: --recipient and --amount are required.\n");
          return 2;
        }
        const decParsed = parseNumericFlag("decimals", flags.decimals, {
          integer: true,
          min: 0,
          max: 18
        });
        if (!decParsed.ok) {
          process.stderr.write(`Error: ${decParsed.error}\n`);
          return 2;
        }
        const maxAgeParsed = parseNumericFlag("max-age", flags["max-age"], {
          integer: true,
          positive: true
        });
        if (!maxAgeParsed.ok) {
          process.stderr.write(`Error: ${maxAgeParsed.error}\n`);
          return 2;
        }
        const challenge = createSolanaX402Challenge({
          recipient,
          minAmountAtomic: amount,
          asset: asString(flags.asset),
          decimals: decParsed.value,
          maxTxAgeSeconds: maxAgeParsed.value,
          network,
          resource: asString(flags.resource),
          description: asString(flags.description),
          reference: asString(flags.reference)
        });
        process.stdout.write(`${JSON.stringify(challenge, null, 2)}\n`);
        return 0;
      }

      case "x402-verify": {
        const signature = asString(flags.signature);
        const recipient = asString(flags.recipient);
        const minAmount = asString(flags["min-amount"]);
        if (!signature || !recipient || !minAmount) {
          process.stderr.write(
            "Error: --signature, --recipient, and --min-amount are required.\n"
          );
          return 2;
        }
        const maxAgeParsed = parseNumericFlag("max-age", flags["max-age"], {
          integer: true,
          positive: true
        });
        if (!maxAgeParsed.ok) {
          process.stderr.write(`Error: ${maxAgeParsed.error}\n`);
          return 2;
        }
        const replayFile = asString(flags["replay-file"]);
        const result = await verifySolanaX402Payment({
          signature,
          expectedRecipient: recipient,
          minAmountAtomic: minAmount,
          asset: asString(flags.asset),
          expectedReference: asString(flags.reference),
          maxTxAgeSeconds: maxAgeParsed.value,
          replayStore: replayFile ? new FileReplayStore(replayFile) : undefined,
          network,
          rpcUrl
        });
        process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
        return result.valid ? 0 : 1;
      }

      case "scan": {
        const target = positional[0] ?? process.cwd();
        const report = scanRepoForSolanaSecrets(target);
        if (jsonOutput) {
          process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
        } else {
          printHumanReport(report);
        }
        return report.verdict === "FAIL" ? 1 : 0;
      }

      case "mcp": {
        await runStdioMcpServer();
        return 0;
      }

      default:
        process.stderr.write(`Unknown command: ${command}\n`);
        printHelp();
        return 2;
    }
  } catch (err) {
    process.stderr.write(
      `Error: ${err instanceof Error ? err.message : String(err)}\n`
    );
    return 1;
  }
}

const isDirectRun =
  process.argv[1] &&
  (process.argv[1].endsWith("cli/index.js") ||
    process.argv[1].endsWith("cli\\index.js") ||
    process.argv[1].endsWith("sol-agent-preflight"));

if (isDirectRun) {
  main().then((code) => {
    if (code !== 0) process.exit(code);
  });
}
