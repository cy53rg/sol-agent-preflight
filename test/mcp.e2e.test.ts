import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createSolanaPreflightMcpServer } from "../src/mcp/server.js";
import {
  SOLANA_NETWORKS,
  SOLANA_PROGRAMS,
  type FetchLike
} from "../src/solana/rpc.js";

const USDC_MAINNET = SOLANA_NETWORKS["mainnet-beta"].usdcMint;
const RECIPIENT = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const WALLET = "So11111111111111111111111111111111111111112";
const SIG_64 = "1".repeat(64);
const NOW = 1_750_000_500;

function createMockFetch(): FetchLike {
  return async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as {
      id: number;
      method: string;
      params: unknown[];
    };
    const method = body.method;
    let result: unknown = null;

    if (method === "getAccountInfo") {
      const pubkey = body.params[0];
      if (pubkey === USDC_MAINNET) {
        result = {
          context: { slot: 310009000 },
          value: {
            executable: false,
            lamports: 3800000000,
            owner: SOLANA_PROGRAMS.SPL_TOKEN,
            data: {
              program: "spl-token",
              space: 82,
              parsed: {
                type: "mint",
                info: {
                  decimals: 6,
                  isInitialized: true,
                  mintAuthority: null,
                  freezeAuthority: null,
                  supply: "1000000000"
                }
              }
            }
          }
        };
      } else if (pubkey === SOLANA_PROGRAMS.SPL_TOKEN) {
        result = {
          context: { slot: 310009001 },
          value: {
            executable: true,
            lamports: 1141440,
            owner: SOLANA_PROGRAMS.BPF_LOADER_2,
            data: ["", "base64"]
          }
        };
      }
    } else if (method === "getBalance") {
      result = { context: { slot: 310009002 }, value: 100_000_000 };
    } else if (method === "getTokenAccountsByOwner") {
      result = {
        context: { slot: 310009002 },
        value: [
          {
            pubkey: RECIPIENT,
            account: {
              executable: false,
              lamports: 2039280,
              owner: SOLANA_PROGRAMS.SPL_TOKEN,
              data: {
                program: "spl-token",
                space: 165,
                parsed: {
                  type: "account",
                  info: {
                    mint: USDC_MAINNET,
                    owner: WALLET,
                    tokenAmount: { amount: "5000000", decimals: 6 }
                  }
                }
              }
            }
          }
        ]
      };
    } else if (method === "getTransaction") {
      result = {
        slot: 310009003,
        blockTime: NOW - 20,
        meta: {
          err: null,
          fee: 5000,
          preBalances: [5000000, 0],
          postBalances: [3995000, 1000000]
        },
        transaction: {
          signatures: [SIG_64],
          message: {
            accountKeys: [WALLET, RECIPIENT],
            recentBlockhash: "11111111111111111111111111111111",
            instructions: [
              {
                program: "system",
                programId: SOLANA_PROGRAMS.SYSTEM_PROGRAM,
                parsed: {
                  type: "transfer",
                  info: {
                    source: WALLET,
                    destination: RECIPIENT,
                    lamports: 1_000_000
                  }
                }
              }
            ]
          }
        }
      };
    }

    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: body.id, result }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  };
}

function parseToolText(res: { content: unknown }): Record<string, unknown> {
  const arr = res.content as Array<{ type: string; text?: string }>;
  return JSON.parse(arr[0]?.text ?? "{}") as Record<string, unknown>;
}

describe("MCP Server E2E over InMemoryTransport (all 8 tools)", () => {
  it("lists and executes all 8 Solana agent preflight tools end-to-end", async () => {
    const server = createSolanaPreflightMcpServer({
      fetchImpl: createMockFetch(),
      nowUnix: () => NOW
    });
    const client = new Client({
      name: "sol-agent-preflight-test-client",
      version: "0.1.0"
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport)
    ]);

    const toolsList = await client.listTools();
    const names = toolsList.tools.map((t) => t.name).sort();
    expect(names).toEqual([
      "sol_build_pay_url",
      "sol_pq_readiness",
      "sol_preflight_mint",
      "sol_preflight_program",
      "sol_preflight_wallet",
      "sol_scan_repo_secrets",
      "sol_x402_challenge",
      "sol_x402_verify"
    ]);

    // 1. sol_preflight_mint
    const mintRes = await client.callTool({
      name: "sol_preflight_mint",
      arguments: { mint: USDC_MAINNET, network: "mainnet-beta" }
    });
    expect(mintRes.isError).toBeFalsy();
    expect(parseToolText(mintRes).verdict).toBe("PASS");

    // 2. sol_preflight_program
    const progRes = await client.callTool({
      name: "sol_preflight_program",
      arguments: { programId: SOLANA_PROGRAMS.SPL_TOKEN, network: "mainnet-beta" }
    });
    expect(progRes.isError).toBeFalsy();
    expect(parseToolText(progRes).verdict).toBe("PASS");

    // 3. sol_preflight_wallet
    const walletRes = await client.callTool({
      name: "sol_preflight_wallet",
      arguments: { wallet: WALLET, network: "mainnet-beta", minSol: 0.05, minUsdc: 1 }
    });
    expect(walletRes.isError).toBeFalsy();
    expect(parseToolText(walletRes).verdict).toBe("PASS");

    // 4. sol_build_pay_url
    const payRes = await client.callTool({
      name: "sol_build_pay_url",
      arguments: { recipient: RECIPIENT, amount: "1.25", splToken: USDC_MAINNET }
    });
    expect(payRes.isError).toBeFalsy();
    expect(String(parseToolText(payRes).url)).toContain(`solana:${RECIPIENT}`);

    // 5. sol_x402_challenge
    const chalRes = await client.callTool({
      name: "sol_x402_challenge",
      arguments: { recipient: RECIPIENT, minAmountAtomic: "1000000", asset: "SOL" }
    });
    expect(chalRes.isError).toBeFalsy();
    expect(parseToolText(chalRes).scheme).toBe("exact");

    // 6. sol_x402_verify
    const verifyRes = await client.callTool({
      name: "sol_x402_verify",
      arguments: {
        signature: SIG_64,
        expectedRecipient: RECIPIENT,
        minAmountAtomic: "1000000",
        asset: "SOL"
      }
    });
    expect(verifyRes.isError).toBeFalsy();
    expect(parseToolText(verifyRes).valid).toBe(true);

    // 7. sol_scan_repo_secrets
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sol-mcp-scan-"));
    try {
      fs.writeFileSync(path.join(tmpDir, ".gitignore"), "id.json\n");
      fs.writeFileSync(path.join(tmpDir, "safe.ts"), "export const ok = true;\n");
      const scanRes = await client.callTool({
        name: "sol_scan_repo_secrets",
        arguments: { path: tmpDir }
      });
      expect(scanRes.isError).toBeFalsy();
      expect(parseToolText(scanRes).verdict).toBe("PASS");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    // 8. sol_pq_readiness
    const pqRes = await client.callTool({
      name: "sol_pq_readiness",
      arguments: { isSmartAccount: true, hasHybridReceipts: true, hasCbom: true, tlsHybridKex: true }
    });
    expect(pqRes.isError).toBeFalsy();
    expect(parseToolText(pqRes).pqReadiness).toBe("PASS");

    await client.close();
    await server.close();
  });
});
