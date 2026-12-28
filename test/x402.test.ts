import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  SOLANA_NETWORKS,
  SOLANA_PROGRAMS,
  type FetchLike
} from "../src/solana/rpc.js";
import {
  buildSolanaPayUrl,
  createSolanaX402Challenge,
  FileReplayStore,
  MemoryReplayStore,
  verifySolanaX402Payment,
  withSolanaX402
} from "../src/x402/index.js";

const RECIPIENT = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const PAYER = "So11111111111111111111111111111111111111112";
const DEST_ATA = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const REF_KEY = "Vote111111111111111111111111111111111111111";
const USDC_MAINNET = SOLANA_NETWORKS["mainnet-beta"].usdcMint;

const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function makeSig64(seedByte: number): string {
  const bytes = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    bytes[i] = (seedByte + i * 7) % 256;
  }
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

function mockRpc(
  handler: (method: string, params: unknown[]) => unknown
): FetchLike {
  return async (_url, init) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as {
      id: number;
      method: string;
      params: unknown[];
    };
    const result = handler(body.method, body.params ?? []);
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: body.id, result }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  };
}

describe("Solana Pay & x402 Challenge Builder", () => {
  it("builds spec-compliant Solana Pay URLs for SPL USDC and native SOL", () => {
    const usdcUrl = buildSolanaPayUrl({
      recipient: RECIPIENT,
      amount: "2.5",
      splToken: USDC_MAINNET,
      references: [REF_KEY],
      label: "MeshFrontLab API",
      message: "Agent query fee"
    });
    expect(usdcUrl.startsWith(`solana:${RECIPIENT}?`)).toBe(true);
    expect(usdcUrl).toContain("amount=2.5");
    expect(usdcUrl).toContain(`spl-token=${USDC_MAINNET}`);
    expect(usdcUrl).toContain(`reference=${REF_KEY}`);

    const solUrl = buildSolanaPayUrl({ recipient: RECIPIENT, amount: "0.01" });
    expect(solUrl).toBe(`solana:${RECIPIENT}?amount=0.01`);
  });

  it("creates HTTP 402 x402 challenge with CAIP-2 network, headers, and Solana Pay URL", () => {
    const challenge = createSolanaX402Challenge({
      recipient: RECIPIENT,
      minAmountAtomic: "1500000",
      network: "devnet",
      resource: "/v1/inference",
      reference: REF_KEY
    });

    expect(challenge.x402Version).toBe(1);
    expect(challenge.caip2Network).toBe("solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1");
    expect(challenge.asset).toBe(SOLANA_NETWORKS.devnet.usdcMint);
    expect(challenge.amountUi).toBe("1.5");
    expect(challenge.solanaPayUrl).toContain("amount=1.5");
    expect(challenge.headers["X-Payment-Required"]).toBeTruthy();
    expect(challenge.headers["X-Solana-Pay-URL"]).toBe(challenge.solanaPayUrl);
  });
});

describe("verifySolanaX402Payment", () => {
  const NOW = 1_750_000_500;

  it("verifies SPL transferChecked with exact destination owner, mint, amount, and freshness", async () => {
    const sig = makeSig64(11);
    const replayStore = new MemoryReplayStore();
    const fetchImpl = mockRpc((method) => {
      if (method === "getTransaction") {
        return {
          slot: 310001000,
          blockTime: NOW - 25,
          meta: {
            err: null,
            fee: 5000,
            preBalances: [1000000, 2039280],
            postBalances: [995000, 2039280],
            preTokenBalances: [
              {
                accountIndex: 1,
                mint: USDC_MAINNET,
                owner: RECIPIENT,
                uiTokenAmount: { amount: "500000", decimals: 6, uiAmount: 0.5 }
              }
            ],
            postTokenBalances: [
              {
                accountIndex: 1,
                mint: USDC_MAINNET,
                owner: RECIPIENT,
                uiTokenAmount: { amount: "2500000", decimals: 6, uiAmount: 2.5 }
              }
            ]
          },
          transaction: {
            signatures: [sig],
            message: {
              accountKeys: [
                { pubkey: PAYER, signer: true, writable: true },
                { pubkey: DEST_ATA, signer: false, writable: true },
                { pubkey: REF_KEY, signer: false, writable: false }
              ],
              recentBlockhash: "11111111111111111111111111111111",
              instructions: [
                {
                  program: "spl-token",
                  programId: SOLANA_PROGRAMS.SPL_TOKEN,
                  parsed: {
                    type: "transferChecked",
                    info: {
                      authority: PAYER,
                      destination: DEST_ATA,
                      mint: USDC_MAINNET,
                      source: PAYER,
                      tokenAmount: { amount: "2000000", decimals: 6 }
                    }
                  }
                }
              ]
            }
          }
        };
      }
      throw new Error(`Unexpected RPC method ${method}`);
    });

    const first = await verifySolanaX402Payment({
      signature: sig,
      expectedRecipient: RECIPIENT,
      minAmountAtomic: "2000000",
      asset: USDC_MAINNET,
      expectedReference: REF_KEY,
      maxTxAgeSeconds: 300,
      nowUnix: NOW,
      replayStore,
      fetchImpl
    });

    expect(first.valid).toBe(true);
    expect(first.code).toBe("VERIFIED");
    expect(first.amountAtomic).toBe("2000000");
    expect(first.instructionType).toBe("spl-token.transferChecked");
    expect(first.payer).toBe(PAYER);

    // Second submission of the same signature must be rejected as replay
    const second = await verifySolanaX402Payment({
      signature: sig,
      expectedRecipient: RECIPIENT,
      minAmountAtomic: "2000000",
      asset: USDC_MAINNET,
      expectedReference: REF_KEY,
      maxTxAgeSeconds: 300,
      nowUnix: NOW,
      replayStore,
      fetchImpl
    });
    expect(second.valid).toBe(false);
    expect(second.code).toBe("REPLAY_DETECTED");
  });

  it("verifies native SOL system.transfer inside innerInstructions", async () => {
    const sig = makeSig64(22);
    const fetchImpl = mockRpc(() => ({
      slot: 310001001,
      blockTime: NOW - 10,
      meta: {
        err: null,
        fee: 5000,
        preBalances: [50_000_000, 0],
        postBalances: [39_995_000, 10_000_000],
        innerInstructions: [
          {
            index: 0,
            instructions: [
              {
                program: "system",
                programId: SOLANA_PROGRAMS.SYSTEM_PROGRAM,
                parsed: {
                  type: "transfer",
                  info: {
                    source: PAYER,
                    destination: RECIPIENT,
                    lamports: 10_000_000
                  }
                }
              }
            ]
          }
        ]
      },
      transaction: {
        signatures: [sig],
        message: {
          accountKeys: [PAYER, RECIPIENT],
          recentBlockhash: "11111111111111111111111111111111",
          instructions: []
        }
      }
    }));

    const res = await verifySolanaX402Payment({
      signature: sig,
      expectedRecipient: RECIPIENT,
      minAmountAtomic: "10000000",
      asset: "SOL",
      nowUnix: NOW,
      fetchImpl
    });

    expect(res.valid).toBe(true);
    expect(res.instructionType).toBe("system.transfer");
    expect(res.amountAtomic).toBe("10000000");
  });

  it("rejects stale transactions exceeding maxTxAgeSeconds and failed transactions", async () => {
    const sigStale = makeSig64(33);
    const staleFetch = mockRpc(() => ({
      slot: 310001002,
      blockTime: NOW - 900,
      meta: { err: null, fee: 5000, preBalances: [], postBalances: [] },
      transaction: {
        signatures: [sigStale],
        message: { accountKeys: [PAYER, RECIPIENT], recentBlockhash: "x", instructions: [] }
      }
    }));

    const staleRes = await verifySolanaX402Payment({
      signature: sigStale,
      expectedRecipient: RECIPIENT,
      minAmountAtomic: "1000",
      asset: "SOL",
      maxTxAgeSeconds: 300,
      nowUnix: NOW,
      fetchImpl: staleFetch
    });
    expect(staleRes.valid).toBe(false);
    expect(staleRes.code).toBe("TX_STALE");

    const sigErr = makeSig64(44);
    const errFetch = mockRpc(() => ({
      slot: 310001003,
      blockTime: NOW - 5,
      meta: { err: { InstructionError: [0, "InsufficientFunds"] }, fee: 5000, preBalances: [], postBalances: [] },
      transaction: {
        signatures: [sigErr],
        message: { accountKeys: [PAYER], recentBlockhash: "x", instructions: [] }
      }
    }));
    const errRes = await verifySolanaX402Payment({
      signature: sigErr,
      expectedRecipient: RECIPIENT,
      minAmountAtomic: "1000",
      asset: "SOL",
      nowUnix: NOW,
      fetchImpl: errFetch
    });
    expect(errRes.valid).toBe(false);
    expect(errRes.code).toBe("TX_FAILED");
  });

  it("persists replay protection across FileReplayStore restarts atomically", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sol402-replay-"));
    const replayFile = path.join(tmpDir, "replays.json");
    const sig = makeSig64(55);

    try {
      const storeA = new FileReplayStore(replayFile);
      expect(storeA.has(sig)).toBe(false);
      storeA.add({ signature: sig, consumedAt: NOW, resource: "/paid", amountAtomic: "500000" });
      expect(storeA.has(sig)).toBe(true);

      // Re-open in a fresh process/instance
      const storeB = new FileReplayStore(replayFile);
      expect(storeB.has(sig)).toBe(true);
      expect(storeB.size()).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("gates HTTP endpoints with withSolanaX402 middleware (402 -> 200 -> replay 402)", async () => {
    const sig = makeSig64(66);
    const fetchImpl = mockRpc(() => ({
      slot: 310001009,
      blockTime: NOW - 15,
      meta: { err: null, fee: 5000, preBalances: [1000000, 0], postBalances: [994000, 1000] },
      transaction: {
        signatures: [sig],
        message: {
          accountKeys: [PAYER, RECIPIENT],
          recentBlockhash: "x",
          instructions: [
            {
              program: "system",
              programId: SOLANA_PROGRAMS.SYSTEM_PROGRAM,
              parsed: {
                type: "transfer",
                info: { source: PAYER, destination: RECIPIENT, lamports: 1000 }
              }
            }
          ]
        }
      }
    }));

    const protectedHandler = withSolanaX402(
      {
        recipient: RECIPIENT,
        minAmountAtomic: "1000",
        asset: "SOL",
        nowUnix: () => NOW,
        fetchImpl
      },
      async (_req, receipt) => ({
        status: 200,
        headers: { "content-type": "application/json" },
        body: { ok: true, paidBy: receipt.payer }
      })
    );

    const unpaid = await protectedHandler({ url: "/api/data", headers: {} });
    expect(unpaid.status).toBe(402);
    expect(unpaid.headers["X-Solana-Pay-URL"]).toContain(`solana:${RECIPIENT}`);

    const paid = await protectedHandler({
      url: "/api/data",
      headers: { "x-payment-signature": sig }
    });
    expect(paid.status).toBe(200);
    expect(paid.headers["X-Payment-Verified"]).toBe("true");
    expect((paid.body as { ok: boolean }).ok).toBe(true);

    const replayed = await protectedHandler({
      url: "/api/data",
      headers: { "x-payment-signature": sig }
    });
    expect(replayed.status).toBe(402);
    expect(replayed.headers["X-Payment-Error"]).toBe("REPLAY_DETECTED");
  });
});
