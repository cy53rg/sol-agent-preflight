import { describe, expect, it } from "vitest";
import {
  decodeBase58,
  isValidSolanaAddress,
  isValidSolanaSignature,
  SOLANA_NETWORKS,
  SOLANA_PROGRAMS,
  type FetchLike
} from "../src/solana/rpc.js";
import {
  preflightSolanaMint,
  preflightSolanaProgram,
  preflightSolanaWallet
} from "../src/solana/preflight.js";

const USDC_MAINNET = SOLANA_NETWORKS["mainnet-beta"].usdcMint;
const PYUSD_MINT = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
const DEMO_WALLET = "So11111111111111111111111111111111111111112";
const DEMO_AUTHORITY = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
const DEMO_PROGDATA = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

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

describe("Solana Base58 & RPC Validation", () => {
  it("validates canonical 32-byte Solana addresses and rejects malformed inputs", () => {
    expect(isValidSolanaAddress(USDC_MAINNET)).toBe(true);
    expect(isValidSolanaAddress(SOLANA_PROGRAMS.SPL_TOKEN)).toBe(true);
    expect(isValidSolanaAddress(SOLANA_PROGRAMS.SYSTEM_PROGRAM)).toBe(true);
    expect(isValidSolanaAddress("not-a-valid-address")).toBe(false);
    expect(isValidSolanaAddress("0x1234567890abcdef1234567890abcdef12345678")).toBe(false);
    expect(decodeBase58(USDC_MAINNET)?.length).toBe(32);
  });

  it("validates 64-byte transaction signatures", () => {
    const sig64 = "1".repeat(64);
    expect(isValidSolanaSignature(sig64)).toBe(true);
    expect(isValidSolanaSignature(USDC_MAINNET)).toBe(false);
    expect(isValidSolanaSignature("0OIl")).toBe(false);
  });
});

describe("preflightSolanaMint", () => {
  it("returns WARN for standard USDC mint with active mint and freeze authorities", async () => {
    const fetchImpl = mockRpc((method) => {
      if (method === "getAccountInfo") {
        return {
          context: { slot: 310000001 },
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
                  mintAuthority: DEMO_AUTHORITY,
                  freezeAuthority: DEMO_AUTHORITY,
                  supply: "5000000000000000"
                }
              }
            }
          }
        };
      }
      throw new Error(`Unexpected method ${method}`);
    });

    const report = await preflightSolanaMint(USDC_MAINNET, { fetchImpl });
    expect(report.verdict).toBe("WARN");
    expect(report.decimals).toBe(6);
    expect(report.supplyUi).toBe("5000000000");
    expect(report.isToken2022).toBe(false);
    expect(report.mintAuthority).toBe(DEMO_AUTHORITY);
    expect(report.freezeAuthority).toBe(DEMO_AUTHORITY);
    expect(report.checks.find((c) => c.id === "mint_authority")?.status).toBe("WARN");
    expect(report.checks.find((c) => c.id === "freeze_authority")?.status).toBe("WARN");
  });

  it("returns PASS for fixed-supply SPL mint with revoked authorities", async () => {
    const fetchImpl = mockRpc(() => ({
      context: { slot: 310000002 },
      value: {
        executable: false,
        lamports: 1461600,
        owner: SOLANA_PROGRAMS.SPL_TOKEN,
        data: {
          program: "spl-token",
          space: 82,
          parsed: {
            type: "mint",
            info: {
              decimals: 9,
              isInitialized: true,
              mintAuthority: null,
              freezeAuthority: null,
              supply: "1000000000000"
            }
          }
        }
      }
    }));

    const report = await preflightSolanaMint(DEMO_WALLET, { fetchImpl });
    expect(report.verdict).toBe("PASS");
    expect(report.supplyUi).toBe("1000");
    expect(report.mintAuthority).toBeNull();
    expect(report.freezeAuthority).toBeNull();
  });

  it("flags Token-2022 PermanentDelegate and TransferFeeConfig extensions", async () => {
    const fetchImpl = mockRpc(() => ({
      context: { slot: 310000003 },
      value: {
        executable: false,
        lamports: 2500000,
        owner: SOLANA_PROGRAMS.TOKEN_2022,
        data: {
          program: "spl-token-2022",
          space: 340,
          parsed: {
            type: "mint",
            info: {
              decimals: 6,
              isInitialized: true,
              mintAuthority: null,
              freezeAuthority: null,
              supply: "1000000000",
              extensions: [
                {
                  extension: "permanentDelegate",
                  state: { delegate: DEMO_AUTHORITY }
                },
                {
                  extension: "transferFeeConfig",
                  state: {
                    newerTransferFee: { transferFeeBasisPoints: 50, maximumFee: 500000 }
                  }
                }
              ]
            }
          }
        }
      }
    }));

    const report = await preflightSolanaMint(PYUSD_MINT, { fetchImpl });
    expect(report.verdict).toBe("WARN");
    expect(report.isToken2022).toBe(true);
    expect(report.extensions).toHaveLength(2);
    expect(report.checks.some((c) => c.id === "token2022_ext_permanentDelegate")).toBe(true);
    expect(report.checks.some((c) => c.id === "token2022_ext_transferFeeConfig")).toBe(true);
  });

  it("returns FAIL for Token-2022 NonTransferable mint", async () => {
    const fetchImpl = mockRpc(() => ({
      context: { slot: 310000004 },
      value: {
        executable: false,
        lamports: 2000000,
        owner: SOLANA_PROGRAMS.TOKEN_2022,
        data: {
          program: "spl-token-2022",
          space: 200,
          parsed: {
            type: "mint",
            info: {
              decimals: 0,
              isInitialized: true,
              mintAuthority: null,
              freezeAuthority: null,
              supply: "1",
              extensions: [{ extension: "nonTransferable", state: {} }]
            }
          }
        }
      }
    }));

    const report = await preflightSolanaMint(PYUSD_MINT, { fetchImpl });
    expect(report.verdict).toBe("FAIL");
    expect(report.checks.find((c) => c.id === "token2022_ext_nonTransferable")?.status).toBe("FAIL");
  });

  it("returns FAIL when mint account does not exist or address is invalid", async () => {
    const invalid = await preflightSolanaMint("bad_mint");
    expect(invalid.verdict).toBe("FAIL");

    const fetchImpl = mockRpc(() => ({ context: { slot: 10 }, value: null }));
    const missing = await preflightSolanaMint(USDC_MAINNET, { fetchImpl });
    expect(missing.verdict).toBe("FAIL");
  });
});

describe("preflightSolanaProgram", () => {
  it("inspects BPF Loader Upgradeable program and reports active upgradeAuthority", async () => {
    const fetchImpl = mockRpc((_method, params) => {
      const pubkey = params[0];
      if (pubkey === DEMO_AUTHORITY) {
        return {
          context: { slot: 310000010 },
          value: {
            executable: true,
            lamports: 1141440,
            owner: SOLANA_PROGRAMS.BPF_LOADER_UPGRADEABLE,
            data: {
              program: "bpf-upgradeable-loader",
              space: 36,
              parsed: {
                type: "program",
                info: { programData: DEMO_PROGDATA }
              }
            }
          }
        };
      }
      if (pubkey === DEMO_PROGDATA) {
        return {
          context: { slot: 310000010 },
          value: {
            executable: false,
            lamports: 500000000,
            owner: SOLANA_PROGRAMS.BPF_LOADER_UPGRADEABLE,
            data: {
              program: "bpf-upgradeable-loader",
              space: 100000,
              parsed: {
                type: "programData",
                info: {
                  authority: DEMO_WALLET,
                  slot: 298765432
                }
              }
            }
          }
        };
      }
      return { context: { slot: 310000010 }, value: null };
    });

    const report = await preflightSolanaProgram(DEMO_AUTHORITY, { fetchImpl });
    expect(report.verdict).toBe("WARN");
    expect(report.executable).toBe(true);
    expect(report.upgradeable).toBe(true);
    expect(report.programDataAddress).toBe(DEMO_PROGDATA);
    expect(report.upgradeAuthority).toBe(DEMO_WALLET);
    expect(report.lastDeploySlot).toBe(298765432);
  });

  it("returns PASS for immutable BPF Loader 2 program", async () => {
    const fetchImpl = mockRpc(() => ({
      context: { slot: 310000011 },
      value: {
        executable: true,
        lamports: 1141440,
        owner: SOLANA_PROGRAMS.BPF_LOADER_2,
        data: ["", "base64"]
      }
    }));

    const report = await preflightSolanaProgram(SOLANA_PROGRAMS.SPL_TOKEN, { fetchImpl });
    expect(report.verdict).toBe("PASS");
    expect(report.upgradeable).toBe(false);
    expect(report.executable).toBe(true);
  });

  it("returns FAIL for non-executable account", async () => {
    const fetchImpl = mockRpc(() => ({
      context: { slot: 310000012 },
      value: {
        executable: false,
        lamports: 1000000,
        owner: SOLANA_PROGRAMS.SYSTEM_PROGRAM,
        data: ["", "base64"]
      }
    }));

    const report = await preflightSolanaProgram(DEMO_WALLET, { fetchImpl });
    expect(report.verdict).toBe("FAIL");
    expect(report.executable).toBe(false);
  });
});

describe("preflightSolanaWallet", () => {
  it("returns PASS when SOL gas and USDC token balance meet thresholds", async () => {
    const fetchImpl = mockRpc((method) => {
      if (method === "getBalance") {
        return { context: { slot: 310000020 }, value: 250_000_000 }; // 0.25 SOL
      }
      if (method === "getTokenAccountsByOwner") {
        return {
          context: { slot: 310000020 },
          value: [
            {
              pubkey: DEMO_PROGDATA,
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
                      owner: DEMO_WALLET,
                      tokenAmount: { amount: "12500000", decimals: 6 }
                    }
                  }
                }
              }
            }
          ]
        };
      }
      throw new Error(`Unexpected method ${method}`);
    });

    const report = await preflightSolanaWallet(DEMO_WALLET, {
      minSol: 0.01,
      minUsdc: 10,
      fetchImpl
    });
    expect(report.verdict).toBe("PASS");
    expect(report.solBalance).toBe("0.25");
    expect(report.usdcBalance).toBe("12.5");
    expect(report.usdcTokenAccounts).toBe(1);
  });

  it("returns FAIL when SOL is zero or USDC below required minimum", async () => {
    const fetchImpl = mockRpc((method) => {
      if (method === "getBalance") {
        return { context: { slot: 310000021 }, value: 0 };
      }
      if (method === "getTokenAccountsByOwner") {
        return { context: { slot: 310000021 }, value: [] };
      }
      throw new Error(`Unexpected method ${method}`);
    });

    const report = await preflightSolanaWallet(DEMO_WALLET, {
      minSol: 0.005,
      minUsdc: 5,
      fetchImpl
    });
    expect(report.verdict).toBe("FAIL");
    expect(report.checks.find((c) => c.id === "wallet_sol_gas")?.status).toBe("FAIL");
    expect(report.checks.find((c) => c.id === "wallet_usdc_balance")?.status).toBe("FAIL");
  });
});
