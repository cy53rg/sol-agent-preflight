export type SolanaNetwork = "mainnet-beta" | "devnet" | "testnet";

export interface SolanaNetworkConfig {
  network: SolanaNetwork;
  caip2: string;
  rpcUrl: string;
  usdcMint: string;
  explorerCluster: string;
}

export const SOLANA_NETWORKS: Record<SolanaNetwork, SolanaNetworkConfig> = {
  "mainnet-beta": {
    network: "mainnet-beta",
    caip2: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    rpcUrl: "https://api.mainnet-beta.solana.com",
    usdcMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    explorerCluster: ""
  },
  devnet: {
    network: "devnet",
    caip2: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    rpcUrl: "https://api.devnet.solana.com",
    usdcMint: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
    explorerCluster: "devnet"
  },
  testnet: {
    network: "testnet",
    caip2: "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z",
    rpcUrl: "https://api.testnet.solana.com",
    usdcMint: "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
    explorerCluster: "testnet"
  }
};

export const SOLANA_PROGRAMS = {
  SYSTEM_PROGRAM: "11111111111111111111111111111111",
  SPL_TOKEN: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
  TOKEN_2022: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
  BPF_LOADER_UPGRADEABLE: "BPFLoaderUpgradeab1e11111111111111111111111",
  BPF_LOADER_2: "BPFLoader2111111111111111111111111111111111",
  BPF_LOADER_DEPRECATED: "BPFLoader1111111111111111111111111111111111",
  NATIVE_LOADER: "NativeLoader1111111111111111111111111111111",
  ASSOCIATED_TOKEN_PROGRAM: "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
} as const;

export const LAMPORTS_PER_SOL = 1_000_000_000n;

const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

export function decodeBase58(input: string): Uint8Array | null {
  if (!input || input.length === 0) return null;
  let zeros = 0;
  while (zeros < input.length && input[zeros] === "1") {
    zeros++;
  }

  const size = Math.ceil(((input.length - zeros) * 733) / 1000) + 1;
  const b256 = new Uint8Array(size);
  let length = 0;

  for (let i = zeros; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 128) return null;
    let carry = BASE58_MAP[code];
    if (carry < 0) return null;

    let j = 0;
    for (
      let it = size - 1;
      (carry !== 0 || j < length) && it >= 0;
      it--, j++
    ) {
      carry += 58 * b256[it];
      b256[it] = carry % 256;
      carry = Math.floor(carry / 256);
    }
    length = j;
  }

  let it = size - length;
  while (it < size && b256[it] === 0) {
    it++;
  }

  const result = new Uint8Array(zeros + (size - it));
  let idx = zeros;
  while (it < size) {
    result[idx++] = b256[it++];
  }
  return result;
}

export function isValidSolanaAddress(value: string): boolean {
  if (typeof value !== "string" || value.length < 32 || value.length > 44) {
    return false;
  }
  const decoded = decodeBase58(value);
  return decoded !== null && decoded.length === 32;
}

export function isValidSolanaSignature(value: string): boolean {
  if (typeof value !== "string" || value.length < 64 || value.length > 90) {
    return false;
  }
  const decoded = decodeBase58(value);
  return decoded !== null && decoded.length === 64;
}

export function isValidBase58Keypair64(value: string): boolean {
  if (typeof value !== "string" || value.length < 80 || value.length > 92) {
    return false;
  }
  const decoded = decodeBase58(value);
  return decoded !== null && decoded.length === 64;
}

export type FetchLike = (
  input: string | URL,
  init?: RequestInit
) => Promise<Response>;

export interface SolanaRpcOptions {
  network?: SolanaNetwork;
  rpcUrl?: string;
  timeoutMs?: number;
  retries?: number;
  fetchImpl?: FetchLike;
}

export interface JsonRpcResponse<T> {
  jsonrpc: string;
  id: number | string;
  result?: T;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface RpcContextValue<T> {
  context: {
    slot: number;
    apiVersion?: string;
  };
  value: T;
}

export interface ParsedAccountData {
  program: string;
  parsed: {
    type: string;
    info: Record<string, unknown>;
  };
  space: number;
}

export interface AccountInfoValue {
  data: ParsedAccountData | [string, string] | string;
  executable: boolean;
  lamports: number;
  owner: string;
  rentEpoch?: number;
  space?: number;
}

export interface TokenAccountEntry {
  pubkey: string;
  account: AccountInfoValue;
}

export interface SignatureStatusEntry {
  slot: number;
  confirmations: number | null;
  err: unknown;
  confirmationStatus?: "processed" | "confirmed" | "finalized";
}

export interface TokenBalanceEntry {
  accountIndex: number;
  mint: string;
  owner?: string;
  programId?: string;
  uiTokenAmount: {
    amount: string;
    decimals: number;
    uiAmount: number | null;
    uiAmountString?: string;
  };
}

export interface ParsedInstruction {
  program?: string;
  programId: string;
  parsed?: {
    type: string;
    info: Record<string, unknown>;
  };
  accounts?: string[];
  data?: string;
}

export interface InnerInstructionGroup {
  index: number;
  instructions: ParsedInstruction[];
}

export interface ParsedTransactionResponse {
  slot: number;
  blockTime: number | null;
  meta: {
    err: unknown;
    fee: number;
    preBalances: number[];
    postBalances: number[];
    preTokenBalances?: TokenBalanceEntry[];
    postTokenBalances?: TokenBalanceEntry[];
    innerInstructions?: InnerInstructionGroup[];
    loadedAddresses?: {
      writable?: string[];
      readonly?: string[];
    };
    logMessages?: string[];
  } | null;
  transaction: {
    signatures: string[];
    message: {
      accountKeys: Array<
        string | { pubkey: string; signer: boolean; writable: boolean }
      >;
      instructions: ParsedInstruction[];
      recentBlockhash: string;
    };
  };
}

export class SolanaRpcError extends Error {
  readonly code?: number;
  readonly method: string;

  constructor(method: string, message: string, code?: number) {
    super(`Solana RPC ${method} failed: ${message}`);
    this.name = "SolanaRpcError";
    this.method = method;
    this.code = code;
  }
}

export class SolanaRpcClient {
  readonly network: SolanaNetwork;
  readonly rpcUrl: string;
  readonly timeoutMs: number;
  readonly retries: number;
  private readonly fetchImpl: FetchLike;
  private nextId = 1;

  constructor(options: SolanaRpcOptions = {}) {
    this.network = options.network ?? "mainnet-beta";
    this.rpcUrl = options.rpcUrl ?? SOLANA_NETWORKS[this.network].rpcUrl;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.retries = options.retries ?? 2;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  async call<T>(method: string, params: unknown[] = []): Promise<T> {
    let lastErr: unknown;

    for (let attempt = 0; attempt <= this.retries; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await this.fetchImpl(this.rpcUrl, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: this.nextId++,
            method,
            params
          }),
          signal: controller.signal
        });

        clearTimeout(timer);

        if (res.status === 429 || res.status === 503 || res.status === 502) {
          lastErr = new SolanaRpcError(method, `HTTP ${res.status}`, res.status);
          if (attempt < this.retries) {
            await new Promise((r) => setTimeout(r, 350 * (attempt + 1)));
            continue;
          }
          throw lastErr;
        }

        if (!res.ok) {
          throw new SolanaRpcError(
            method,
            `HTTP ${res.status} ${res.statusText}`,
            res.status
          );
        }

        const payload = (await res.json()) as JsonRpcResponse<T>;
        if (payload.error) {
          throw new SolanaRpcError(
            method,
            payload.error.message,
            payload.error.code
          );
        }
        return payload.result as T;
      } catch (err) {
        clearTimeout(timer);
        lastErr = err;
        if (err instanceof SolanaRpcError && err.code && err.code < 0) {
          throw err;
        }
        if (attempt < this.retries) {
          await new Promise((r) => setTimeout(r, 300 * (attempt + 1)));
          continue;
        }
        throw err;
      }
    }

    throw lastErr instanceof Error
      ? lastErr
      : new SolanaRpcError(method, String(lastErr));
  }

  async getHealth(): Promise<string> {
    return this.call<string>("getHealth", []);
  }

  async getSlot(commitment: "processed" | "confirmed" | "finalized" = "confirmed"): Promise<number> {
    return this.call<number>("getSlot", [{ commitment }]);
  }

  async getAccountInfo(
    pubkey: string,
    commitment: "processed" | "confirmed" | "finalized" = "confirmed"
  ): Promise<RpcContextValue<AccountInfoValue | null>> {
    return this.call<RpcContextValue<AccountInfoValue | null>>(
      "getAccountInfo",
      [pubkey, { encoding: "jsonParsed", commitment }]
    );
  }

  async getBalance(
    pubkey: string,
    commitment: "processed" | "confirmed" | "finalized" = "confirmed"
  ): Promise<RpcContextValue<number>> {
    return this.call<RpcContextValue<number>>("getBalance", [
      pubkey,
      { commitment }
    ]);
  }

  async getTokenAccountsByOwner(
    owner: string,
    filter: { mint: string } | { programId: string },
    commitment: "processed" | "confirmed" | "finalized" = "confirmed"
  ): Promise<RpcContextValue<TokenAccountEntry[]>> {
    return this.call<RpcContextValue<TokenAccountEntry[]>>(
      "getTokenAccountsByOwner",
      [owner, filter, { encoding: "jsonParsed", commitment }]
    );
  }

  async getSignatureStatuses(
    signatures: string[],
    searchTransactionHistory = true
  ): Promise<RpcContextValue<Array<SignatureStatusEntry | null>>> {
    return this.call<RpcContextValue<Array<SignatureStatusEntry | null>>>(
      "getSignatureStatuses",
      [signatures, { searchTransactionHistory }]
    );
  }

  async getTransaction(
    signature: string,
    commitment: "confirmed" | "finalized" = "confirmed"
  ): Promise<ParsedTransactionResponse | null> {
    return this.call<ParsedTransactionResponse | null>("getTransaction", [
      signature,
      {
        encoding: "jsonParsed",
        commitment,
        maxSupportedTransactionVersion: 0
      }
    ]);
  }
}

export function formatAtomicAmount(atomic: bigint, decimals: number): string {
  if (decimals <= 0) return atomic.toString();
  const negative = atomic < 0n;
  const abs = negative ? -atomic : atomic;
  const str = abs.toString().padStart(decimals + 1, "0");
  const whole = str.slice(0, str.length - decimals);
  const frac = str.slice(str.length - decimals).replace(/0+$/, "");
  const formatted = frac.length > 0 ? `${whole}.${frac}` : whole;
  return negative ? `-${formatted}` : formatted;
}
