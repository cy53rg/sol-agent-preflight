import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  formatAtomicAmount,
  isValidSolanaAddress,
  isValidSolanaSignature,
  ParsedAccountData,
  ParsedInstruction,
  SOLANA_NETWORKS,
  SOLANA_PROGRAMS,
  SolanaNetwork,
  SolanaRpcClient,
  SolanaRpcOptions
} from "../solana/rpc.js";

export interface SolanaPayUrlParams {
  recipient: string;
  amount?: string | number;
  splToken?: string;
  references?: string[];
  label?: string;
  message?: string;
  memo?: string;
}

export function buildSolanaPayUrl(params: SolanaPayUrlParams): string {
  if (!isValidSolanaAddress(params.recipient)) {
    throw new Error(`Invalid Solana recipient address: ${params.recipient}`);
  }
  if (params.splToken && !isValidSolanaAddress(params.splToken)) {
    throw new Error(`Invalid SPL token mint address: ${params.splToken}`);
  }
  if (params.references) {
    for (const ref of params.references) {
      if (!isValidSolanaAddress(ref)) {
        throw new Error(`Invalid Solana Pay reference pubkey: ${ref}`);
      }
    }
  }

  const query = new URLSearchParams();
  if (params.amount !== undefined && params.amount !== "") {
    const amountStr = String(params.amount).trim();
    if (!/^\d+(\.\d+)?$/.test(amountStr)) {
      throw new Error(`Invalid Solana Pay amount: ${amountStr}`);
    }
    query.append("amount", amountStr);
  }
  if (params.splToken) {
    query.append("spl-token", params.splToken);
  }
  if (params.references) {
    for (const ref of params.references) {
      query.append("reference", ref);
    }
  }
  if (params.label) query.append("label", params.label);
  if (params.message) query.append("message", params.message);
  if (params.memo) query.append("memo", params.memo);

  const qs = query.toString();
  return qs.length > 0 ? `solana:${params.recipient}?${qs}` : `solana:${params.recipient}`;
}

export interface SolanaX402ChallengeConfig {
  recipient: string;
  minAmountAtomic: string | bigint;
  asset?: "SOL" | string;
  decimals?: number;
  network?: SolanaNetwork;
  resource?: string;
  description?: string;
  reference?: string;
  label?: string;
  memo?: string;
  maxTxAgeSeconds?: number;
  ttlSeconds?: number;
}

export interface SolanaX402Challenge {
  x402Version: 1;
  scheme: "exact";
  network: SolanaNetwork;
  caip2Network: string;
  asset: string;
  decimals: number;
  recipient: string;
  minAmountAtomic: string;
  amountUi: string;
  resource: string;
  description?: string;
  reference?: string;
  challengeId: string;
  issuedAt: number;
  expiresAt: number;
  maxTxAgeSeconds: number;
  solanaPayUrl: string;
  headers: Record<string, string>;
}

export function createSolanaX402Challenge(
  config: SolanaX402ChallengeConfig
): SolanaX402Challenge {
  const network: SolanaNetwork = config.network ?? "mainnet-beta";
  const netCfg = SOLANA_NETWORKS[network];
  const asset = config.asset ?? netCfg.usdcMint;
  const isSol = asset.toUpperCase() === "SOL";
  const decimals = config.decimals ?? (isSol ? 9 : 6);

  if (!isValidSolanaAddress(config.recipient)) {
    throw new Error(`Invalid Solana recipient address: ${config.recipient}`);
  }
  if (!isSol && !isValidSolanaAddress(asset)) {
    throw new Error(`Invalid SPL mint address for x402 asset: ${asset}`);
  }

  const minAtomic = BigInt(config.minAmountAtomic);
  if (minAtomic <= 0n) {
    throw new Error("minAmountAtomic must be greater than zero.");
  }

  const amountUi = formatAtomicAmount(minAtomic, decimals);
  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSeconds = config.ttlSeconds ?? 300;
  const maxTxAgeSeconds = config.maxTxAgeSeconds ?? 300;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new Error("ttlSeconds must be a finite positive number.");
  }
  if (!Number.isFinite(maxTxAgeSeconds) || maxTxAgeSeconds <= 0) {
    throw new Error("maxTxAgeSeconds must be a finite positive number.");
  }
  const challengeId = `sol402_${crypto.randomBytes(12).toString("hex")}`;

  const solanaPayUrl = buildSolanaPayUrl({
    recipient: config.recipient,
    amount: amountUi,
    splToken: isSol ? undefined : asset,
    references: config.reference ? [config.reference] : undefined,
    label: config.label ?? "Solana x402 Payment",
    message: config.description ?? config.resource ?? "HTTP 402 Resource Access",
    memo: config.memo ?? challengeId
  });

  const payload = {
    x402Version: 1 as const,
    scheme: "exact" as const,
    network,
    caip2Network: netCfg.caip2,
    asset: isSol ? "SOL" : asset,
    decimals,
    recipient: config.recipient,
    minAmountAtomic: minAtomic.toString(),
    amountUi,
    resource: config.resource ?? "/",
    description: config.description,
    reference: config.reference,
    challengeId,
    issuedAt: nowSec,
    expiresAt: nowSec + ttlSeconds,
    maxTxAgeSeconds,
    solanaPayUrl
  };

  const encodedHeader = Buffer.from(JSON.stringify(payload), "utf8").toString(
    "base64"
  );

  return {
    ...payload,
    headers: {
      "WWW-Authenticate": `x402 network="${netCfg.caip2}", scheme="exact", recipient="${config.recipient}", asset="${payload.asset}", amount="${payload.minAmountAtomic}"`,
      "X-Payment-Required": encodedHeader,
      "X-Solana-Pay-URL": solanaPayUrl
    }
  };
}

export interface ReplayRecord {
  signature: string;
  consumedAt: number;
  resource?: string;
  amountAtomic?: string;
}

export interface ReplayStore {
  has(signature: string): boolean | Promise<boolean>;
  add(record: ReplayRecord): void | Promise<void>;
}

export class MemoryReplayStore implements ReplayStore {
  private readonly records = new Map<string, ReplayRecord>();

  has(signature: string): boolean {
    return this.records.has(signature);
  }

  add(record: ReplayRecord): void {
    this.records.set(record.signature, record);
  }

  size(): number {
    return this.records.size;
  }
}

export class FileReplayStore implements ReplayStore {
  readonly filePath: string;
  private records: Map<string, ReplayRecord>;

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
    this.records = new Map();
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = fs.readFileSync(this.filePath, "utf8").trim();
      if (!raw) return;
      const parsed = JSON.parse(raw) as { records?: ReplayRecord[] };
      if (Array.isArray(parsed.records)) {
        for (const rec of parsed.records) {
          if (rec && typeof rec.signature === "string") {
            this.records.set(rec.signature, rec);
          }
        }
      }
    } catch {
      // If file was truncated during external crash, start cleanly without throwing on read.
      this.records = new Map();
    }
  }

  private persistAtomic(): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
    const body = JSON.stringify(
      {
        version: 1,
        updatedAt: Math.floor(Date.now() / 1000),
        records: Array.from(this.records.values())
      },
      null,
      2
    );
    fs.writeFileSync(tmpPath, body, "utf8");
    fs.renameSync(tmpPath, this.filePath);
  }

  has(signature: string): boolean {
    return this.records.has(signature);
  }

  add(record: ReplayRecord): void {
    this.records.set(record.signature, record);
    this.persistAtomic();
  }

  size(): number {
    return this.records.size;
  }
}

export interface VerifySolanaX402Params extends SolanaRpcOptions {
  signature: string;
  expectedRecipient: string;
  minAmountAtomic: string | bigint;
  asset?: "SOL" | string;
  expectedReference?: string;
  maxTxAgeSeconds?: number;
  nowUnix?: number;
  replayStore?: ReplayStore;
  resource?: string;
  commitment?: "confirmed" | "finalized";
}

export interface X402VerifyResult {
  valid: boolean;
  reason: string;
  code:
    | "VERIFIED"
    | "INVALID_PARAMS"
    | "REPLAY_DETECTED"
    | "TX_NOT_FOUND"
    | "TX_FAILED"
    | "TX_STALE"
    | "REFERENCE_MISSING"
    | "PAYMENT_NOT_MATCHED";
  network: SolanaNetwork;
  signature: string;
  slot: number | null;
  blockTime: number | null;
  ageSeconds: number | null;
  payer: string | null;
  recipient: string;
  asset: string;
  amountAtomic: string | null;
  instructionType: string | null;
}

function extractAccountKeyStrings(
  accountKeys: Array<string | { pubkey: string; signer: boolean; writable: boolean }>
): string[] {
  return accountKeys.map((k) => (typeof k === "string" ? k : k.pubkey));
}

function collectAllInstructions(
  topLevel: ParsedInstruction[],
  innerGroups?: Array<{ index: number; instructions: ParsedInstruction[] }>
): ParsedInstruction[] {
  const list: ParsedInstruction[] = [...topLevel];
  if (Array.isArray(innerGroups)) {
    for (const grp of innerGroups) {
      if (Array.isArray(grp.instructions)) {
        list.push(...grp.instructions);
      }
    }
  }
  return list;
}

const inFlightReplayLocks = new WeakMap<ReplayStore, Set<string>>();

function getInFlightSet(store: ReplayStore): Set<string> {
  let set = inFlightReplayLocks.get(store);
  if (!set) {
    set = new Set<string>();
    inFlightReplayLocks.set(store, set);
  }
  return set;
}

export async function verifySolanaX402Payment(
  params: VerifySolanaX402Params
): Promise<X402VerifyResult> {
  const client = new SolanaRpcClient(params);
  const netCfg = SOLANA_NETWORKS[client.network];
  const asset = params.asset ?? netCfg.usdcMint;
  const isSol = asset.toUpperCase() === "SOL";
  const maxTxAgeSeconds = params.maxTxAgeSeconds ?? 300;
  const nowUnix = params.nowUnix ?? Math.floor(Date.now() / 1000);

  const baseFail = (
    code: X402VerifyResult["code"],
    reason: string,
    extra: Partial<X402VerifyResult> = {}
  ): X402VerifyResult => ({
    valid: false,
    code,
    reason,
    network: client.network,
    signature: params.signature,
    slot: null,
    blockTime: null,
    ageSeconds: null,
    payer: null,
    recipient: params.expectedRecipient,
    asset: isSol ? "SOL" : asset,
    amountAtomic: null,
    instructionType: null,
    ...extra
  });

  if (!isValidSolanaSignature(params.signature)) {
    return baseFail("INVALID_PARAMS", "Invalid Solana transaction signature format.");
  }
  if (!isValidSolanaAddress(params.expectedRecipient)) {
    return baseFail("INVALID_PARAMS", "Invalid expectedRecipient Solana address.");
  }
  if (!isSol && !isValidSolanaAddress(asset)) {
    return baseFail("INVALID_PARAMS", "Invalid SPL mint address.");
  }
  if (!Number.isFinite(maxTxAgeSeconds) || maxTxAgeSeconds <= 0) {
    return baseFail(
      "INVALID_PARAMS",
      "maxTxAgeSeconds must be a finite positive number."
    );
  }

  let minAmount: bigint;
  try {
    minAmount = BigInt(params.minAmountAtomic);
  } catch {
    return baseFail("INVALID_PARAMS", "Invalid minAmountAtomic value.");
  }
  if (minAmount <= 0n) {
    return baseFail("INVALID_PARAMS", "minAmountAtomic must be positive.");
  }

  const inFlightSet = params.replayStore
    ? getInFlightSet(params.replayStore)
    : null;
  if (inFlightSet) {
    if (inFlightSet.has(params.signature)) {
      return baseFail(
        "REPLAY_DETECTED",
        `Transaction signature ${params.signature} is already being verified.`
      );
    }
    inFlightSet.add(params.signature);
  }

  try {
    if (params.replayStore && (await params.replayStore.has(params.signature))) {
      return baseFail(
        "REPLAY_DETECTED",
        `Transaction signature ${params.signature} has already been redeemed.`
      );
    }

    const tx = await client.getTransaction(
      params.signature,
      params.commitment ?? "confirmed"
    );

    if (!tx) {
      return baseFail(
        "TX_NOT_FOUND",
        `Confirmed transaction ${params.signature} not found on ${client.network}.`
      );
    }

    if (!tx.meta || tx.meta.err !== null) {
      return baseFail(
        "TX_FAILED",
        `Transaction failed on-chain: ${JSON.stringify(tx.meta?.err ?? "missing meta")}`,
        { slot: tx.slot, blockTime: tx.blockTime }
      );
    }

    if (tx.blockTime === null || tx.blockTime === undefined) {
      return baseFail(
        "TX_STALE",
        "Transaction has no blockTime; cannot validate payment freshness.",
        { slot: tx.slot }
      );
    }

    const ageSeconds = nowUnix - tx.blockTime;
    if (ageSeconds > maxTxAgeSeconds) {
      return baseFail(
        "TX_STALE",
        `Transaction age (${ageSeconds}s) exceeds maxTxAgeSeconds (${maxTxAgeSeconds}s).`,
        { slot: tx.slot, blockTime: tx.blockTime, ageSeconds }
      );
    }
    if (ageSeconds < -120) {
      return baseFail(
        "TX_STALE",
        `Transaction blockTime is unexpectedly far in the future (${ageSeconds}s).`,
        { slot: tx.slot, blockTime: tx.blockTime, ageSeconds }
      );
    }

    // Merge static message accountKeys with v0 Address Lookup Table loadedAddresses
    const staticKeys = extractAccountKeyStrings(tx.transaction.message.accountKeys);
    const loadedWritable = tx.meta.loadedAddresses?.writable ?? [];
    const loadedReadonly = tx.meta.loadedAddresses?.readonly ?? [];
    const accountKeys = [...staticKeys, ...loadedWritable, ...loadedReadonly];
    const payer = accountKeys[0] ?? null;

    if (
      params.expectedReference &&
      !accountKeys.includes(params.expectedReference)
    ) {
      return baseFail(
        "REFERENCE_MISSING",
        `Expected Solana Pay reference ${params.expectedReference} was not included in transaction accountKeys.`,
        { slot: tx.slot, blockTime: tx.blockTime, ageSeconds, payer }
      );
    }

    const allInstructions = collectAllInstructions(
      tx.transaction.message.instructions,
      tx.meta.innerInstructions
    );

    const recordRedemption = async (
      amountStr: string
    ): Promise<boolean> => {
      if (!params.replayStore) return true;
      if (await params.replayStore.has(params.signature)) {
        return false;
      }
      await params.replayStore.add({
        signature: params.signature,
        consumedAt: nowUnix,
        resource: params.resource,
        amountAtomic: amountStr
      });
      return true;
    };

    if (isSol) {
      for (const ix of allInstructions) {
        const isSystem =
          ix.program === "system" ||
          ix.programId === SOLANA_PROGRAMS.SYSTEM_PROGRAM;
        if (!isSystem || !ix.parsed || ix.parsed.type !== "transfer") continue;

        const info = ix.parsed.info;
        const source = typeof info.source === "string" ? info.source : "";
        const dest = typeof info.destination === "string" ? info.destination : "";
        const lamportsRaw = info.lamports;
        if (dest !== params.expectedRecipient || lamportsRaw === undefined) continue;
        // Reject self-transfer wash instructions
        if (source && source === dest) continue;

        let effectiveReceived = BigInt(String(lamportsRaw));

        // Verify net lamport balance increase when recipient is not the fee payer
        const destIdx = accountKeys.indexOf(dest);
        if (
          destIdx >= 0 &&
          dest !== payer &&
          Array.isArray(tx.meta.preBalances) &&
          Array.isArray(tx.meta.postBalances) &&
          tx.meta.preBalances[destIdx] !== undefined &&
          tx.meta.postBalances[destIdx] !== undefined
        ) {
          const netLamportDelta =
            BigInt(tx.meta.postBalances[destIdx]) -
            BigInt(tx.meta.preBalances[destIdx]);
          if (netLamportDelta < effectiveReceived) {
            effectiveReceived = netLamportDelta > 0n ? netLamportDelta : 0n;
          }
        }

        if (effectiveReceived >= minAmount) {
          const ok = await recordRedemption(effectiveReceived.toString());
          if (!ok) {
            return baseFail(
              "REPLAY_DETECTED",
              `Transaction signature ${params.signature} has already been redeemed.`
            );
          }
          return {
            valid: true,
            code: "VERIFIED",
            reason: `Verified native SOL transfer of ${effectiveReceived} lamports to ${params.expectedRecipient}.`,
            network: client.network,
            signature: params.signature,
            slot: tx.slot,
            blockTime: tx.blockTime,
            ageSeconds,
            payer: source || payer,
            recipient: params.expectedRecipient,
            asset: "SOL",
            amountAtomic: effectiveReceived.toString(),
            instructionType: "system.transfer"
          };
        }
      }

      return baseFail(
        "PAYMENT_NOT_MATCHED",
        `No system.transfer instruction to ${params.expectedRecipient} with >= ${minAmount} lamports found.`,
        { slot: tx.slot, blockTime: tx.blockTime, ageSeconds, payer }
      );
    }

    // Build lookup of post/pre token balances by account pubkey to verify owner & mint
    const postBalByAcct = new Map<
      string,
      { owner?: string; mint: string; amount: bigint }
    >();
    const preBalByAcct = new Map<string, bigint>();

    for (const pre of tx.meta.preTokenBalances ?? []) {
      const acct = accountKeys[pre.accountIndex];
      if (acct) {
        preBalByAcct.set(acct, BigInt(pre.uiTokenAmount.amount));
      }
    }
    for (const post of tx.meta.postTokenBalances ?? []) {
      const acct = accountKeys[post.accountIndex];
      if (acct) {
        postBalByAcct.set(acct, {
          owner: post.owner,
          mint: post.mint,
          amount: BigInt(post.uiTokenAmount.amount)
        });
      }
    }

    for (const ix of allInstructions) {
      const isSplProgram =
        ix.program === "spl-token" ||
        ix.program === "spl-token-2022" ||
        ix.programId === SOLANA_PROGRAMS.SPL_TOKEN ||
        ix.programId === SOLANA_PROGRAMS.TOKEN_2022;

      if (!isSplProgram || !ix.parsed) continue;
      const ixType = ix.parsed.type;
      if (
        ixType !== "transfer" &&
        ixType !== "transferChecked" &&
        ixType !== "transferCheckedWithFee"
      ) {
        continue;
      }

      const info = ix.parsed.info;
      const source = typeof info.source === "string" ? info.source : "";
      const destination =
        typeof info.destination === "string" ? info.destination : "";
      if (!destination) continue;
      // Reject SPL self-transfers to the exact same token account
      if (source && source === destination) continue;

      let amountAtomic: bigint | null = null;
      if (ixType === "transferChecked" || ixType === "transferCheckedWithFee") {
        const tokenAmount = info.tokenAmount as { amount?: string } | undefined;
        if (tokenAmount?.amount) {
          amountAtomic = BigInt(tokenAmount.amount);
        } else if (typeof info.amount === "string") {
          amountAtomic = BigInt(info.amount);
        }
        if (amountAtomic !== null && ixType === "transferCheckedWithFee") {
          const feeAmount = info.feeAmount as { amount?: string } | undefined;
          const fee = feeAmount?.amount
            ? BigInt(feeAmount.amount)
            : typeof info.fee === "string"
              ? BigInt(info.fee)
              : 0n;
          amountAtomic = amountAtomic > fee ? amountAtomic - fee : 0n;
        }
      } else if (typeof info.amount === "string") {
        amountAtomic = BigInt(info.amount);
      }

      if (amountAtomic === null || amountAtomic < minAmount) continue;

      // Resolve destination token account owner and mint
      let destOwner: string | undefined;
      let destMint: string | undefined =
        typeof info.mint === "string" ? info.mint : undefined;

      const postInfo = postBalByAcct.get(destination);
      if (postInfo) {
        destOwner = postInfo.owner;
        destMint = destMint ?? postInfo.mint;
      }

      // Fallback: if destination equals expectedRecipient directly (direct ATA specified as recipient)
      const directRecipientMatch = destination === params.expectedRecipient;

      // If owner or mint still unknown, inspect the token account via RPC
      if ((!destOwner && !directRecipientMatch) || !destMint) {
        const destAcct = await client.getAccountInfo(destination);
        const data = destAcct.value?.data as ParsedAccountData | undefined;
        if (data && typeof data === "object" && "parsed" in data) {
          const parsedInfo = data.parsed.info;
          if (!destOwner && typeof parsedInfo.owner === "string") {
            destOwner = parsedInfo.owner;
          }
          if (!destMint && typeof parsedInfo.mint === "string") {
            destMint = parsedInfo.mint;
          }
        }
      }

      const ownerMatches =
        destOwner === params.expectedRecipient || directRecipientMatch;
      const mintMatches = destMint === asset;

      if (!ownerMatches || !mintMatches) continue;

      // Verify net balance delta (protects against Token-2022 100% fee and same-tx wash transfers)
      let effectiveReceived = amountAtomic;
      if (postInfo) {
        const preAmt = preBalByAcct.get(destination) ?? 0n;
        const delta = postInfo.amount - preAmt;
        if (delta < effectiveReceived) {
          effectiveReceived = delta > 0n ? delta : 0n;
        }
      }

      if (effectiveReceived < minAmount) continue;

      const ok = await recordRedemption(effectiveReceived.toString());
      if (!ok) {
        return baseFail(
          "REPLAY_DETECTED",
          `Transaction signature ${params.signature} has already been redeemed.`
        );
      }

      return {
        valid: true,
        code: "VERIFIED",
        reason: `Verified SPL ${ixType} of ${effectiveReceived} atomic units (mint=${asset}) to ${params.expectedRecipient}.`,
        network: client.network,
        signature: params.signature,
        slot: tx.slot,
        blockTime: tx.blockTime,
        ageSeconds,
        payer: typeof info.authority === "string" ? info.authority : payer,
        recipient: params.expectedRecipient,
        asset,
        amountAtomic: effectiveReceived.toString(),
        instructionType: `spl-token.${ixType}`
      };
    }

    return baseFail(
      "PAYMENT_NOT_MATCHED",
      `No matching SPL transfer/transferChecked/transferCheckedWithFee to ${params.expectedRecipient} for mint ${asset} with >= ${minAmount} atomic units found.`,
      { slot: tx.slot, blockTime: tx.blockTime, ageSeconds, payer }
    );
  } finally {
    if (inFlightSet) {
      inFlightSet.delete(params.signature);
    }
  }
}

export interface X402HttpRequest {
  url?: string;
  headers: Record<string, string | string[] | undefined> | Headers;
}

export interface X402HttpResponse {
  status: number;
  headers: Record<string, string>;
  body: unknown;
}

export interface WithSolanaX402Options
  extends Omit<SolanaX402ChallengeConfig, "resource">,
    SolanaRpcOptions {
  replayStore?: ReplayStore;
  signatureHeader?: string;
  nowUnix?: () => number;
}

function readHeader(
  headers: Record<string, string | string[] | undefined> | Headers,
  name: string
): string | undefined {
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(name) ?? undefined;
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

function extractPaymentSignature(
  headers: Record<string, string | string[] | undefined> | Headers,
  customHeader?: string
): string | undefined {
  const candidates = [
    customHeader,
    "x-payment-signature",
    "x-solana-signature",
    "x-payment"
  ].filter((x): x is string => Boolean(x));

  for (const key of candidates) {
    const raw = readHeader(headers, key);
    if (!raw) continue;
    const trimmed = raw.trim();
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed) as {
          signature?: unknown;
          txSignature?: unknown;
        };
        if (
          typeof parsed.signature === "string" &&
          parsed.signature.trim().length > 0
        ) {
          return parsed.signature.trim();
        }
        if (
          typeof parsed.txSignature === "string" &&
          parsed.txSignature.trim().length > 0
        ) {
          return parsed.txSignature.trim();
        }
        continue;
      } catch {
        continue;
      }
    }
    return trimmed;
  }
  return undefined;
}

export function withSolanaX402(
  options: WithSolanaX402Options,
  handler: (
    req: X402HttpRequest,
    receipt: X402VerifyResult
  ) => Promise<X402HttpResponse> | X402HttpResponse
): (req: X402HttpRequest) => Promise<X402HttpResponse> {
  const replayStore = options.replayStore ?? new MemoryReplayStore();

  return async (req: X402HttpRequest): Promise<X402HttpResponse> => {
    const resource = req.url ?? "/";
    const signature = extractPaymentSignature(
      req.headers,
      options.signatureHeader
    );

    if (!signature) {
      const challenge = createSolanaX402Challenge({
        ...options,
        resource
      });
      return {
        status: 402,
        headers: {
          "content-type": "application/json",
          ...challenge.headers
        },
        body: {
          error: "Payment Required",
          challenge
        }
      };
    }

    const receipt = await verifySolanaX402Payment({
      signature,
      expectedRecipient: options.recipient,
      minAmountAtomic: options.minAmountAtomic,
      asset: options.asset,
      expectedReference: options.reference,
      maxTxAgeSeconds: options.maxTxAgeSeconds,
      nowUnix: options.nowUnix ? options.nowUnix() : undefined,
      replayStore,
      resource,
      network: options.network,
      rpcUrl: options.rpcUrl,
      timeoutMs: options.timeoutMs,
      retries: options.retries,
      fetchImpl: options.fetchImpl
    });

    if (!receipt.valid) {
      const challenge = createSolanaX402Challenge({
        ...options,
        resource
      });
      return {
        status: 402,
        headers: {
          "content-type": "application/json",
          ...challenge.headers,
          "X-Payment-Error": receipt.code
        },
        body: {
          error: "Payment Verification Failed",
          verification: receipt,
          challenge
        }
      };
    }

    const res = await handler(req, receipt);
    return {
      ...res,
      headers: {
        ...res.headers,
        "X-Payment-Verified": "true",
        "X-Payment-Signature": receipt.signature
      }
    };
  };
}
