import {
  formatAtomicAmount,
  isValidSolanaAddress,
  LAMPORTS_PER_SOL,
  ParsedAccountData,
  SOLANA_NETWORKS,
  SOLANA_PROGRAMS,
  SolanaNetwork,
  SolanaRpcClient,
  SolanaRpcOptions
} from "./rpc.js";

export type Verdict = "PASS" | "WARN" | "FAIL";

export interface PreflightCheck {
  id: string;
  status: Verdict;
  message: string;
  detail?: string;
}

export interface TokenExtensionFinding {
  extension: string;
  risk: Verdict;
  state: Record<string, unknown>;
  note: string;
}

export interface MintPreflightReport {
  kind: "mint";
  verdict: Verdict;
  network: SolanaNetwork;
  rpcUrl: string;
  slot: number | null;
  mint: string;
  tokenProgram: string | null;
  isToken2022: boolean;
  isInitialized: boolean;
  decimals: number | null;
  supply: string | null;
  supplyUi: string | null;
  mintAuthority: string | null;
  freezeAuthority: string | null;
  extensions: TokenExtensionFinding[];
  checks: PreflightCheck[];
  summary: string;
}

export interface ProgramPreflightReport {
  kind: "program";
  verdict: Verdict;
  network: SolanaNetwork;
  rpcUrl: string;
  slot: number | null;
  programId: string;
  executable: boolean;
  owner: string | null;
  upgradeable: boolean;
  programDataAddress: string | null;
  upgradeAuthority: string | null;
  lastDeploySlot: number | null;
  checks: PreflightCheck[];
  summary: string;
}

export interface WalletPreflightReport {
  kind: "wallet";
  verdict: Verdict;
  network: SolanaNetwork;
  rpcUrl: string;
  slot: number | null;
  wallet: string;
  solLamports: string;
  solBalance: string;
  usdcMint: string;
  usdcRawAmount: string;
  usdcBalance: string;
  usdcTokenAccounts: number;
  checks: PreflightCheck[];
  summary: string;
}

export interface WalletPreflightOptions extends SolanaRpcOptions {
  minSol?: number;
  minUsdc?: number;
  usdcMint?: string;
}

function computeVerdict(checks: PreflightCheck[]): Verdict {
  if (checks.some((c) => c.status === "FAIL")) return "FAIL";
  if (checks.some((c) => c.status === "WARN")) return "WARN";
  return "PASS";
}

function isParsedAccountData(data: unknown): data is ParsedAccountData {
  return (
    typeof data === "object" &&
    data !== null &&
    !Array.isArray(data) &&
    "parsed" in data
  );
}

function analyzeToken2022Extension(rawExt: unknown): TokenExtensionFinding {
  const extObj =
    typeof rawExt === "object" && rawExt !== null
      ? (rawExt as Record<string, unknown>)
      : {};
  const name =
    typeof extObj.extension === "string" ? extObj.extension : "unknown";
  const state =
    typeof extObj.state === "object" && extObj.state !== null
      ? (extObj.state as Record<string, unknown>)
      : {};

  switch (name) {
    case "permanentDelegate": {
      const delegate = state.delegate ?? null;
      return {
        extension: name,
        risk: delegate ? "WARN" : "PASS",
        state,
        note: delegate
          ? `PermanentDelegate (${String(delegate)}) can transfer or burn tokens from any holder account without owner signature.`
          : "PermanentDelegate extension present with null delegate."
      };
    }
    case "transferFeeConfig": {
      const newerFee =
        typeof state.newerTransferFee === "object" &&
        state.newerTransferFee !== null
          ? (state.newerTransferFee as Record<string, unknown>)
          : {};
      const olderFee =
        typeof state.olderTransferFee === "object" &&
        state.olderTransferFee !== null
          ? (state.olderTransferFee as Record<string, unknown>)
          : {};
      const newerBps = Number(newerFee.transferFeeBasisPoints ?? 0);
      const olderBps = Number(olderFee.transferFeeBasisPoints ?? 0);
      const configAuthority =
        typeof state.transferFeeConfigAuthority === "string"
          ? state.transferFeeConfigAuthority
          : null;
      const maxBps = Math.max(
        Number.isFinite(newerBps) ? newerBps : 0,
        Number.isFinite(olderBps) ? olderBps : 0
      );
      const authNote = configAuthority
        ? ` Fee config authority (${configAuthority}) can modify future fees.`
        : "";
      return {
        extension: name,
        risk: maxBps > 0 || configAuthority ? "WARN" : "PASS",
        state,
        note: `TransferFeeConfig detected (newer=${newerBps} bps, older=${olderBps} bps).${authNote} Recipients may receive less than the gross transfer amount; x402 verifiers must check net received balances.`
      };
    }
    case "nonTransferable":
      return {
        extension: name,
        risk: "FAIL",
        state,
        note: "NonTransferable (soulbound) mint cannot be used for agent payments or x402 transfers."
      };
    case "transferHook": {
      const hookProgram =
        typeof state.programId === "string" ? state.programId : null;
      const hookAuthority =
        typeof state.authority === "string" ? state.authority : null;
      const hasRisk = Boolean(hookProgram || hookAuthority);
      const parts: string[] = [];
      if (hookProgram) {
        parts.push(
          `TransferHook invokes external program ${hookProgram} on every transfer, adding compute and execution risk.`
        );
      }
      if (hookAuthority) {
        parts.push(
          `TransferHook authority (${hookAuthority}) can update the hook program.`
        );
      }
      return {
        extension: name,
        risk: hasRisk ? "WARN" : "PASS",
        state,
        note: hasRisk
          ? parts.join(" ")
          : "TransferHook extension present with null programId and null authority."
      };
    }
    case "pausable": {
      const paused = Boolean(state.paused);
      const authority =
        typeof state.authority === "string" ? state.authority : null;
      return {
        extension: name,
        risk: paused ? "FAIL" : authority ? "WARN" : "PASS",
        state,
        note: paused
          ? "Pausable mint is currently paused; token transfers are halted."
          : authority
            ? `Pausable extension active with authority (${authority}) able to halt transfers.`
            : "Pausable extension present with null authority and unpaused state."
      };
    }
    case "defaultAccountState": {
      const defaultState = String(state.accountState ?? "");
      const isFrozen = defaultState.toLowerCase() === "frozen";
      return {
        extension: name,
        risk: isFrozen ? "WARN" : "PASS",
        state,
        note: isFrozen
          ? "DefaultAccountState is frozen; new recipient ATAs cannot move funds until thawed by freezeAuthority."
          : `DefaultAccountState is ${defaultState || "initialized"}.`
      };
    }
    case "mintCloseAuthority": {
      const closeAuth = state.closeAuthority ?? null;
      return {
        extension: name,
        risk: closeAuth ? "WARN" : "PASS",
        state,
        note: closeAuth
          ? `MintCloseAuthority (${String(closeAuth)}) can close the mint account once supply reaches zero.`
          : "MintCloseAuthority is unset."
      };
    }
    default:
      return {
        extension: name,
        risk: "PASS",
        state,
        note: `Token-2022 extension "${name}" detected.`
      };
  }
}

export async function preflightSolanaMint(
  mintAddress: string,
  options: SolanaRpcOptions = {}
): Promise<MintPreflightReport> {
  const client = new SolanaRpcClient(options);
  const checks: PreflightCheck[] = [];

  if (!isValidSolanaAddress(mintAddress)) {
    checks.push({
      id: "mint_address_format",
      status: "FAIL",
      message: "Invalid Solana base58 mint address (expected 32-byte pubkey)."
    });
    return {
      kind: "mint",
      verdict: "FAIL",
      network: client.network,
      rpcUrl: client.rpcUrl,
      slot: null,
      mint: mintAddress,
      tokenProgram: null,
      isToken2022: false,
      isInitialized: false,
      decimals: null,
      supply: null,
      supplyUi: null,
      mintAuthority: null,
      freezeAuthority: null,
      extensions: [],
      checks,
      summary: `Mint preflight FAILED: "${mintAddress}" is not a valid Solana public key.`
    };
  }

  checks.push({
    id: "mint_address_format",
    status: "PASS",
    message: "Valid 32-byte Solana base58 address."
  });

  const acctRes = await client.getAccountInfo(mintAddress);
  const slot = acctRes.context?.slot ?? null;
  const account = acctRes.value;

  if (!account) {
    checks.push({
      id: "mint_account_exists",
      status: "FAIL",
      message: `Account ${mintAddress} does not exist on ${client.network}.`
    });
    return {
      kind: "mint",
      verdict: "FAIL",
      network: client.network,
      rpcUrl: client.rpcUrl,
      slot,
      mint: mintAddress,
      tokenProgram: null,
      isToken2022: false,
      isInitialized: false,
      decimals: null,
      supply: null,
      supplyUi: null,
      mintAuthority: null,
      freezeAuthority: null,
      extensions: [],
      checks,
      summary: `Mint preflight FAILED: account not found on ${client.network}.`
    };
  }

  const isSplToken = account.owner === SOLANA_PROGRAMS.SPL_TOKEN;
  const isToken2022 = account.owner === SOLANA_PROGRAMS.TOKEN_2022;

  if (!isSplToken && !isToken2022) {
    checks.push({
      id: "mint_owner_program",
      status: "FAIL",
      message: `Account owner ${account.owner} is neither SPL Token nor Token-2022.`
    });
    return {
      kind: "mint",
      verdict: "FAIL",
      network: client.network,
      rpcUrl: client.rpcUrl,
      slot,
      mint: mintAddress,
      tokenProgram: account.owner,
      isToken2022: false,
      isInitialized: false,
      decimals: null,
      supply: null,
      supplyUi: null,
      mintAuthority: null,
      freezeAuthority: null,
      extensions: [],
      checks,
      summary: `Mint preflight FAILED: owner ${account.owner} is not a token program.`
    };
  }

  checks.push({
    id: "mint_owner_program",
    status: "PASS",
    message: isToken2022
      ? "Owned by SPL Token-2022 (Token Extensions) program."
      : "Owned by canonical SPL Token program.",
    detail: account.owner
  });

  if (!isParsedAccountData(account.data) || account.data.parsed.type !== "mint") {
    checks.push({
      id: "mint_parsed_type",
      status: "FAIL",
      message: "Account is owned by a token program but is not a parsed mint account."
    });
    return {
      kind: "mint",
      verdict: "FAIL",
      network: client.network,
      rpcUrl: client.rpcUrl,
      slot,
      mint: mintAddress,
      tokenProgram: account.owner,
      isToken2022,
      isInitialized: false,
      decimals: null,
      supply: null,
      supplyUi: null,
      mintAuthority: null,
      freezeAuthority: null,
      extensions: [],
      checks,
      summary: "Mint preflight FAILED: account is not an SPL mint."
    };
  }

  const info = account.data.parsed.info;
  const isInitialized = Boolean(info.isInitialized);
  const decimals = typeof info.decimals === "number" ? info.decimals : null;
  const supply = typeof info.supply === "string" ? info.supply : null;
  let supplyUi: string | null = null;
  if (supply !== null && decimals !== null) {
    try {
      supplyUi = formatAtomicAmount(BigInt(supply), decimals);
    } catch {
      supplyUi = null;
    }
  }
  const mintAuthority =
    typeof info.mintAuthority === "string" ? info.mintAuthority : null;
  const freezeAuthority =
    typeof info.freezeAuthority === "string" ? info.freezeAuthority : null;

  checks.push({
    id: "mint_initialized",
    status: isInitialized ? "PASS" : "FAIL",
    message: isInitialized
      ? `Mint initialized (decimals=${decimals}, supply=${supplyUi ?? supply}).`
      : "Mint account is not initialized."
  });

  checks.push({
    id: "mint_authority",
    status: mintAuthority ? "WARN" : "PASS",
    message: mintAuthority
      ? `Active mintAuthority detected (${mintAuthority}). Supply is mutable.`
      : "Mint authority is revoked (null). Supply is fixed.",
    detail: mintAuthority ?? undefined
  });

  checks.push({
    id: "freeze_authority",
    status: freezeAuthority ? "WARN" : "PASS",
    message: freezeAuthority
      ? `Active freezeAuthority detected (${freezeAuthority}). Token accounts can be frozen by issuer.`
      : "Freeze authority is revoked (null). Token accounts cannot be frozen.",
    detail: freezeAuthority ?? undefined
  });

  const rawExtensions = Array.isArray(info.extensions) ? info.extensions : [];
  const extensions = rawExtensions.map(analyzeToken2022Extension);

  for (const ext of extensions) {
    if (ext.risk !== "PASS") {
      checks.push({
        id: `token2022_ext_${ext.extension}`,
        status: ext.risk,
        message: ext.note
      });
    }
  }

  const verdict = computeVerdict(checks);
  const riskTags: string[] = [];
  if (mintAuthority) riskTags.push("active mintAuthority");
  if (freezeAuthority) riskTags.push("active freezeAuthority");
  for (const ext of extensions) {
    if (ext.risk !== "PASS") riskTags.push(`Token-2022 ${ext.extension}`);
  }

  const summary =
    verdict === "PASS"
      ? `Mint ${mintAddress} PASSED on ${client.network} (${isToken2022 ? "Token-2022" : "SPL Token"}, ${decimals} decimals, fixed authorities).`
      : `Mint ${mintAddress} returned ${verdict} on ${client.network}: ${riskTags.join(", ") || "check failures detected"}.`;

  return {
    kind: "mint",
    verdict,
    network: client.network,
    rpcUrl: client.rpcUrl,
    slot,
    mint: mintAddress,
    tokenProgram: account.owner,
    isToken2022,
    isInitialized,
    decimals,
    supply,
    supplyUi,
    mintAuthority,
    freezeAuthority,
    extensions,
    checks,
    summary
  };
}

export async function preflightSolanaProgram(
  programId: string,
  options: SolanaRpcOptions = {}
): Promise<ProgramPreflightReport> {
  const client = new SolanaRpcClient(options);
  const checks: PreflightCheck[] = [];

  if (!isValidSolanaAddress(programId)) {
    checks.push({
      id: "program_address_format",
      status: "FAIL",
      message: "Invalid Solana base58 program ID (expected 32-byte pubkey)."
    });
    return {
      kind: "program",
      verdict: "FAIL",
      network: client.network,
      rpcUrl: client.rpcUrl,
      slot: null,
      programId,
      executable: false,
      owner: null,
      upgradeable: false,
      programDataAddress: null,
      upgradeAuthority: null,
      lastDeploySlot: null,
      checks,
      summary: `Program preflight FAILED: "${programId}" is not a valid Solana public key.`
    };
  }

  checks.push({
    id: "program_address_format",
    status: "PASS",
    message: "Valid 32-byte Solana base58 program ID."
  });

  const acctRes = await client.getAccountInfo(programId);
  const slot = acctRes.context?.slot ?? null;
  const account = acctRes.value;

  if (!account) {
    checks.push({
      id: "program_exists",
      status: "FAIL",
      message: `Program account ${programId} not found on ${client.network}.`
    });
    return {
      kind: "program",
      verdict: "FAIL",
      network: client.network,
      rpcUrl: client.rpcUrl,
      slot,
      programId,
      executable: false,
      owner: null,
      upgradeable: false,
      programDataAddress: null,
      upgradeAuthority: null,
      lastDeploySlot: null,
      checks,
      summary: `Program preflight FAILED: account not found on ${client.network}.`
    };
  }

  if (!account.executable) {
    checks.push({
      id: "program_executable",
      status: "FAIL",
      message: `Account ${programId} exists but executable=false (owner=${account.owner}).`
    });
    return {
      kind: "program",
      verdict: "FAIL",
      network: client.network,
      rpcUrl: client.rpcUrl,
      slot,
      programId,
      executable: false,
      owner: account.owner,
      upgradeable: false,
      programDataAddress: null,
      upgradeAuthority: null,
      lastDeploySlot: null,
      checks,
      summary: `Program preflight FAILED: account ${programId} is not executable.`
    };
  }

  checks.push({
    id: "program_executable",
    status: "PASS",
    message: `Account is executable (loader=${account.owner}).`
  });

  let upgradeable = false;
  let programDataAddress: string | null = null;
  let upgradeAuthority: string | null = null;
  let lastDeploySlot: number | null = null;

  if (account.owner === SOLANA_PROGRAMS.BPF_LOADER_UPGRADEABLE) {
    if (
      isParsedAccountData(account.data) &&
      account.data.parsed.type === "program" &&
      typeof account.data.parsed.info.programData === "string"
    ) {
      programDataAddress = account.data.parsed.info.programData;
      const progDataRes = await client.getAccountInfo(programDataAddress);
      const progDataAccount = progDataRes.value;

      if (
        progDataAccount &&
        isParsedAccountData(progDataAccount.data) &&
        progDataAccount.data.parsed.type === "programData"
      ) {
        const pdInfo = progDataAccount.data.parsed.info;
        upgradeAuthority =
          typeof pdInfo.authority === "string" ? pdInfo.authority : null;
        lastDeploySlot =
          typeof pdInfo.slot === "number" ? pdInfo.slot : null;
        upgradeable = upgradeAuthority !== null;

        checks.push({
          id: "program_upgrade_authority",
          status: upgradeable ? "WARN" : "PASS",
          message: upgradeable
            ? `Program is upgradeable by authority ${upgradeAuthority} (last deployed at slot ${lastDeploySlot ?? "unknown"}).`
            : `ProgramData upgrade authority is revoked (null). Bytecode is immutable.`,
          detail: upgradeAuthority ?? undefined
        });
      } else {
        checks.push({
          id: "program_data_lookup",
          status: "WARN",
          message: `Could not parse ProgramData account ${programDataAddress}.`
        });
      }
    } else {
      checks.push({
        id: "program_data_pointer",
        status: "WARN",
        message: "Upgradeable loader account did not return parsed programData pointer."
      });
    }
  } else if (
    account.owner === SOLANA_PROGRAMS.BPF_LOADER_2 ||
    account.owner === SOLANA_PROGRAMS.BPF_LOADER_DEPRECATED ||
    account.owner === SOLANA_PROGRAMS.NATIVE_LOADER
  ) {
    checks.push({
      id: "program_upgrade_authority",
      status: "PASS",
      message: `Program uses immutable loader (${account.owner}).`
    });
  } else {
    checks.push({
      id: "program_loader_unknown",
      status: "WARN",
      message: `Executable account uses non-standard loader ${account.owner}.`
    });
  }

  const verdict = computeVerdict(checks);
  const summary =
    verdict === "PASS"
      ? `Program ${programId} PASSED on ${client.network} (executable, immutable).`
      : `Program ${programId} returned ${verdict} on ${client.network}${upgradeAuthority ? ` (upgradeAuthority=${upgradeAuthority})` : ""}.`;

  return {
    kind: "program",
    verdict,
    network: client.network,
    rpcUrl: client.rpcUrl,
    slot,
    programId,
    executable: true,
    owner: account.owner,
    upgradeable,
    programDataAddress,
    upgradeAuthority,
    lastDeploySlot,
    checks,
    summary
  };
}

export async function preflightSolanaWallet(
  walletAddress: string,
  options: WalletPreflightOptions = {}
): Promise<WalletPreflightReport> {
  const client = new SolanaRpcClient(options);
  const minSol = options.minSol ?? 0.005;
  const minUsdc = options.minUsdc ?? 0;
  const usdcMint = options.usdcMint ?? SOLANA_NETWORKS[client.network].usdcMint;
  const checks: PreflightCheck[] = [];

  const failEarly = (summary: string): WalletPreflightReport => ({
    kind: "wallet",
    verdict: "FAIL",
    network: client.network,
    rpcUrl: client.rpcUrl,
    slot: null,
    wallet: walletAddress,
    solLamports: "0",
    solBalance: "0",
    usdcMint,
    usdcRawAmount: "0",
    usdcBalance: "0",
    usdcTokenAccounts: 0,
    checks,
    summary
  });

  if (!isValidSolanaAddress(walletAddress)) {
    checks.push({
      id: "wallet_address_format",
      status: "FAIL",
      message: "Invalid Solana base58 wallet address (expected 32-byte pubkey)."
    });
    return failEarly(
      `Wallet preflight FAILED: "${walletAddress}" is not a valid Solana public key.`
    );
  }

  checks.push({
    id: "wallet_address_format",
    status: "PASS",
    message: "Valid 32-byte Solana base58 wallet address."
  });

  if (!isValidSolanaAddress(usdcMint)) {
    checks.push({
      id: "wallet_usdc_mint_format",
      status: "FAIL",
      message: `Invalid Solana base58 token mint address: "${usdcMint}".`
    });
    return failEarly(
      `Wallet preflight FAILED: "${usdcMint}" is not a valid SPL token mint.`
    );
  }

  if (!Number.isFinite(minSol) || minSol < 0) {
    checks.push({
      id: "wallet_min_sol_param",
      status: "FAIL",
      message: `Invalid minSol threshold (${String(minSol)}); expected a finite number >= 0.`
    });
    return failEarly("Wallet preflight FAILED: invalid minSol threshold.");
  }

  if (!Number.isFinite(minUsdc) || minUsdc < 0) {
    checks.push({
      id: "wallet_min_usdc_param",
      status: "FAIL",
      message: `Invalid minUsdc threshold (${String(minUsdc)}); expected a finite number >= 0.`
    });
    return failEarly("Wallet preflight FAILED: invalid minUsdc threshold.");
  }

  const [balRes, tokRes] = await Promise.all([
    client.getBalance(walletAddress),
    client.getTokenAccountsByOwner(walletAddress, { mint: usdcMint })
  ]);

  const slot = balRes.context?.slot ?? tokRes.context?.slot ?? null;
  const lamports = BigInt(balRes.value ?? 0);
  const solBalance = formatAtomicAmount(lamports, 9);
  const minLamports = BigInt(Math.round(minSol * Number(LAMPORTS_PER_SOL)));

  if (lamports === 0n && minLamports > 0n) {
    checks.push({
      id: "wallet_sol_gas",
      status: "FAIL",
      message: `SOL balance is 0 (requires at least ${minSol} SOL for transaction fees and ATA rent).`
    });
  } else if (lamports < minLamports) {
    checks.push({
      id: "wallet_sol_gas",
      status: "WARN",
      message: `Low SOL balance (${solBalance} SOL < recommended ${minSol} SOL for fees and ATA rent).`
    });
  } else {
    checks.push({
      id: "wallet_sol_gas",
      status: "PASS",
      message: `SOL balance ready (${solBalance} SOL >= ${minSol} SOL threshold).`
    });
  }

  const tokenAccounts = tokRes.value ?? [];
  let totalUsdcRaw = 0n;
  let unfrozenUsdcRaw = 0n;
  let frozenAccounts = 0;
  let usdcDecimals = 6;

  for (const entry of tokenAccounts) {
    if (isParsedAccountData(entry.account.data)) {
      const info = entry.account.data.parsed.info;
      const tokenAmount = info.tokenAmount as
        | { amount?: string; decimals?: number }
        | undefined;
      const isFrozen =
        typeof info.state === "string" && info.state.toLowerCase() === "frozen";
      if (isFrozen) frozenAccounts++;
      if (tokenAmount?.amount) {
        try {
          const amt = BigInt(tokenAmount.amount);
          totalUsdcRaw += amt;
          if (!isFrozen) {
            unfrozenUsdcRaw += amt;
          }
        } catch {
          // Ignore malformed RPC amount string
        }
      }
      if (typeof tokenAmount?.decimals === "number") {
        usdcDecimals = tokenAmount.decimals;
      }
    }
  }

  const usdcBalance = formatAtomicAmount(totalUsdcRaw, usdcDecimals);
  const unfrozenBalance = formatAtomicAmount(unfrozenUsdcRaw, usdcDecimals);
  const minUsdcRaw = BigInt(Math.round(minUsdc * 10 ** usdcDecimals));

  if (frozenAccounts > 0) {
    const frozenStatus: Verdict =
      minUsdcRaw > 0n && unfrozenUsdcRaw < minUsdcRaw ? "FAIL" : "WARN";
    checks.push({
      id: "wallet_usdc_frozen",
      status: frozenStatus,
      message: `Detected ${frozenAccounts} frozen token account(s) for mint ${usdcMint}. Spendable (unfrozen) balance is ${unfrozenBalance} USDC.`
    });
  }

  if (minUsdcRaw > 0n && unfrozenUsdcRaw < minUsdcRaw) {
    checks.push({
      id: "wallet_usdc_balance",
      status: "FAIL",
      message: `Insufficient spendable USDC balance (${unfrozenBalance} USDC unfrozen < required ${minUsdc} USDC on mint ${usdcMint}).`
    });
  } else if (tokenAccounts.length === 0) {
    checks.push({
      id: "wallet_usdc_balance",
      status: "WARN",
      message: `No USDC token account found for mint ${usdcMint}. First transfer will require ATA creation rent (~0.00204 SOL).`
    });
  } else {
    checks.push({
      id: "wallet_usdc_balance",
      status: "PASS",
      message: `USDC balance ${usdcBalance} across ${tokenAccounts.length} token account(s).`
    });
  }

  const verdict = computeVerdict(checks);
  const summary = `Wallet ${walletAddress} returned ${verdict} on ${client.network}: ${solBalance} SOL, ${usdcBalance} USDC.`;

  return {
    kind: "wallet",
    verdict,
    network: client.network,
    rpcUrl: client.rpcUrl,
    slot,
    wallet: walletAddress,
    solLamports: lamports.toString(),
    solBalance,
    usdcMint,
    usdcRawAmount: totalUsdcRaw.toString(),
    usdcBalance,
    usdcTokenAccounts: tokenAccounts.length,
    checks,
    summary
  };
}
