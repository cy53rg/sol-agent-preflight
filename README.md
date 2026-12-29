# sol-agent-preflight

Zero-custody TypeScript SDK, 7-tool stdio MCP server, CLI, and live browser workbench for **Solana AI agents, Solana Pay, and x402 SVM (USDC/SOL) developer tooling**.

Built by [MeshFrontLab](https://github.com/cy53rg/sol-agent-preflight).

- **Live Browser Workbench:** [https://cy53rg.github.io/sol-agent-preflight/](https://cy53rg.github.io/sol-agent-preflight/)
- **Zero Custody:** Never holds private keys, never signs transactions, and never requires native C++/Rust bindings. Runs on standard Solana JSON-RPC over native `fetch`.

## Why sol-agent-preflight

Autonomous Solana agents face four recurring production failure modes:

1. **Silent Token-2022 & Mint Authority Traps:** Accepting or trading an SPL or Token-2022 mint without checking `mintAuthority`, `freezeAuthority`, `permanentDelegate`, `transferFeeConfig`, or `nonTransferable` extensions can silently burn funds or break exact-amount payment accounting.
2. **Mutable Program Counterparty Risk:** Interacting with an unverified address that is non-executable or still controlled by an active BPF Loader Upgradeable authority without explicit awareness.
3. **x402 & Solana Pay Verification Gaps:** Naive HTTP 402 endpoints check only that a transaction exists instead of verifying confirmed `jsonParsed` instructions (`transfer`, `transferChecked`, or `system.transfer`), destination ATA owner, mint match, net post-fee amount, `blockTime` freshness, and crash-safe replay resistance.
4. **Accidental Keypair Leaks:** Coding agents frequently commit `id.json`, 64-byte JSON keypair arrays (`[12, 234, ...]`), Base58 private keys, or keyed RPC URLs into git repositories.

`sol-agent-preflight` packages all four defenses into one lightweight TypeScript SDK, CLI, and 7-tool MCP server.

## Architecture

```
+-------------------------------------------------------------------+
|               sol-agent-preflight (Zero-Custody)                  |
+-------------------------------------------------------------------+
|  TypeScript SDK   |     CLI Binary      |   7-Tool MCP Server     |
+-------------------+---------------------+-------------------------+
|  src/solana/      |  src/x402/          |  src/audit/             |
|  - Pure JSON-RPC  |  - HTTP 402 rail    |  - 64-byte JSON keypair |
|  - Mint + T2022   |  - Solana Pay URLs  |  - Base58 private key   |
|  - BPF Upgrade    |  - SPL/SOL verify   |  - Mnemonic detection   |
|  - Wallet gas/USD |  - FileReplayStore  |  - .env RPC hygiene     |
+-------------------------------------------------------------------+
```

## Quickstart

```bash
git clone https://github.com/cy53rg/sol-agent-preflight.git
cd sol-agent-preflight
npm install
npm run build
npm test
```

## CLI Usage

```bash
# Inspect Mainnet USDC mint
node dist/cli/index.js mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --network mainnet-beta

# Inspect Devnet USDC mint
node dist/cli/index.js mint 4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU --network devnet

# Inspect Token-2022 program (executable + BPF Loader Upgradeable authority)
node dist/cli/index.js program TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb --network mainnet-beta

# Check wallet SOL gas/rent and USDC balance
node dist/cli/index.js wallet <WALLET_PUBKEY> --network devnet --min-sol 0.01 --min-usdc 1

# Build a Solana Pay transfer URL
node dist/cli/index.js pay-url --recipient <WALLET_PUBKEY> --amount 1.5 --spl-token EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v

# Generate an HTTP 402 x402 payment challenge
node dist/cli/index.js x402-challenge --recipient <WALLET_PUBKEY> --amount 1000000 --network mainnet-beta --resource /api/agent

# Verify a confirmed Solana x402 payment signature with crash-safe replay protection
node dist/cli/index.js x402-verify --signature <TX_SIG> --recipient <WALLET_PUBKEY> --min-amount 1000000 --replay-file .replay-store.json

# Scan a repository for leaked Solana keypairs and RPC misconfigurations
node dist/cli/index.js scan .

# Start the 7-tool stdio MCP server
node dist/cli/index.js mcp
```

## 7-Tool MCP Server

Connect `sol-agent-preflight` to Claude Desktop, Cursor, Windsurf, or any MCP-compatible agent client:

```json
{
  "mcpServers": {
    "sol-agent-preflight": {
      "command": "node",
      "args": ["/absolute/path/to/sol-agent-preflight/dist/cli/index.js", "mcp"]
    }
  }
}
```

| MCP Tool | Purpose |
| --- | --- |
| `sol_preflight_mint` | Verifies SPL / Token-2022 mint authorities, decimals, supply, and Token-2022 extensions (`permanentDelegate`, `transferFeeConfig`, `nonTransferable`, `transferHook`) |
| `sol_preflight_program` | Verifies `executable: true`, loader type, BPF Loader Upgradeable `programData` authority, and deploy slot |
| `sol_preflight_wallet` | Validates 32-byte base58 address, SOL rent/gas balance, and SPL USDC balance |
| `sol_x402_challenge` | Creates HTTP 402 challenge headers (`WWW-Authenticate`, `X-Payment-Required`, `X-Solana-Pay-URL`) |
| `sol_x402_verify` | Verifies confirmed SPL `transfer`/`transferChecked` or native SOL `system.transfer` with owner, mint, freshness, reference, and replay protection |
| `sol_build_pay_url` | Generates spec-compliant `solana:<recipient>?amount=...&spl-token=...&reference=...` URLs |
| `sol_scan_repo_secrets` | Static scan for 64-byte JSON keypair arrays, Base58 private keys, mnemonics, and `.env` RPC issues |
| `sol_pq_readiness` | Compute deterministic Solana Ed25519 key-exposure post-quantum readiness (`PASS`/`WARN`/`FAIL`) and NIST FIPS 203/204 payload budgets |

## TypeScript SDK Example

```ts
import {
  preflightSolanaMint,
  withSolanaX402,
  FileReplayStore,
  SOLANA_NETWORKS
} from "sol-agent-preflight";

const mintReport = await preflightSolanaMint(
  SOLANA_NETWORKS["mainnet-beta"].usdcMint,
  { network: "mainnet-beta" }
);
console.log(mintReport.verdict, mintReport.summary);

const paidEndpoint = withSolanaX402(
  {
    recipient: "YOUR_MERCHANT_SOLANA_PUBKEY",
    minAmountAtomic: "1000000", // 1.00 USDC (6 decimals)
    asset: SOLANA_NETWORKS["mainnet-beta"].usdcMint,
    network: "mainnet-beta",
    maxTxAgeSeconds: 300,
    replayStore: new FileReplayStore(".x402-replays.json")
  },
  async (_req, receipt) => ({
    status: 200,
    headers: { "content-type": "application/json" },
    body: { status: "paid", payer: receipt.payer, signature: receipt.signature }
  })
);
```

## Security Model

- **Zero Custody:** All RPC calls are strictly read-only (`getHealth`, `getSlot`, `getAccountInfo`, `getBalance`, `getTokenAccountsByOwner`, `getSignatureStatuses`, `getTransaction`).
- **Atomic Replay Store:** `FileReplayStore` writes to a temporary sibling file and atomically renames over the store file, preventing corruption across crashes or restarts.
- **Redacted Secret Reporting:** `sol_scan_repo_secrets` never prints raw leaked private keys or keypair bytes.

## License

MIT License. Copyright (c) 2026 MeshFrontLab.

## Post-Quantum Security & Cryptographic Agility (NIST FIPS 203/204)

This repository ships MeshFrontLab's zero-dependency Post-Quantum security layer (`src/pq/index.ts`) and a machine-readable CycloneDX 1.6 Cryptographic Bill of Materials ([cbom.json](cbom.json)):

- **HNDL Defense (NIST FIPS 203):** Native Node.js 24+ hybrid `X25519+ML-KEM-768` + `HKDF-SHA-256` + `AES-256-GCM` envelope encryption with AAD-bound suite headers and algorithm-downgrade rejection.
- **Hybrid Agile Receipts (NIST FIPS 204 + Hash-Based Fallback):** Dual-signed `Ed25519+ML-DSA-65` and zero-dependency `Ed25519+WOTS+-SHA256` envelopes with 32-byte `SHA3-256` `pqCommitment` anchors and payload-size budget guards.
- **Quantum-Readiness Auditing & CI Verification:** Deterministic `PASS / WARN / FAIL` scoring (Solana Ed25519 key-exposure auditing, hybrid Ed25519+ML-DSA-65 / WOTS+-SHA256 x402 receipt co-signing, and X25519+ML-KEM-768 HNDL envelope encryption, exposed via MCP tool `sol_pq_readiness`) backed by automated CI round-trip, 1-bit tamper, downgrade, payload-budget, and `cbom.json` validation tests.
