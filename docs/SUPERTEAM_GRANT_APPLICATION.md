# Superteam Earn Instagrant Application: sol-agent-preflight

- **Program:** Solana Foundation Nigeria Grants (`https://earn.superteam.fun/grants/solana-foundation-nigeria-grants/`)
- **Project Name:** `sol-agent-preflight`
- **Applicant / Team:** MeshFrontLab (Genesis Solomon, GitHub: `cy53rg`)
- **Solana Payout Wallet (USDC):** `JCtSYvRhzVea6Y8yaKrhqVMQJzU1XQLTsVvmiQ8cNZF`
- **Funding Requested:** `$5,000 USDC`
- **Timeline:** 30 days (3 verifiable milestones)
- **Open-Source Repository:** `https://github.com/cy53rg/sol-agent-preflight`
- **Live Browser Workbench:** `https://cy53rg.github.io/sol-agent-preflight/`
- **License:** MIT (100% open-source public good)

---

## 1. Executive Summary (2-Minute Pitch)

`sol-agent-preflight` is a post-quantum hardened, zero-custody TypeScript SDK, 8-tool Model Context Protocol (MCP) server, CLI, and live browser workbench that makes autonomous Solana AI agents, Solana Pay checkouts, and HTTP 402 (x402) USDC/SOL payment endpoints safe by default.

As AI agents increasingly hold budgets, pay for APIs via x402, and interact with SPL and Token-2022 assets on Solana, builders repeatedly hit four preventable production failures:
1. Accepting or transacting with SPL / Token-2022 mints that carry undisclosed `mintAuthority`, `freezeAuthority`, `permanentDelegate`, `transferFeeConfig`, or `nonTransferable` extensions.
2. Interacting with unverified addresses that are non-executable or controlled by an active BPF Loader Upgradeable authority without policy review.
3. Shipping fragile x402 / Solana Pay HTTP 402 endpoints that lack strict `jsonParsed` instruction verification, ATA owner/mint binding, net post-fee amount checks, `blockTime` freshness bounds, and crash-safe replay protection.
4. Accidentally leaking 64-byte Solana JSON keypair arrays (`id.json`), Base58 private keys, or keyed RPC URLs when AI coding agents write and push Solana repos.

Unlike conceptual grant proposals, **`sol-agent-preflight` v0.1.0 is already live, tested against Solana Mainnet-Beta and Devnet RPC, and verifiable today** via our public GitHub repository, CI pipeline, 23 automated Vitest tests (including real `InMemoryTransport` MCP E2E coverage across all 7 tools), and GitHub Pages browser workbench.

---

## 2. What Is Already Shipped & Verified Today

Every core component is working right now in `https://github.com/cy53rg/sol-agent-preflight`:

- **Pure JSON-RPC Solana Preflight Engine (`src/solana/rpc.ts`, `src/solana/preflight.ts`):**
  - Zero native bindings; runs anywhere Node 20+ or browser `fetch` runs.
  - `preflightSolanaMint`: Inspects SPL Token and Token-2022 mints (`decimals`, `supply`, `mintAuthority`, `freezeAuthority`, and Token-2022 extensions including `permanentDelegate`, `transferFeeConfig`, `nonTransferable`, `transferHook`, `defaultAccountState`, `mintCloseAuthority`).
  - `preflightSolanaProgram`: Verifies `executable: true` and resolves BPF Loader Upgradeable `programData` upgrade authority and last deploy slot.
  - `preflightSolanaWallet`: Validates 32-byte base58 pubkeys, SOL gas/ATA rent readiness, and cluster USDC balances.
- **Solana x402 + Solana Pay Payment Rail (`src/x402/index.ts`):**
  - `buildSolanaPayUrl`: Spec-compliant `solana:<recipient>?amount=...&spl-token=...&reference=...` URLs.
  - `createSolanaX402Challenge`: Generates HTTP 402 `WWW-Authenticate`, `X-Payment-Required`, and `X-Solana-Pay-URL` headers with CAIP-2 Solana cluster IDs.
  - `verifySolanaX402Payment` + `FileReplayStore`: Verifies confirmed `getTransaction` (`jsonParsed`) top-level and inner SPL `transfer`/`transferChecked` or native SOL `system.transfer` instructions, confirms destination ATA owner & mint, accounts for net post-fee balance deltas, enforces `maxTxAgeSeconds`, optionally checks Solana Pay `reference` keys, and prevents double-spend replays across restarts via atomic temp-file rename.
  - `withSolanaX402`: Framework-agnostic HTTP 402 middleware wrapper.
- **Static Keypair & RPC Hygiene Guard (`src/audit/keypair-guard.ts`):**
  - Catches leaked 64-byte Solana JSON keypair arrays, Base58 64-byte private keys, 12/24-word mnemonics, embedded RPC API keys, plaintext `http://` RPC URLs, and unignored `id.json` files with redacted reporting.
- **8-Tool MCP Server + Post-Quantum Security Layer + CLI + Live Workbench (`src/mcp/server.ts`, `src/pq/index.ts`, `cbom.json`, `src/cli/index.ts`, `web/index.html`):**
  - 8 MCP tools: `sol_preflight_mint`, `sol_preflight_program`, `sol_preflight_wallet`, `sol_x402_challenge`, `sol_x402_verify`, `sol_build_pay_url`, `sol_scan_repo_secrets`, and `sol_pq_readiness`.
  - **Post-Quantum Security (NIST FIPS 203/204 + WOTS+-SHA256):** Ships native Node.js 24+ `X25519+ML-KEM-768` + `AES-256-GCM` HNDL-resistant envelope encryption, hybrid `Ed25519+ML-DSA-65` and zero-dependency `Ed25519+WOTS+-SHA256` receipt co-signing with 32-byte `SHA3-256` `pqCommitment` anchors, deterministic `PASS / WARN / FAIL` Solana Ed25519 key-exposure & quantum-readiness scoring, CycloneDX 1.6 `cbom.json`, and automated CI tamper/downgrade/payload-budget tests.
  - Live browser workbench at `https://cy53rg.github.io/sol-agent-preflight/`.

### Live Mainnet & Devnet Verification Evidence

Verified directly via CLI against Solana Mainnet-Beta and Devnet RPC:
- **Mainnet USDC (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`):** Slot `487034304`, SPL Token, `decimals=6`, `supply=8101270382.106557`, flagged active `mintAuthority` (`BJE5MM...5ruG`) and `freezeAuthority` (`7dGbd2...Crar`) with `WARN`.
- **Devnet USDC (`4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU`):** Verified active `mintAuthority` and `freezeAuthority` with `WARN`.
- **Mainnet PYUSD Token-2022 (`2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo`):** Live-detected SPL Token-2022 `mintCloseAuthority`, `permanentDelegate`, and `transferFeeConfig` extensions.
- **Mainnet Token-2022 Program (`TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb`):** Live-verified `executable=true` and resolved BPF Loader Upgradeable `programData` authority (`AeLmXC...5twgz`, last deploy slot `460497271`).
- **Automated Test Suite:** 23/23 Vitest tests passing across 4 suites (including real `InMemoryTransport` MCP E2E across all 7 tools) plus self-scan passing with 0 findings.

---

## 3. 30-Day Milestone Plan & Budget (`$5,000 USDC`)

We request **`$5,000 USDC`** to take `sol-agent-preflight` from v0.1.0 to production-grade npm distribution, full Solana framework adapters, live Devnet x402 settlement testing, and Solana builder adoption.

### Milestone 1 (Days 1 to 10) | `$1,500 USDC`
**Production npm Release, Policy Engine & GitHub Action**
- Publish `sol-agent-preflight` to npm with dual ESM/CJS compatibility, strict TypeScript declarations, and zero-install `npx sol-agent-preflight` UX.
- Add configurable JSON policy files (`sol-preflight.policy.json`) so teams can allowlist trusted issuers (such as Circle USDC) while blocking unknown `permanentDelegate`, `transferFeeConfig`, or upgradeable program counterparties in CI and MCP calls.
- Release a reusable GitHub Action (`cy53rg/sol-agent-preflight-action`) that blocks PRs containing leaked Solana 64-byte keypairs, Base58 private keys, or unreviewed Token-2022 mint changes.
- **Deliverable Proof:** Published npm package, GitHub Action release tag, expanded policy test suite (>40 tests), green CI.

### Milestone 2 (Days 11 to 20) | `$2,000 USDC`
**x402 Framework Adapters (Next.js / Hono / Express), Token-2022 Fee Guard & Live Devnet Settlement Harness**
- Ship drop-in x402 + Solana Pay middleware adapters for Next.js Route Handlers, Hono, and Express with automatic `402 Payment Required` responses, QR/Solana Pay URL generation, and Redis/Postgres/SQLite replay store adapters alongside `FileReplayStore`.
- Add strict Token-2022 `transferFeeConfig` gross-to-net calculator and `transferHook` allowlist verifier so x402 merchants never lose revenue to transfer-fee shortfalls or malicious hooks.
- Build an automated Devnet E2E integration script that performs real Devnet SOL/USDC x402 challenge -> settlement -> verification -> replay rejection and publishes verifiable Solana Explorer transaction signatures.
- **Deliverable Proof:** Framework adapter packages + example starter templates, live Devnet Explorer tx proofs, automated Devnet verification run.

### Milestone 3 (Days 21 to 30) | `$1,500 USDC`
**Interactive Workbench v2, Agent Ecosystem Integrations & Builder Enablement**
- Upgrade the live browser workbench (`https://cy53rg.github.io/sol-agent-preflight/`) with live transaction x402 signature verification, Solana Pay QR code rendering, Token-2022 extension risk breakdowns, and custom RPC failover presets.
- Ship ready-to-paste MCP integration guides and verified templates for Claude Desktop, Cursor, Solana Agent Kit, and AI x402 paid APIs.
- Publish technical walkthrough documentation and run open developer feedback sessions with Solana builders, documenting at least 5 real external developer/agent integrations or starter deployments using `sol-agent-preflight`.
- **Deliverable Proof:** Updated live GitHub Pages workbench, MCP + Solana Agent Kit integration guides, public adoption report with links to integrated repos/demos.

---

## 4. Regional Eligibility & Ecosystem Alignment

This application is submitted under the **Solana Foundation Nigeria Grants** track by a builder based in Nigeria (operating globally under MeshFrontLab) focused on Solana public-good developer infrastructure.

Shipping zero-custody, low-overhead Solana Pay, x402 stablecoin micropayment, and AI agent security tooling directly benefits both the global Solana ecosystem and high-growth Solana developer communities in Nigeria and across emerging markets where USDC settlement, lightweight JSON-RPC tooling (with zero heavy native build toolchains), and safe AI agent development lower the barrier to shipping production Solana applications.

---

## 5. Quick Links for Reviewers (2-Minute Verification)

1. **Inspect source & CI:** `https://github.com/cy53rg/sol-agent-preflight`
2. **Try live in browser (no wallet connection required):** `https://cy53rg.github.io/sol-agent-preflight/`
3. **Run locally in 30 seconds:**
   ```bash
   git clone https://github.com/cy53rg/sol-agent-preflight.git
   cd sol-agent-preflight && npm install && npm run build && npm test
   node dist/cli/index.js mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --network mainnet-beta
   node dist/cli/index.js mint 2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo --network mainnet-beta
   ```
