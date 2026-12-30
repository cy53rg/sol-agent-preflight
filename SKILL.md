---
name: sol-agent-preflight
description: Zero-custody Solana preflight verifier, x402 + Solana Pay payment rail, keypair leak scanner, CLI, and 7-tool MCP server for Solana AI agents.
---

# sol-agent-preflight

Use this skill before an AI agent interacts with a Solana SPL / Token-2022 mint, invokes an on-chain program, settles an HTTP 402 (x402) or Solana Pay transfer, or commits Solana code to a repository.

## MCP Server Setup

Build it once, then point your MCP client at the local file:

```bash
git clone https://github.com/cy53rg/sol-agent-preflight
cd sol-agent-preflight
npm ci
npm run build
```

```json
{
  "mcpServers": {
    "sol-agent-preflight": {
      "command": "node",
      "args": ["/path/to/sol-agent-preflight/dist/cli/index.js", "mcp"]
    }
  }
}
```

## Available Tools

1. `sol_preflight_mint`: Inspects SPL Token and Token-2022 mints for decimals, supply, active `mintAuthority` / `freezeAuthority`, and dangerous Token-2022 extensions (`permanentDelegate`, `transferFeeConfig`, `nonTransferable`, `transferHook`).
2. `sol_preflight_program`: Checks `executable: true` and inspects BPF Loader Upgradeable `programData` upgrade authority and last deploy slot.
3. `sol_preflight_wallet`: Verifies 32-byte base58 address validity, SOL gas/rent readiness, and SPL USDC balance.
4. `sol_x402_challenge`: Generates HTTP 402 `X-Payment-Required` challenge headers and a Solana Pay URL.
5. `sol_x402_verify`: Verifies confirmed `getTransaction` (`jsonParsed`) SPL `transfer`/`transferChecked` or native SOL `system.transfer` instructions with exact destination owner, mint, minimum atomic amount, `blockTime` freshness, Solana Pay reference, and crash-safe replay protection.
6. `sol_build_pay_url`: Builds a spec-compliant `solana:<recipient>?amount=...&spl-token=...&reference=...` URL.
7. `sol_scan_repo_secrets`: Scans repositories for leaked 64-byte Solana JSON keypair arrays, Base58 private keys, mnemonics, and `.env` RPC/wallet misconfigurations.

## CLI Quick Commands

```bash
# Inspect Mainnet USDC mint
sol-agent-preflight mint EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v --network mainnet-beta

# Inspect Devnet USDC mint
sol-agent-preflight mint 4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU --network devnet

# Verify SPL Token program
sol-agent-preflight program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA --network mainnet-beta

# Scan current repo for keypair leaks before pushing
sol-agent-preflight scan .
```
