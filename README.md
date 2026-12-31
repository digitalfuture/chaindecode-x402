# ChainDecode — EVM/Base Calldata Decoder & Pre-Flight Tx Risk Auditor (`x402` + `MCP`)

[![ChainDecode — Serverdex Report Card](https://serverdex.io/server/io-github-digitalfuture-chaindecode-x402/report-badge.svg)](https://serverdex.io/server/io-github-digitalfuture-chaindecode-x402?utm_source=report-badge)

<!-- QUICK_PAY_START -->
## Quick Payment Options (Card or Crypto)

- **💳 Card / Apple Pay (No crypto wallet required):** Buy a prepaid credit pack (**$5 / $10 / $20**, never expires) via [**Polar.sh Checkout**](https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6) and pass `X-API-Key: DF_LIVE_-...` across **all 9 DigitalFuture REST API & Remote MCP services**.
- **⚡ Dual-Rail `x402` USDC (Pay-Per-Call, Zero API Key):**
  - **Base Mainnet (`eip155:8453`):** `0x09E9519dC2b8492E5A272945e15d70199B8aF6B4`
  - **Solana Mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`):** `5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy`
- **Full 9-API Ecosystem & Live Radar:** https://digitalfuture.cloud.run · https://agentguard.pulauberapi.workers.dev/report
- **📦 Offline Standalone Skill ($6 on Agensi.io):** https://www.agensi.io/skills/evm-and-base-calldata-abi-and-tx-approval-auditor
- **🚀 30-Second Quickstart (Claude Code, Cursor, LangGraph, OpenAI Agents):** https://github.com/digitalfuture/mcp-x402-quickstart
<!-- QUICK_PAY_END -->

[![digitalfuture/chaindecode-x402 MCP server](https://glama.ai/mcp/servers/digitalfuture/chaindecode-x402/badges/score.svg)](https://glama.ai/mcp/servers/digitalfuture/chaindecode-x402)
[![ChainDecode MCP on mcprush](https://mcprush.com/badge/chaindecode-evm-base-calldata-tx-risk-decoder-mcp/score.svg)](https://mcprush.com/to/chaindecode-evm-base-calldata-tx-risk-decoder-mcp?ref=badge)

**Live Endpoint:** https://chaindecode.pulauberapi.workers.dev  
**Remote MCP (Streamable HTTP):** `https://chaindecode.pulauberapi.workers.dev/mcp`  
**x402 Manifest:** `https://chaindecode.pulauberapi.workers.dev/.well-known/x402.json`  
**A2A Agent Card:** `https://chaindecode.pulauberapi.workers.dev/.well-known/agent.json`

Built specifically for wallet-equipped autonomous AI agents on **Base, Ethereum, Arbitrum, and Polygon**. Decodes EVM calldata, resolves unknown 4-byte selectors via OpenChain, inspects target contracts on live RPC, and flags unlimited ERC-20/Permit2 approvals, `setApprovalForAll`, spoofed EOAs, and admin privilege calls **before signing**.

## Endpoints & Pricing (x402 v2 — USDC on Base)
- `POST /demo/decode` (**Free**) — Decode EVM calldata snippet
- `POST /v1/decode/calldata` (**\$0.002 USDC**) — Calldata decode + OpenChain ABI lookup + risk verdict
- `POST /v1/audit/tx` (**\$0.003 USDC**) — Live RPC pre-flight transaction audit (contract check, token symbol/decimals, calldata risk)
- `POST /v1/inspect/address` (**\$0.002 USDC**) — Live EOA/contract check, bytecode size, native ETH/POL + USDC balance

## License
MIT
