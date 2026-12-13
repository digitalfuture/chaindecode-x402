# ChainDecode — EVM/Base Calldata Decoder & Pre-Flight Tx Risk Auditor (`x402` + `MCP`)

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
