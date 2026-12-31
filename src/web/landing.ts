import type { Env } from "../types.js";

export function buildAgentCard(origin: string, env: Env): Record<string, unknown> {
  return {
    name: env.APP_NAME || "ChainDecode",
    description:
      "EVM/Base calldata & ABI decoder, unlimited-approval & Permit2 transaction risk auditor, and live address inspector for autonomous AI agents. Pay-per-call via x402 (USDC on Base).",
    url: origin,
    version: env.APP_VERSION || "0.2.2",
    protocols: {
      mcp: `${origin}/mcp`,
      x402: {
        version: 2,
        discovery: `${origin}/.well-known/x402.json`,
        network: env.X402_NETWORK || "eip155:8453",
        asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      },
    },
    skills: [
      { id: "decode-calldata", name: "EVM Calldata & ABI Risk Decoder", endpoint: `${origin}/v1/decode/calldata`, priceUsd: 0.002 },
      { id: "audit-tx", name: "Pre-Flight EVM Transaction Risk Auditor", endpoint: `${origin}/v1/audit/tx`, priceUsd: 0.003 },
      { id: "inspect-address", name: "Live Base/ETH/Arb/Polygon Address & USDC Inspector", endpoint: `${origin}/v1/inspect/address`, priceUsd: 0.002 },
    ],
  };
}

export function buildX402DiscoveryJson(origin: string, env: Env): Record<string, unknown> {
  return {
    x402Version: 2,
    provider: {
      name: env.APP_NAME || "ChainDecode",
      website: origin,
      repository: "https://github.com/digitalfuture/chaindecode-x402",
      mcp: `${origin}/mcp`,
      agentCard: `${origin}/.well-known/agent.json`,
      tags: ["evm", "base", "calldata", "abi", "security", "defi", "x402", "mcp"],
    },
    facilitator: env.X402_FACILITATOR_URL || "https://facilitator.payai.network",
    payTo: env.PAY_TO_ADDRESS || "0x0000000000000000000000000000000000000000",
    network: env.X402_NETWORK || "eip155:8453",
    asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    endpoints: [
      {
        url: `${origin}/v1/decode/calldata`,
        method: "POST",
        priceUsd: "0.002",
        amount: "2000",
        description: "Decode EVM hex calldata, resolve selectors via OpenChain, and flag unlimited ERC-20/Permit2/NFT approvals and admin risks.",
      },
      {
        url: `${origin}/v1/audit/tx`,
        method: "POST",
        priceUsd: "0.003",
        amount: "3000",
        description: "Pre-flight transaction audit on Base, Ethereum, Arbitrum, or Polygon: contract check, token symbol/decimals, calldata decode, risk score.",
      },
      {
        url: `${origin}/v1/inspect/address`,
        method: "POST",
        priceUsd: "0.002",
        amount: "2000",
        description: "Live EVM address inspector (Base/ETH/Arbitrum/Polygon): EOA vs contract bytecode size, native ETH/POL balance, and live USDC balance.",
      },
    ],
  };
}

export function buildLlmsTxt(origin: string, env: Env): string {
  const network = env.X402_NETWORK || "eip155:8453";
  return `# ChainDecode — EVM/Base Calldata Decoder & Pre-Flight Tx Risk API

> Decode EVM calldata, detect unlimited token approvals, setApprovalForAll, Permit2 drain traps, and inspect Base/Ethereum/Arbitrum/Polygon addresses before your agent signs a transaction. Pay-per-call via x402 (USDC on Base, ${network}).

## Discovery
- x402 Manifest: ${origin}/.well-known/x402.json
- A2A Agent Card: ${origin}/.well-known/agent.json
- Remote MCP Server: ${origin}/mcp
- Offline Standalone Skill ($6 on Agensi.io): https://www.agensi.io/skills/evm-and-base-calldata-abi-and-tx-approval-auditor

## Paid Endpoints (x402 v2/v1 or Prepaid Base USDC API Key)
- POST ${origin}/v1/decode/calldata ($0.002 USDC): Decode 0x hex calldata + OpenChain ABI lookup + risk verdict.
- POST ${origin}/v1/audit/tx ($0.003 USDC): Full pre-flight transaction audit (RPC contract check, token info, calldata decode, risk score).
- POST ${origin}/v1/inspect/address ($0.002 USDC): Live EOA/contract check + native ETH/POL + USDC balance on Base/ETH/Arbitrum/Polygon.

## Self-Serve Prepaid Base USDC API Keys (No x402 wallet required)
- POST ${origin}/v1/keys/claim (or MCP tool claim_usdc_api_key): Submit a Base Mainnet USDC transfer txHash (>= $0.10) to receive an instant X-API-Key (cd_live_...).
- GET ${origin}/v1/keys/balance: Check remaining micro-USDC credit balance.

## Free Demo
- POST ${origin}/demo/decode (Free): Decode any EVM calldata snippet without payment.
`;
}

export function renderLandingHtml(origin: string, env: Env): string {
  const version = env.APP_VERSION || "0.2.2";
  const network = env.X402_NETWORK || "eip155:8453";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ChainDecode — EVM/Base Calldata &amp; Tx Risk Auditor (x402 + MCP)</title>
  <style>
    :root { --bg: #0b0f17; --card: #121826; --border: #232d42; --text: #e6edf7; --muted: #94a3b8; --accent: #34d399; --ok: #22c55e; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
    .wrap { max-width: 960px; margin: 0 auto; padding: 40px 20px 80px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: rgba(52,211,153,0.14); color: var(--accent); border: 1px solid rgba(52,211,153,0.35); }
    h1 { font-size: 2.2rem; margin: 14px 0 8px; }
    .sub { color: var(--muted); font-size: 1.05rem; max-width: 740px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin: 28px 0; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .card h3 { margin: 0 0 6px; font-size: 1rem; }
    .price { color: var(--ok); font-weight: 700; font-size: 0.9rem; margin-bottom: 8px; }
    .card p { margin: 0; color: var(--muted); font-size: 0.88rem; }
    textarea { width: 100%; min-height: 90px; background: #070a10; color: var(--text); border: 1px solid var(--border); border-radius: 10px; padding: 12px; font-family: ui-monospace, monospace; font-size: 0.85rem; }
    button { margin-top: 10px; background: var(--accent); color: #04150e; border: 0; border-radius: 8px; padding: 10px 18px; font-weight: 700; cursor: pointer; }
    pre { background: #070a10; border: 1px solid var(--border); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.84rem; color: #cbd5e1; }
    .links { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
    .links a { color: var(--accent); text-decoration: none; font-size: 0.9rem; border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; background: var(--card); }
    #out { margin-top: 14px; display: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <span class="badge">Base / ETH / Arb / Polygon · x402 v2 (${network}) · MCP Ready · v${version}</span>
    <h1>ChainDecode</h1>
    <p class="sub">Pre-flight EVM calldata decoder and transaction safety auditor for wallet-equipped AI agents. Catch unlimited ERC-20 approvals, Permit2 drain traps, setApprovalForAll, and spoofed EOA targets before signing.</p>

    <div style="margin: 20px 0; padding: 18px 20px; border: 1px solid #334155; border-radius: 12px; background: rgba(15, 23, 42, 0.85); color: #e2e8f0;">
      <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px;">
        <div style="max-width:560px;">
          <div style="font-size:16px; font-weight:700; color:#f8fafc; margin-bottom:4px;">Buy Prepaid API Credits by Card ($5 / $10 / $20)</div>
          <div style="font-size:13px; color:#94a3b8; line-height:1.45;">No crypto wallet needed. Pay with Visa, Mastercard, or Apple Pay via Polar.sh and get an instant <code style="color:#7dd3fc;">X-API-Key: DF_LIVE_-...</code> key valid across all 8 DigitalFuture API &amp; Remote MCP services (1,000–20,000 calls, never expires).</div>
        </div>
        <a href="https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6" target="_blank" rel="noopener" style="display:inline-block; padding:10px 18px; border-radius:8px; background:#38bdf8; color:#0f172a; font-weight:700; font-size:14px; text-decoration:none; white-space:nowrap;">Buy Credits by Card →</a>
      </div>
    </div>

    <div class="links">
      <a href="/.well-known/x402.json">x402.json</a>
      <a href="/.well-known/agent.json">A2A agent.json</a>
      <a href="/llms.txt">llms.txt</a>
      <a href="/health">Health</a>
      <a href="https://www.agensi.io/skills/evm-and-base-calldata-abi-and-tx-approval-auditor" target="_blank" rel="noopener">Agensi Skill ($6)</a>
      <a href="https://github.com/digitalfuture/chaindecode-x402">GitHub</a>
      <a href="https://serverdex.io/server/io-github-digitalfuture-chaindecode-x402?utm_source=badge">Serverdex</a>
    </div>

    <div class="grid">
      <div class="card">
        <h3>POST /v1/decode/calldata</h3>
        <div class="price">$0.002 USDC / call</div>
        <p>Decodes EVM hex calldata, resolves selectors via OpenChain, and flags unlimited approvals &amp; admin privilege calls.</p>
      </div>
      <div class="card">
        <h3>POST /v1/audit/tx</h3>
        <div class="price">$0.003 USDC / call</div>
        <p>Full pre-flight audit on Base/ETH/Arbitrum/Polygon: live contract check, token symbol/decimals, calldata decode &amp; verdict.</p>
      </div>
      <div class="card">
        <h3>POST /v1/inspect/address</h3>
        <div class="price">$0.002 USDC / call</div>
        <p>Checks EOA vs smart contract bytecode size, native ETH/POL balance, and live USDC balance on Base/ETH/Arb/Polygon.</p>
      </div>
    </div>

    <h2>Live Free Demo — Decode EVM Calldata (Unlimited ERC-20 Approve Example)</h2>
    <textarea id="demoInput">0x095ea7b3000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeefffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff</textarea>
    <button onclick="runDemo()">Decode &amp; Check Risk (Free Demo)</button>
    <pre id="out"></pre>

    <div style="margin-top:42px;padding-top:20px;border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
      <span style="color:var(--muted);font-size:0.85rem;">Listed in Official MCP Registry (<code>io.github.digitalfuture/chaindecode-x402</code>)</span>
      <a href="https://glama.ai/mcp/connectors/io.github.digitalfuture/chaindecode-x402"><img src="https://glama.ai/mcp/connectors/io.github.digitalfuture/chaindecode-x402/badges/score.svg" alt="ChainDecode MCP connector on Glama" loading="lazy" /></a>
    </div>
  </div>
  <script>
    async function runDemo() {
      const out = document.getElementById("out");
      out.style.display = "block";
      out.textContent = "Decoding...";
      try {
        const res = await fetch("/demo/decode", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ data: document.getElementById("demoInput").value.trim() })
        });
        out.textContent = JSON.stringify(await res.json(), null, 2);
      } catch (e) {
        out.textContent = "Error: " + e.message;
      }
    }
  </script>
</body>
</html>`;
}
