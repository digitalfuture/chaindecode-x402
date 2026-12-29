import type { Env } from "../types.js";
import type { MetricsStore } from "../storage/d1.js";
import { auditTransaction, decodeCalldata, inspectAddress, SUPPORTED_CHAINS } from "../decoder/evm.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "../x402/middleware.js";
import { claimUsdcApiKey } from "../keys/usdc-keys.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOL_ALIASES: Record<string, string> = {
  chaindecode_info: "get_chaindecode_info",
};

const MCP_TOOLS = [
  {
    name: "get_chaindecode_info",
    title: "Get ChainDecode Info & Pricing",
    description:
      "Free tool returning ChainDecode supported EVM chains (Base, Ethereum, Arbitrum, Polygon), live Base & Solana USDC pricing (x402 or prepaid API keys), Polar.sh card credits, and storefront links. Returns JSON with name, version, chains, paidTools, and paymentMethods; never fails on valid JSON-RPC calls.",
    inputSchema: { type: "object", properties: {} },
    annotations: { title: "Get ChainDecode Info & Pricing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free self-serve tool: verify a Base Mainnet USDC transfer (>= $0.10) to ChainDecode's payTo address and issue or top up a prepaid X-API-Key (cd_live_...) for paid tools without x402 signing. Returns JSON with ok, apiKey, and balanceMicroUsdc; returns isError=true if txHash is invalid, already claimed, or below $0.10 USDC.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet 0x transaction hash (66-char hex) of a confirmed USDC transfer (>= $0.10) to ChainDecode PAY_TO_ADDRESS.",
        },
        apiKey: {
          type: "string",
          description: "Optional existing cd_live_... API key to top up instead of issuing a new key.",
        },
      },
    },
    annotations: { title: "Claim Prepaid Base USDC API Key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "decode_calldata",
    title: "Decode EVM Calldata & Risk Flags",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Decodes EVM hex calldata, resolves unknown 4-byte selectors via OpenChain, and flags unlimited approvals, setApprovalForAll, Permit2, and admin risks. Returns JSON with selector, signature, args, riskScore, and findings; returns HTTP 402 if unpaid or JSON-RPC error on invalid hex.",
    inputSchema: {
      type: "object",
      required: ["data"],
      properties: {
        data: { type: "string", description: "0x-prefixed hex-encoded EVM calldata (e.g. '0x095ea7b3...')." },
      },
    },
    annotations: { title: "Decode EVM Calldata & Risk Flags", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "audit_tx",
    title: "Pre-Flight EVM Transaction Audit",
    description:
      "Paid ($0.003 USDC via x402 or X-API-Key). Runs a pre-flight EVM transaction security audit on Base/Ethereum/Arbitrum/Polygon: live contract bytecode check, token symbol/decimals, calldata decoding, and risk verdict. Returns JSON with verdict, riskScore, targetInfo, decodedCall, and findings; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      required: ["to"],
      properties: {
        chain: {
          type: "string",
          enum: ["base", "ethereum", "arbitrum", "polygon"],
          description: "Target EVM network name: 'base', 'ethereum', 'arbitrum', or 'polygon' (default 'base').",
        },
        to: { type: "string", description: "Destination 0x EVM address (42-char hex)." },
        data: { type: "string", description: "Optional 0x-prefixed hex calldata sent to the destination address." },
        valueWei: { type: "string", description: "Optional native token value in wei as a decimal string (e.g. '0')." },
      },
    },
    annotations: { title: "Pre-Flight EVM Transaction Audit", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "inspect_address",
    title: "Inspect EVM Address & Balances",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Inspects an EVM address on Base/Ethereum/Arbitrum/Polygon: EOA vs smart contract bytecode size, native ETH/POL balance, and live USDC balance. Returns JSON with isContract, bytecodeSize, nativeBalance, and usdcBalance; returns HTTP 402 if unpaid or JSON-RPC error on invalid address.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        chain: {
          type: "string",
          enum: ["base", "ethereum", "arbitrum", "polygon"],
          description: "Target EVM network name: 'base', 'ethereum', 'arbitrum', or 'polygon' (default 'base').",
        },
        address: { type: "string", description: "0x-prefixed EVM wallet or contract address (42-char hex) to inspect." },
      },
    },
    annotations: { title: "Inspect EVM Address & Balances", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
];

const TOOL_PRICES: Record<string, number> = {
  decode_calldata: 2000,
  audit_tx: 3000,
  inspect_address: 2000,
};

function rpcOk(id: string | number | null | undefined, result: unknown, extraHeaders?: Record<string, string>) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, result }), {
    status: 200,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function rpcErr(id: string | number | null | undefined, code: number, message: string, status = 200) {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

export async function handleMcpRequest(
  request: Request,
  env: Env,
  store: MetricsStore,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  let body: JsonRpcRequest;
  try {
    body = (await request.json()) as JsonRpcRequest;
  } catch {
    return rpcErr(null, -32700, "Parse error: invalid JSON", 400);
  }
  if (body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcErr(body.id, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }
  if (body.method === "initialize") {
    return rpcOk(body.id, {
      protocolVersion: "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: { name: env.APP_NAME || "ChainDecode", version: env.APP_VERSION || "0.2.2" },
    });
  }
  if (body.method === "ping") return rpcOk(body.id, {});
  if (body.method === "tools/list") return rpcOk(body.id, { tools: MCP_TOOLS });

  if (body.method === "tools/call") {
    const params = body.params ?? {};
    const rawToolName = String(params.name ?? "");
    const toolName = TOOL_ALIASES[rawToolName] ?? rawToolName;
    const args = (params.arguments ?? {}) as Record<string, unknown>;
    const rpcMeta =
      params._meta && typeof params._meta === "object"
        ? (params._meta as Record<string, unknown>)
        : undefined;

    if (toolName === "get_chaindecode_info") {
      await store.recordMetric("/mcp:get_chaindecode_info", "free");
      return rpcOk(body.id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                name: env.APP_NAME || "ChainDecode",
                version: env.APP_VERSION || "0.2.2",
                brandPortal: "https://digitalfuture.cloud.run",
                chains: Object.keys(SUPPORTED_CHAINS),
                network: env.X402_NETWORK || "eip155:8453",
                payTo: env.PAY_TO_ADDRESS || null,
                paidTools: { decode_calldata: "$0.002", audit_tx: "$0.003", inspect_address: "$0.002" },
                cardPaymentUrl: POLAR_CHECKOUT_URL,
                storefronts: {
                  agensiSkill: "https://www.agensi.io/skills/evm-and-base-calldata-abi-and-tx-approval-auditor",
                  agensiSkillPriceUsd: 6,
                  creatorStorefront: "https://www.agensi.io/creators/digitalfuture",
                },
                paymentMethods: [
                  `Card / Apple Pay Prepaid Key (X-API-Key: DF_LIVE_-... via ${POLAR_CHECKOUT_URL} — works across all 8 DigitalFuture services)`,
                  "x402 v2 / v1 (Base USDC eip155:8453 & Solana USDC solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) via PAYMENT-SIGNATURE / X-PAYMENT or MCP params._meta['x402/payment']",
                  "Prepaid Base USDC API Key (X-API-Key: cd_live_... via claim_usdc_api_key or POST /v1/keys/claim)",
                ],
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (toolName === "claim_usdc_api_key") {
      const claimed = await claimUsdcApiKey(
        {
          txHash: typeof args.txHash === "string" ? args.txHash : undefined,
          apiKey: typeof args.apiKey === "string" ? args.apiKey : undefined,
        },
        env,
        store,
        fetchFn
      );
      await store.recordMetric("/mcp:claim_usdc_api_key", claimed.ok ? "free" : "error");
      return rpcOk(body.id, {
        isError: !claimed.ok,
        content: [{ type: "text", text: JSON.stringify(claimed, null, 2) }],
      });
    }

    const price = TOOL_PRICES[toolName];
    if (!price) return rpcErr(body.id, -32601, `Unknown MCP tool: ${toolName}`);

    const spec: X402RouteSpec = {
      path: `/mcp#${toolName}`,
      method: "POST",
      priceMicroUsdc: price,
      description: `ChainDecode MCP tool ${toolName}`,
      inputSchema: MCP_TOOLS.find((t) => t.name === toolName)?.inputSchema ?? {},
      outputExample: { verdict: "safe", riskScore: 0 },
    };

    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store, rpcMeta });
    if (!pay.allowed && pay.response402) {
      await store.recordMetric(
        pay.verifyRejected
          ? `/mcp:${toolName}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`
          : `/mcp:${toolName}`,
        pay.verifyRejected ? "error" : "challenge_402"
      );
      return pay.response402;
    }

    let result: unknown;
    try {
      if (toolName === "decode_calldata") {
        result = await decodeCalldata(String(args.data || ""), fetchFn);
      } else if (toolName === "audit_tx") {
        result = await auditTransaction(
          {
            chain: typeof args.chain === "string" ? args.chain : "base",
            to: String(args.to || ""),
            data: typeof args.data === "string" ? args.data : undefined,
            valueWei: typeof args.valueWei === "string" ? args.valueWei : undefined,
          },
          fetchFn
        );
      } else if (toolName === "inspect_address") {
        result = await inspectAddress(
          { chain: typeof args.chain === "string" ? args.chain : "base", address: String(args.address || "") },
          fetchFn
        );
      }
    } catch (err) {
      await store.recordMetric(`/mcp:${toolName}`, "error");
      return rpcErr(body.id, -32000, err instanceof Error ? err.message : "Tool execution failed");
    }

    const extraHeaders: Record<string, string> = {};
    if (pay.paid && pay.settle) {
      const settled = await pay.settle();
      if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
      if (typeof settled.remainingBalanceMicroUsdc === "number") {
        extraHeaders["X-ChainDecode-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
      }
      const routeLabel = pay.paymentMethod === "api_key" ? `/mcp:${toolName}:key` : `/mcp:${toolName}`;
      await store.recordMetric(routeLabel, "paid", settled.ok ? price : 0);
    } else {
      await store.recordMetric(`/mcp:${toolName}`, "free");
    }

    return rpcOk(body.id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] }, extraHeaders);
  }

  return rpcErr(body.id, -32601, `Method not found: ${body.method}`);
}
