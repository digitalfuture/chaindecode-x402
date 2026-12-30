import type { Env } from "./types.js";
import { getStore, type MetricsStore } from "./storage/d1.js";
import { auditTransaction, decodeCalldata, inspectAddress, SUPPORTED_CHAINS } from "./decoder/evm.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "./x402/middleware.js";
import { claimUsdcApiKey, extractApiKey, lookupApiKeyBalance } from "./keys/usdc-keys.js";
import { D1PolarBillingStore, isPolarApiKey, resolvePolarApiKey } from "./keys/polar-keys.js";
import { handleMcpRequest } from "./mcp/handler.js";
import { buildAgentCard, buildLlmsTxt, buildX402DiscoveryJson, renderLandingHtml } from "./web/landing.js";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-ChainDecode-Balance-MicroUsdc",
};

function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return withCors(
    new Response(JSON.stringify(data, null, 2), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
    })
  );
}

const ROUTE_SPECS: Record<string, X402RouteSpec> = {
  "/v1/decode/calldata": {
    path: "/v1/decode/calldata",
    method: "POST",
    priceMicroUsdc: 2000,
    description:
      "Decode EVM hex calldata, resolve selectors via OpenChain, and flag unlimited ERC-20/Permit2/NFT approvals and admin risks.",
    inputSchema: { type: "object", required: ["data"], properties: { data: { type: "string" } } },
    outputExample: { selector: "0x095ea7b3", functionName: "approve", verdict: "dangerous", riskScore: 50 },
  },
  "/v1/audit/tx": {
    path: "/v1/audit/tx",
    method: "POST",
    priceMicroUsdc: 3000,
    description:
      "Pre-flight EVM transaction audit on Base/Ethereum/Arbitrum/Polygon: live contract check, token symbol/decimals, calldata decode & risk score.",
    inputSchema: {
      type: "object",
      required: ["to"],
      properties: {
        chain: { type: "string", enum: ["base", "ethereum", "arbitrum", "polygon"] },
        to: { type: "string" },
        data: { type: "string" },
        valueWei: { type: "string" },
      },
    },
    outputExample: { chain: "base", toIsContract: true, verdict: "safe", riskScore: 0 },
  },
  "/v1/inspect/address": {
    path: "/v1/inspect/address",
    method: "POST",
    priceMicroUsdc: 2000,
    description:
      "Inspect any EVM address on Base/Ethereum/Arbitrum/Polygon: EOA vs contract bytecode size, native ETH/POL balance, and live USDC balance.",
    inputSchema: {
      type: "object",
      required: ["address"],
      properties: {
        chain: { type: "string", enum: ["base", "ethereum", "arbitrum", "polygon"] },
        address: { type: "string" },
      },
    },
    outputExample: { chain: "base", isContract: false, usdcBalance: "10.5" },
  },
};

export interface HandlerDeps {
  store?: MetricsStore;
  fetchFn?: typeof fetch;
}

export async function handleRequest(request: Request, env: Env, deps: HandlerDeps = {}): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const store = deps.store ?? getStore(env.DB);
  const fetchFn = deps.fetchFn ?? fetch;

  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });

  if (request.method === "GET" && path === "/") {
    return withCors(
      new Response(renderLandingHtml(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      })
    );
  }
  if (request.method === "GET" && path === "/.well-known/agent.json") {
    return jsonResponse(buildAgentCard(url.origin, env));
  }
  if (request.method === "GET" && path === "/favicon.ico") {
    const bytes = Uint8Array.from(atob("AAABAAEAEBAAAAEAIACKAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAFFJREFUeNpjUNZ1+k8JZgAR3PziZGHaG2Cx9wcYk2UATDM+Q3AagK4ZlyFYDcCmAZchGAagK3z04gMY4zKE+gZQ7AWqBCJVopEqCYm+eYESDAA40KQwEmzfKgAAAABJRU5ErkJggg=="), (c) => c.charCodeAt(0));
    return withCors(new Response(bytes, { status: 200, headers: { "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" } }));
  }
  if (request.method === "GET" && path === "/.well-known/x402.json") {
    return jsonResponse(buildX402DiscoveryJson(url.origin, env));
  }
  if (request.method === "GET" && path === "/.well-known/paidbybots-claim.txt") {
    return withCors(
      new Response("paidbybots-claim: eba5db51e5c18901b5409ecb29d8dbc60e9e60ed756b11814e21e94681e33421\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }
  if (request.method === "GET" && path === "/.well-known/x402") {
    return jsonResponse({
      version: 1,
      resources: Object.values(ROUTE_SPECS).map((r) => `${url.origin}${r.path}`),
    });
  }
  if (request.method === "GET" && path === "/openapi.json") {
    const paths: Record<string, Record<string, unknown>> = {};
    for (const r of Object.values(ROUTE_SPECS)) {
      paths[r.path] = {
        [r.method.toLowerCase()]: {
          operationId: r.path.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9]+/g, "_"),
          summary: r.description.slice(0, 100),
          description: r.description,
          requestBody: {
            required: true,
            content: { "application/json": { schema: r.inputSchema } },
          },
          responses: {
            "200": {
              description: "Successful execution",
              content: { "application/json": { schema: { type: "object" }, example: r.outputExample } },
            },
            "402": { description: "Payment Required (x402 v2 Base Mainnet USDC)" },
          },
          "x-payment-info": {
            protocols: [{ x402: {} }],
            price: { mode: "fixed", currency: "USD", amount: (r.priceMicroUsdc / 1_000_000).toFixed(3) },
          },
        },
      };
    }
    return jsonResponse({
      openapi: "3.1.0",
      info: {
        title: env.APP_NAME || "ChainDecode",
        version: env.APP_VERSION || "0.2.2",
        description: "EVM/Base calldata decoder, ERC-20/Permit2 approval risk auditor & address inspector.",
        contact: { name: "DigitalFuture", email: "contact@pulauberapi.workers.dev", url: "https://github.com/digitalfuture" },
      },
      servers: [{ url: url.origin }],
      paths,
    });
  }
  if (request.method === "GET" && path === "/llms.txt") {
    return withCors(
      new Response(buildLlmsTxt(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }
  if (request.method === "GET" && path === "/health") {
    return jsonResponse({
      status: "ok",
      name: env.APP_NAME || "ChainDecode",
      version: env.APP_VERSION || "0.2.2",
      chains: Object.keys(SUPPORTED_CHAINS),
      x402Enabled: env.X402_ENABLED !== "false",
      network: env.X402_NETWORK || "eip155:8453",
      storage: env.DB ? "d1" : "memory",
      metrics: await store.getMetricsSummary(),
    });
  }

  if (request.method === "POST" && path === "/demo/decode") {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    if (typeof body.data !== "string" || body.data.length > 2048) {
      return jsonResponse({ error: "Provide 'data' hex string (max 2048 chars for free demo)" }, 400);
    }
    try {
      const result = await decodeCalldata(body.data, fetchFn);
      await store.recordMetric("/demo/decode", "free");
      return jsonResponse(result);
    } catch (err) {
      return jsonResponse({ error: err instanceof Error ? err.message : "Decode error" }, 400);
    }
  }

  if (request.method === "POST" && path === "/v1/keys/claim") {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const res = await claimUsdcApiKey(
      {
        txHash: typeof body.txHash === "string" ? body.txHash : undefined,
        apiKey: typeof body.apiKey === "string" ? body.apiKey : undefined,
      },
      env,
      store,
      fetchFn
    );
    await store.recordMetric("/v1/keys/claim", res.ok ? "free" : "error");
    return jsonResponse(res, res.status);
  }

  if (request.method === "GET" && path === "/v1/keys/balance") {
    const apiKey = extractApiKey(request);
    if (!apiKey) {
      return jsonResponse(
        { error: "Pass X-API-Key: cd_live_... or DF_LIVE_-... (or Authorization: Bearer cd_live_...) header." },
        401
      );
    }
    let rec = null;
    if (isPolarApiKey(apiKey)) {
      const billingStore = env.BILLING_DB ? new D1PolarBillingStore(env.BILLING_DB) : store;
      const resolved = await resolvePolarApiKey(apiKey, billingStore, fetchFn);
      if (!resolved.ok || !resolved.record) {
        return jsonResponse({ error: "API key not found or inactive.", reason: resolved.reason || "api_key_invalid" }, 404);
      }
      rec = resolved.record;
    } else {
      rec = await lookupApiKeyBalance(apiKey, store);
    }
    if (!rec) return jsonResponse({ error: "API key not found." }, 404);
    await store.recordMetric("/v1/keys/balance", "free");
    return jsonResponse({
      keyPrefix: rec.keyPrefix,
      balanceMicroUsdc: rec.balanceMicroUsdc,
      balanceUsd: Number((rec.balanceMicroUsdc / 1e6).toFixed(6)),
      totalDepositedMicroUsdc: rec.totalDepositedMicroUsdc,
      totalSpentMicroUsdc: rec.totalSpentMicroUsdc,
      callsCount: rec.callsCount,
      createdAt: rec.createdAt,
      lastUsedAt: rec.lastUsedAt,
    });
  }

  if (request.method === "POST" && path === "/mcp") {
    return withCors(await handleMcpRequest(request, env, store, fetchFn));
  }

  const spec = ROUTE_SPECS[path];
  if (request.method === "POST" && spec) {
    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store });
    if (!pay.allowed && pay.response402) {
      await store.recordMetric(
        pay.verifyRejected
          ? `${path}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`
          : path,
        pay.verifyRejected ? "error" : "challenge_402"
      );
      return withCors(pay.response402);
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      await store.recordMetric(path, "error");
      return jsonResponse({ error: "Invalid JSON body (not charged)" }, 400);
    }

    let result: unknown;
    try {
      if (path === "/v1/decode/calldata") {
        if (typeof body.data !== "string") return jsonResponse({ error: "Field 'data' is required (not charged)" }, 400);
        result = await decodeCalldata(body.data, fetchFn);
      } else if (path === "/v1/audit/tx") {
        if (typeof body.to !== "string") return jsonResponse({ error: "Field 'to' is required (not charged)" }, 400);
        result = await auditTransaction(
          {
            chain: typeof body.chain === "string" ? body.chain : "base",
            to: body.to,
            data: typeof body.data === "string" ? body.data : undefined,
            valueWei: typeof body.valueWei === "string" ? body.valueWei : undefined,
          },
          fetchFn
        );
      } else if (path === "/v1/inspect/address") {
        if (typeof body.address !== "string") return jsonResponse({ error: "Field 'address' is required (not charged)" }, 400);
        result = await inspectAddress(
          { chain: typeof body.chain === "string" ? body.chain : "base", address: body.address },
          fetchFn
        );
      }
    } catch (err) {
      await store.recordMetric(path, "error");
      return jsonResponse({ error: err instanceof Error ? err.message : "Processing failed (not charged)" }, 400);
    }

    const extraHeaders: Record<string, string> = {};
    if (pay.paid && pay.settle) {
      const settled = await pay.settle();
      if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
      if (typeof settled.remainingBalanceMicroUsdc === "number") {
        extraHeaders["X-ChainDecode-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
      }
      const routeLabel = pay.paymentMethod === "api_key" ? `${path}:key` : path;
      await store.recordMetric(routeLabel, "paid", settled.ok ? spec.priceMicroUsdc : 0);
    } else {
      await store.recordMetric(path, "free");
    }

    return jsonResponse(result, 200, extraHeaders);
  }

  return jsonResponse({ error: "Not found", docs: `${url.origin}/llms.txt` }, 404);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
