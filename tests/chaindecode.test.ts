import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/index.js";
import { MemoryMetricsStore } from "../src/storage/d1.js";
import type { Env } from "../src/types.js";

const TEST_ENV: Env = {
  APP_NAME: "ChainDecode",
  APP_VERSION: "0.2.2",
  X402_NETWORK: "eip155:8453",
  X402_ASSET: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  X402_FACILITATOR_URL: "https://facilitator.test",
  PAY_TO_ADDRESS: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4",
  X402_ENABLED: "true",
};

test("Decodes unlimited ERC-20 approve as dangerous and scoped ERC-20 transfer as safe", async () => {
  const store = new MemoryMetricsStore();
  const freeEnv: Env = { ...TEST_ENV, X402_ENABLED: "false" };

  // approve(0xdead...beef, MAX_UINT256)
  const unlimited =
    "0x095ea7b3" +
    "000000000000000000000000deadbeefdeadbeefdeadbeefdeadbeefdeadbeef" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
  const badRes = await handleRequest(
    new Request("https://decode.example/v1/decode/calldata", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ data: unlimited }),
    }),
    freeEnv,
    { store }
  );
  const bad = (await badRes.json()) as { verdict: string; functionName: string; flags: Array<{ id: string }> };
  assert.equal(bad.functionName, "approve");
  assert.equal(bad.verdict, "dangerous");
  assert.ok(bad.flags.some((f) => f.id === "EVM-APPR-001"));

  // transfer(0x1111..., 5000000)
  const normal =
    "0xa9059cbb" +
    "0000000000000000000000001111111111111111111111111111111111111111" +
    "00000000000000000000000000000000000000000000000000000000004c4b40";
  const okRes = await handleRequest(
    new Request("https://decode.example/v1/decode/calldata", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ data: normal }),
    }),
    freeEnv,
    { store }
  );
  const ok = (await okRes.json()) as { verdict: string; decodedParams: { amount: string } };
  assert.equal(ok.verdict, "safe");
  assert.equal(ok.decodedParams.amount, "5000000");
});

test("Pre-flight tx audit detects calldata sent to EOA and resolves known Base USDC", async () => {
  const store = new MemoryMetricsStore();
  const freeEnv: Env = { ...TEST_ENV, X402_ENABLED: "false" };

  const mockRpc: typeof fetch = async (_u, init) => {
    const req = JSON.parse(String(init?.body || "{}")) as { method: string; params: unknown[] };
    if (req.method === "eth_getCode") {
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x" }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x0" }), { status: 200 });
  };

  const res = await handleRequest(
    new Request("https://decode.example/v1/audit/tx", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        chain: "base",
        to: "0x1111111111111111111111111111111111111111",
        data:
          "0xa9059cbb" +
          "0000000000000000000000002222222222222222222222222222222222222222" +
          "0000000000000000000000000000000000000000000000000000000000000001",
      }),
    }),
    freeEnv,
    { store, fetchFn: mockRpc }
  );
  const data = (await res.json()) as { toIsContract: boolean; flags: Array<{ id: string }> };
  assert.equal(data.toIsContract, false);
  assert.ok(data.flags.some((f) => f.id === "EVM-EOA-001"));
});

test("x402 challenge, discovery endpoints, and MCP tools list work cleanly", async () => {
  const store = new MemoryMetricsStore();

  const res402 = await handleRequest(
    new Request("https://decode.example/v1/audit/tx", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(res402.status, 402);
  const body = (await res402.json()) as {
    accepts: Array<{ amount: string; payTo: string }>;
    alternativePayment?: { storefronts?: { agensiSkill?: string; agensiSkillPriceUsd?: number } };
  };
  assert.equal(body.accepts[0].amount, "3000");
  assert.equal(body.accepts[0].payTo, "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4");
  assert.equal(
    body.alternativePayment?.storefronts?.agensiSkill,
    "https://www.agensi.io/skills/evm-and-base-calldata-abi-and-tx-approval-auditor"
  );

  const mcp = await handleRequest(
    new Request("https://decode.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    }),
    TEST_ENV,
    { store }
  );
  const tools = (
    (await mcp.json()) as {
      result: {
        tools: Array<{
          name: string;
          title?: string;
          annotations?: Record<string, unknown>;
          inputSchema?: { properties?: Record<string, { description?: string }> };
        }>;
      };
    }
  ).result.tools;
  assert.deepEqual(
    tools.map((t) => t.name),
    ["get_chaindecode_info", "claim_usdc_api_key", "decode_calldata", "audit_tx", "inspect_address"]
  );
  for (const tool of tools) {
    assert.ok(tool.title && tool.title.length > 0, `Missing title on ${tool.name}`);
    assert.ok(tool.annotations, `Missing annotations on ${tool.name}`);
    for (const [p, d] of Object.entries(tool.inputSchema?.properties ?? {})) {
      assert.ok(d.description && d.description.length > 5, `Missing description on ${tool.name}.${p}`);
    }
  }
  const infoRes = await handleRequest(
    new Request("https://decode.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_chaindecode_info", arguments: {} } }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(infoRes.status, 200);
  const infoPayload = JSON.parse(((await infoRes.json()) as { result: { content: Array<{ text: string }> } }).result.content[0].text) as {
    brandPortal: string;
    storefronts?: { agensiSkill?: string };
  };
  assert.equal(infoPayload.brandPortal, "https://digitalfuture.cloud.run");
  assert.equal(
    infoPayload.storefronts?.agensiSkill,
    "https://www.agensi.io/skills/evm-and-base-calldata-abi-and-tx-approval-auditor"
  );
  const aliasRes = await handleRequest(
    new Request("https://decode.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "chaindecode_info", arguments: {} } }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(aliasRes.status, 200);
  assert.ok(((await aliasRes.json()) as { result: { content: Array<{ text: string }> } }).result.content[0].text.includes("ChainDecode"));
});

test("Self-Serve Base USDC API key claim, anti-double-claim, balance & paid deduction", async () => {
  const store = new MemoryMetricsStore();
  const txHash = "0x" + "cd".repeat(32);
  const payToTopic = "0x00000000000000000000000009e9519dc2b8492e5a272945e15d70199b8af6b4";
  const fromTopic = "0x0000000000000000000000002222222222222222222222222222222222222222";
  const mockBaseRpc: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "0x1",
          logs: [
            {
              address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
              topics: [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                fromTopic,
                payToTopic,
              ],
              data: "0x000000000000000000000000000000000000000000000000000000000007a120", // 500000 ($0.50)
            },
          ],
        },
      }),
      { status: 200 }
    );

  const claimRes = await handleRequest(
    new Request("https://decode.example/v1/keys/claim", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ txHash }),
    }),
    TEST_ENV,
    { store, fetchFn: mockBaseRpc }
  );
  assert.equal(claimRes.status, 200);
  const claimed = (await claimRes.json()) as { ok: boolean; apiKey: string; balanceMicroUsdc: number };
  assert.equal(claimed.ok, true);
  assert.ok(claimed.apiKey.startsWith("cd_live_"));
  assert.equal(claimed.balanceMicroUsdc, 500_000);

  // Double-claim rejected with 409
  const dupRes = await handleRequest(
    new Request("https://decode.example/v1/keys/claim", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ txHash }),
    }),
    TEST_ENV,
    { store, fetchFn: mockBaseRpc }
  );
  assert.equal(dupRes.status, 409);

  // Paid REST call via X-API-Key deducts $0.002 (2000 micro-USDC)
  const normal =
    "0xa9059cbb" +
    "0000000000000000000000001111111111111111111111111111111111111111" +
    "00000000000000000000000000000000000000000000000000000000004c4b40";
  const paidRes = await handleRequest(
    new Request("https://decode.example/v1/decode/calldata", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": claimed.apiKey },
      body: JSON.stringify({ data: normal }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(paidRes.status, 200);
  assert.equal(paidRes.headers.get("x-chaindecode-balance-microusdc"), "498000");

  // Balance check
  const balRes = await handleRequest(
    new Request("https://decode.example/v1/keys/balance", {
      headers: { Authorization: `Bearer ${claimed.apiKey}` },
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(balRes.status, 200);
  const bal = (await balRes.json()) as { balanceMicroUsdc: number; callsCount: number };
  assert.equal(bal.balanceMicroUsdc, 498_000);
  assert.equal(bal.callsCount, 1);
});

test("MCP params._meta['x402/payment'] v2 transport and exact verify_rejected reason telemetry", async () => {
  const store = new MemoryMetricsStore();
  let seenVerifyBody: Record<string, unknown> | null = null;
  const mockFacilitatorOk: typeof fetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith("/verify")) {
      seenVerifyBody = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: true, transaction: "0xbeef" }), { status: 200 });
  };

  const normal =
    "0xa9059cbb" +
    "0000000000000000000000001111111111111111111111111111111111111111" +
    "00000000000000000000000000000000000000000000000000000000004c4b40";
  const mcpPaidRes = await handleRequest(
    new Request("https://decode.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "decode_calldata",
          arguments: { data: normal },
          _meta: {
            "x402/payment": { x402Version: 2, scheme: "exact", network: "eip155:8453", payload: { sig: "0x1" } },
          },
        },
      }),
    }),
    TEST_ENV,
    { store, fetchFn: mockFacilitatorOk }
  );
  assert.equal(mcpPaidRes.status, 200);
  assert.ok(mcpPaidRes.headers.get("payment-response"));
  const reqs = (seenVerifyBody as { paymentRequirements: Record<string, unknown> } | null)?.paymentRequirements;
  assert.equal(reqs?.amount, "2000");
  assert.equal("maxAmountRequired" in (reqs || {}), false);

  // Verify rejection logs exact sanitized reason
  const mockFacilitatorReject: typeof fetch = async () =>
    new Response(JSON.stringify({ isValid: false, invalidReason: "expired_authorization" }), { status: 200 });
  const rejRes = await handleRequest(
    new Request("https://decode.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "decode_calldata",
          arguments: { data: normal },
          _meta: { "x402/payment": { x402Version: 2, scheme: "exact" } },
        },
      }),
    }),
    TEST_ENV,
    { store, fetchFn: mockFacilitatorReject }
  );
  assert.equal(rejRes.status, 402);
  const metrics = await store.getMetricsSummary();
  assert.ok(metrics.some((m) => m.route === "/mcp:decode_calldata:verify_rejected:expired_authorization"));
});
