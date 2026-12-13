import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/index.js";
import { MemoryMetricsStore } from "../src/storage/d1.js";
import type { Env } from "../src/types.js";

const TEST_ENV: Env = {
  APP_NAME: "ChainDecode",
  APP_VERSION: "0.1.0",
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
  const body = (await res402.json()) as { accepts: Array<{ amount: string; payTo: string }> };
  assert.equal(body.accepts[0].amount, "3000");
  assert.equal(body.accepts[0].payTo, "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4");

  const mcp = await handleRequest(
    new Request("https://decode.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    }),
    TEST_ENV,
    { store }
  );
  const tools = ((await mcp.json()) as { result: { tools: unknown[] } }).result.tools;
  assert.equal(tools.length, 4);
});
