import type {
  AddressInspectResult,
  DecodedCalldataResult,
  RiskFlag,
  RiskSeverity,
  RiskVerdict,
  TxAuditResult,
} from "../types.js";

export interface ChainConfig {
  name: string;
  chainId: number;
  rpcUrl: string;
  nativeSymbol: string;
  usdcAddress: string;
}

export const SUPPORTED_CHAINS: Record<string, ChainConfig> = {
  base: {
    name: "base",
    chainId: 8453,
    rpcUrl: "https://mainnet.base.org",
    nativeSymbol: "ETH",
    usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  },
  ethereum: {
    name: "ethereum",
    chainId: 1,
    rpcUrl: "https://ethereum-rpc.publicnode.com",
    nativeSymbol: "ETH",
    usdcAddress: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
  },
  arbitrum: {
    name: "arbitrum",
    chainId: 42161,
    rpcUrl: "https://arbitrum-one-rpc.publicnode.com",
    nativeSymbol: "ETH",
    usdcAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
  },
  polygon: {
    name: "polygon",
    chainId: 137,
    rpcUrl: "https://polygon-bor-rpc.publicnode.com",
    nativeSymbol: "POL",
    usdcAddress: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
  },
};

const KNOWN_CONTRACTS: Record<string, string> = {
  "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "USDC (Base Mainnet)",
  "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC (Ethereum Mainnet)",
  "0xaf88d065e77c8cc2239327c5edb3a432268e5831": "USDC (Arbitrum One)",
  "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": "USDC (Polygon)",
  "0x000000000022d473030f116ddee9f6b43ac78ba3": "Uniswap Permit2",
  "0x4200000000000000000000000000000000000006": "WETH (Base / OP Stack)",
  "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "WETH (Ethereum)",
};

interface KnownSelector {
  signature: string;
  name: string;
  category: string;
  paramNames: string[];
  paramTypes: Array<"address" | "uint256" | "bool" | "bytes32">;
}

const KNOWN_SELECTORS: Record<string, KnownSelector> = {
  "0x095ea7b3": {
    signature: "approve(address,uint256)",
    name: "approve",
    category: "erc20_approval",
    paramNames: ["spender", "amount"],
    paramTypes: ["address", "uint256"],
  },
  "0xa9059cbb": {
    signature: "transfer(address,uint256)",
    name: "transfer",
    category: "erc20_transfer",
    paramNames: ["to", "amount"],
    paramTypes: ["address", "uint256"],
  },
  "0x23b872dd": {
    signature: "transferFrom(address,address,uint256)",
    name: "transferFrom",
    category: "erc20_transfer",
    paramNames: ["from", "to", "amount"],
    paramTypes: ["address", "address", "uint256"],
  },
  "0xa22cb465": {
    signature: "setApprovalForAll(address,bool)",
    name: "setApprovalForAll",
    category: "nft_approval",
    paramNames: ["operator", "approved"],
    paramTypes: ["address", "bool"],
  },
  "0xd505accf": {
    signature: "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
    name: "permit",
    category: "eip2612_permit",
    paramNames: ["owner", "spender", "value", "deadline"],
    paramTypes: ["address", "address", "uint256", "uint256"],
  },
  "0xe3ee160e": {
    signature: "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)",
    name: "transferWithAuthorization",
    category: "eip3009_x402",
    paramNames: ["from", "to", "value", "validAfter", "validBefore"],
    paramTypes: ["address", "address", "uint256", "uint256", "uint256"],
  },
  "0x87517c45": {
    signature: "approve(address,address,uint160,uint48)",
    name: "approve",
    category: "permit2_approval",
    paramNames: ["token", "spender", "amount", "expiration"],
    paramTypes: ["address", "address", "uint256", "uint256"],
  },
  "0xf2fde38b": {
    signature: "transferOwnership(address)",
    name: "transferOwnership",
    category: "admin_privilege",
    paramNames: ["newOwner"],
    paramTypes: ["address"],
  },
  "0x3659cfe6": {
    signature: "upgradeTo(address)",
    name: "upgradeTo",
    category: "admin_privilege",
    paramNames: ["newImplementation"],
    paramTypes: ["address"],
  },
  "0x4f1ef286": {
    signature: "upgradeToAndCall(address,bytes)",
    name: "upgradeToAndCall",
    category: "admin_privilege",
    paramNames: ["newImplementation"],
    paramTypes: ["address"],
  },
  "0x3593564c": {
    signature: "execute(bytes,bytes[],uint256)",
    name: "execute",
    category: "uniswap_universal_router",
    paramNames: [],
    paramTypes: [],
  },
  "0x04e45aaf": {
    signature: "exactInputSingle((address,address,uint24,address,uint256,uint256,uint160))",
    name: "exactInputSingle",
    category: "dex_swap",
    paramNames: ["tokenIn", "tokenOut"],
    paramTypes: ["address", "address"],
  },
};

const WEIGHTS: Record<RiskSeverity, number> = {
  critical: 50,
  high: 28,
  medium: 14,
  low: 5,
};

const MAX_UINT256_THRESHOLD = BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000");
const MAX_UINT160_THRESHOLD = BigInt("0xffffffffffffffffffffffffffff000000000000");

function computeVerdict(flags: RiskFlag[]): { riskScore: number; verdict: RiskVerdict } {
  const riskScore = Math.min(100, flags.reduce((acc, f) => acc + WEIGHTS[f.severity], 0));
  if (flags.some((f) => f.severity === "critical") || riskScore >= 70) return { riskScore, verdict: "dangerous" };
  if (riskScore >= 40) return { riskScore, verdict: "high_risk" };
  if (riskScore >= 14) return { riskScore, verdict: "caution" };
  return { riskScore, verdict: "safe" };
}

function readWord(hexNoPrefix: string, wordIndex: number): string | null {
  const start = 8 + wordIndex * 64;
  if (hexNoPrefix.length < start + 64) return null;
  return hexNoPrefix.slice(start, start + 64);
}

function formatUnits(raw: bigint, decimals: number): string {
  const neg = raw < 0n;
  const abs = neg ? -raw : raw;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const frac = (abs % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${neg ? "-" : ""}${whole}${frac ? "." + frac.slice(0, 6) : ""}`;
}

async function lookupOpenChainSelector(selector: string, fetchFn: typeof fetch): Promise<string | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetchFn(
      `https://api.openchain.xyz/signature-database/v1/lookup?function=${encodeURIComponent(selector)}&filter=true`,
      { signal: controller.signal }
    );
    if (!res.ok) return null;
    const json = (await res.json()) as {
      result?: { function?: Record<string, Array<{ name: string }>> };
    };
    const matches = json.result?.function?.[selector];
    return matches && matches.length > 0 ? matches[0].name : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function decodeCalldata(
  rawData: string,
  fetchFn: typeof fetch = fetch
): Promise<DecodedCalldataResult> {
  const cleaned = rawData.trim().toLowerCase();
  if (!/^0x[0-9a-f]*$/.test(cleaned) || cleaned.length < 10) {
    throw new Error("Invalid calldata: expected 0x-prefixed hex string with at least 4-byte selector (10 chars)");
  }

  const hexNoPrefix = cleaned.slice(2);
  const selector = "0x" + hexNoPrefix.slice(0, 8);
  const local = KNOWN_SELECTORS[selector];
  const flags: RiskFlag[] = [];
  const decodedParams: Record<string, string | boolean> = {};

  let functionSignature: string | null = local?.signature ?? null;
  let functionName: string | null = local?.name ?? null;
  let category = local?.category ?? "unknown";

  if (local) {
    local.paramNames.forEach((name, idx) => {
      const word = readWord(hexNoPrefix, idx);
      if (!word) return;
      const t = local.paramTypes[idx];
      if (t === "address") {
        decodedParams[name] = "0x" + word.slice(24);
      } else if (t === "bool") {
        decodedParams[name] = BigInt("0x" + word) !== 0n;
      } else if (t === "uint256") {
        decodedParams[name] = BigInt("0x" + word).toString();
      } else {
        decodedParams[name] = "0x" + word;
      }
    });

    // Security risk rules
    if (local.category === "erc20_approval" || local.category === "eip2612_permit") {
      const amtStr = String(decodedParams.amount ?? decodedParams.value ?? "0");
      const amt = BigInt(amtStr);
      if (amt >= MAX_UINT256_THRESHOLD) {
        flags.push({
          id: "EVM-APPR-001",
          severity: "critical",
          message: "UNLIMITED ERC-20 token approval (near MAX_UINT256) — spender can drain entire token balance",
        });
      } else if (amt > 0n) {
        flags.push({
          id: "EVM-APPR-002",
          severity: "low",
          message: `Scoped token allowance granted to ${decodedParams.spender}`,
        });
      }
    }

    if (local.category === "permit2_approval") {
      const amt = BigInt(String(decodedParams.amount ?? "0"));
      if (amt >= MAX_UINT160_THRESHOLD) {
        flags.push({
          id: "EVM-PRM2-001",
          severity: "critical",
          message: "UNLIMITED Permit2 allowance (near MAX_UINT160) — verify spender before signing",
        });
      }
    }

    if (local.category === "nft_approval" && decodedParams.approved === true) {
      flags.push({
        id: "EVM-NFT-001",
        severity: "critical",
        message: `setApprovalForAll(true) grants operator ${decodedParams.operator} control over ALL NFTs in this collection`,
      });
    }

    if (local.category === "admin_privilege") {
      flags.push({
        id: "EVM-ADM-001",
        severity: "critical",
        message: `High-privilege admin call (${local.name}) modifies contract ownership or implementation`,
      });
    }
  } else {
    const remoteSig = await lookupOpenChainSelector(selector, fetchFn);
    if (remoteSig) {
      functionSignature = remoteSig;
      functionName = remoteSig.split("(")[0] || remoteSig;
      category = "openchain_resolved";
      if (/owner|upgrade|drain|sweep|multicall|delegate|selfdestruct/i.test(functionName)) {
        flags.push({
          id: "EVM-SIG-001",
          severity: "high",
          message: `Sensitive function name "${functionName}" resolved via OpenChain — inspect parameters carefully`,
        });
      }
    } else {
      flags.push({
        id: "EVM-UNK-001",
        severity: "high",
        message: `Unverified/unknown 4-byte selector ${selector} — blind signing risk`,
      });
    }
  }

  const { riskScore, verdict } = computeVerdict(flags);
  const humanSummary = functionSignature
    ? `Calls ${functionSignature} (${category}) — verdict: ${verdict.toUpperCase()} (risk ${riskScore}/100)`
    : `Unknown contract call ${selector} — verdict: ${verdict.toUpperCase()} (risk ${riskScore}/100)`;

  return {
    selector,
    functionSignature,
    functionName,
    category,
    knownLocal: Boolean(local),
    decodedParams,
    verdict,
    riskScore,
    flags,
    humanSummary,
    decodedAt: new Date().toISOString(),
  };
}

async function rpcCall(
  rpcUrl: string,
  method: string,
  params: unknown[],
  fetchFn: typeof fetch
): Promise<unknown> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: controller.signal,
    });
    const json = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (json.error) throw new Error(json.error.message || "RPC error");
    return json.result;
  } finally {
    clearTimeout(timer);
  }
}

function decodeAbiString(hex: string): string | null {
  if (!hex || !hex.startsWith("0x") || hex.length < 66) return null;
  const clean = hex.slice(2);
  try {
    // Dynamic string: offset(32) + len(32) + bytes
    if (clean.length >= 128) {
      const len = Number(BigInt("0x" + clean.slice(64, 128)));
      if (len > 0 && len <= 64 && clean.length >= 128 + len * 2) {
        const bytes = new Uint8Array(len);
        for (let i = 0; i < len; i++) {
          bytes[i] = parseInt(clean.slice(128 + i * 2, 130 + i * 2), 16);
        }
        return new TextDecoder().decode(bytes).replace(/\0/g, "").trim();
      }
    }
    // bytes32 fallback
    const bytes: number[] = [];
    for (let i = 0; i < Math.min(64, clean.length); i += 2) {
      const b = parseInt(clean.slice(i, i + 2), 16);
      if (b !== 0) bytes.push(b);
    }
    const str = new TextDecoder().decode(new Uint8Array(bytes)).trim();
    return /^[ -~]{1,32}$/.test(str) ? str : null;
  } catch {
    return null;
  }
}

export async function auditTransaction(
  input: { chain?: string; to: string; data?: string; valueWei?: string },
  fetchFn: typeof fetch = fetch
): Promise<TxAuditResult> {
  const chainKey = (input.chain || "base").toLowerCase();
  const chain = SUPPORTED_CHAINS[chainKey];
  if (!chain) {
    throw new Error(`Unsupported chain '${chainKey}'. Supported: ${Object.keys(SUPPORTED_CHAINS).join(", ")}`);
  }
  const to = input.to.trim();
  if (!/^0x[a-fA-F0-9]{40}$/.test(to)) {
    throw new Error("Invalid 'to' EVM address");
  }

  const valueWeiBig = input.valueWei ? BigInt(input.valueWei) : 0n;
  const flags: RiskFlag[] = [];
  let calldataResult: DecodedCalldataResult | null = null;

  if (input.data && input.data !== "0x" && input.data.length >= 10) {
    calldataResult = await decodeCalldata(input.data, fetchFn);
    flags.push(...calldataResult.flags);
  }

  let toIsContract: boolean | null = null;
  let tokenSymbol: string | null = null;
  let tokenDecimals: number | null = null;

  try {
    const code = String(await rpcCall(chain.rpcUrl, "eth_getCode", [to, "latest"], fetchFn));
    toIsContract = code !== "0x" && code.length > 2;

    if (!toIsContract && calldataResult) {
      flags.push({
        id: "EVM-EOA-001",
        severity: "high",
        message: "Transaction sends calldata to an EOA (non-contract address) — likely misconfigured or spoofed target",
      });
    }

    if (toIsContract) {
      const [symRes, decRes] = await Promise.allSettled([
        rpcCall(chain.rpcUrl, "eth_call", [{ to, data: "0x95d89b41" }, "latest"], fetchFn), // symbol()
        rpcCall(chain.rpcUrl, "eth_call", [{ to, data: "0x313ce567" }, "latest"], fetchFn), // decimals()
      ]);
      if (symRes.status === "fulfilled" && typeof symRes.value === "string") {
        tokenSymbol = decodeAbiString(symRes.value);
      }
      if (decRes.status === "fulfilled" && typeof decRes.value === "string" && decRes.value.length >= 66) {
        const d = Number(BigInt(decRes.value));
        if (d >= 0 && d <= 36) tokenDecimals = d;
      }
    }
  } catch {
    flags.push({
      id: "EVM-RPC-001",
      severity: "low",
      message: "Live RPC contract inspection temporarily unavailable; verdict based on calldata analysis",
    });
  }

  if (valueWeiBig > 10n ** 18n) {
    flags.push({
      id: "EVM-VAL-001",
      severity: "medium",
      message: `High native value attached (${formatUnits(valueWeiBig, 18)} ${chain.nativeSymbol})`,
    });
  }

  const { riskScore, verdict } = computeVerdict(flags);
  return {
    chain: chain.name,
    chainId: chain.chainId,
    to,
    toIsContract,
    toLabel: KNOWN_CONTRACTS[to.toLowerCase()] ?? null,
    tokenSymbol,
    tokenDecimals,
    valueWei: valueWeiBig.toString(),
    valueEth: formatUnits(valueWeiBig, 18),
    calldata: calldataResult,
    verdict,
    riskScore,
    flags,
    auditedAt: new Date().toISOString(),
  };
}

export async function inspectAddress(
  input: { chain?: string; address: string },
  fetchFn: typeof fetch = fetch
): Promise<AddressInspectResult> {
  const chainKey = (input.chain || "base").toLowerCase();
  const chain = SUPPORTED_CHAINS[chainKey];
  if (!chain) {
    throw new Error(`Unsupported chain '${chainKey}'. Supported: ${Object.keys(SUPPORTED_CHAINS).join(", ")}`);
  }
  const address = input.address.trim();
  if (!/^0x[a-fA-F0-9]{40}$/.test(address)) {
    throw new Error("Invalid EVM address");
  }

  const balData = "0x70a08231" + address.slice(2).toLowerCase().padStart(64, "0");
  const [codeRaw, ethRaw, usdcRaw] = await Promise.all([
    rpcCall(chain.rpcUrl, "eth_getCode", [address, "latest"], fetchFn),
    rpcCall(chain.rpcUrl, "eth_getBalance", [address, "latest"], fetchFn),
    rpcCall(chain.rpcUrl, "eth_call", [{ to: chain.usdcAddress, data: balData }, "latest"], fetchFn),
  ]);

  const code = String(codeRaw || "0x");
  const isContract = code !== "0x" && code.length > 2;
  const bytecodeBytes = isContract ? (code.length - 2) / 2 : 0;
  const nativeBal = BigInt(String(ethRaw || "0x0"));
  const usdcBal = typeof usdcRaw === "string" && usdcRaw.length >= 66 ? BigInt(usdcRaw) : 0n;

  return {
    chain: chain.name,
    chainId: chain.chainId,
    address,
    isContract,
    bytecodeBytes,
    nativeBalanceEth: formatUnits(nativeBal, 18),
    usdcBalance: formatUnits(usdcBal, 6),
    knownLabel: KNOWN_CONTRACTS[address.toLowerCase()] ?? null,
    inspectedAt: new Date().toISOString(),
  };
}
