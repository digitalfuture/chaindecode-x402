export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  DB?: D1DatabaseLike;
  BILLING_DB?: D1DatabaseLike;
  APP_NAME?: string;
  APP_VERSION?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_AUTH?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  PAY_TO_ADDRESS?: string;
  SOLANA_PAY_TO_ADDRESS?: string;
  SOLANA_FEE_PAYER?: string;
  X402_ENABLED?: string;
  DEMO_BYPASS_TOKEN?: string;
  BASE_RPC_URL?: string;
}

export type RiskSeverity = "critical" | "high" | "medium" | "low";
export type RiskVerdict = "safe" | "caution" | "high_risk" | "dangerous";

export interface RiskFlag {
  id: string;
  severity: RiskSeverity;
  message: string;
}

export interface DecodedCalldataResult {
  selector: string;
  functionSignature: string | null;
  functionName: string | null;
  category: string;
  knownLocal: boolean;
  decodedParams: Record<string, string | boolean>;
  verdict: RiskVerdict;
  riskScore: number;
  flags: RiskFlag[];
  humanSummary: string;
  decodedAt: string;
}

export interface TxAuditResult {
  chain: string;
  chainId: number;
  to: string;
  toIsContract: boolean | null;
  toLabel: string | null;
  tokenSymbol: string | null;
  tokenDecimals: number | null;
  valueWei: string;
  valueEth: string;
  calldata: DecodedCalldataResult | null;
  verdict: RiskVerdict;
  riskScore: number;
  flags: RiskFlag[];
  auditedAt: string;
}

export interface AddressInspectResult {
  chain: string;
  chainId: number;
  address: string;
  isContract: boolean;
  bytecodeBytes: number;
  nativeBalanceEth: string;
  usdcBalance: string;
  knownLabel: string | null;
  inspectedAt: string;
}
