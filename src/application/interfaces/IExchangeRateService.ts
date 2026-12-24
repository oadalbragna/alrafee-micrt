// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/interfaces/IExchangeRateService.ts
// Interface: USDT -> SDG Exchange Rate Provider & Service Contracts
// ============================================================================

export type ExchangeRateMode = 'AUTO' | 'MANUAL';

export interface SudaExchSummary {
  medianPrice: number;
  avgPrice?: number;
  minPrice?: number;
  maxPrice?: number;
  count?: number;
  [key: string]: unknown;
}

export interface SudaExchOffer {
  side?: string;
  price: number;
  minAmount?: number;
  maxAmount?: number;
  bank?: string;
  merchant?: string;
  [key: string]: unknown;
}

export interface SudaExchP2PResponse {
  success?: boolean;
  asset?: string;
  fiat?: string;
  bank?: string;
  buySummary: SudaExchSummary;
  sellSummary?: SudaExchSummary;
  offers?: SudaExchOffer[];
  data?: {
    buySummary?: SudaExchSummary;
    sellSummary?: SudaExchSummary;
    offers?: SudaExchOffer[];
  };
}

export interface IExchangeRateProvider {
  fetchP2PQuote(): Promise<SudaExchP2PResponse>;
}

export interface ExchangeRateResult {
  rate: number | null;
  rawMedianPrice: number | null;
  marginPercent: number;
  mode: ExchangeRateMode;
  source: string | null;
  updatedAt: Date | null;
  stale: boolean;
  guardTriggered: boolean;
  lastError: string | null;
}

export interface IExchangeRateService {
  getCurrentRate(options?: { forceRefresh?: boolean }): Promise<ExchangeRateResult>;
  clearCache(): void;
}
