// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/services/ExchangeRateService.ts
// Infrastructure: SudaExch P2P USDT/SDG Exchange Rate Service, Mock, & Cache
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../database/prisma.js';
import {
  findFirstPlatformSettingsSafe,
  updatePlatformSettingsUsdtSafe,
} from '../database/usdtSchemaFallback.js';
import {
  ExchangeRateMode,
  ExchangeRateResult,
  IExchangeRateProvider,
  IExchangeRateService,
  SudaExchP2PResponse,
} from '../../application/interfaces/IExchangeRateService.js';

export const DEFAULT_SUDAEXCH_API_URL = 'https://sudaexch.iqra4you.com/api/p2p';
export const EXCHANGE_RATE_CACHE_TTL_MS = 15 * 60 * 1000; // 15 minutes
export const EXCHANGE_RATE_TIMEOUT_MS = 5000; // 5 seconds
export const MAX_AUTO_RATE_CHANGE_RATIO = 0.10; // Reject > 10% automatic jump
export const MIN_REASONABLE_USDT_SDG_RATE = 100;
export const MAX_REASONABLE_USDT_SDG_RATE = 1_000_000;

export function roundSdgToNearest100(amount: number): number {
  if (!Number.isFinite(amount) || amount <= 0) return 0;
  return Math.round(amount / 100) * 100;
}

export function extractBuyMedianPrice(payload: unknown): number {
  if (!payload || typeof payload !== 'object') {
    throw new Error('Invalid exchange rate response payload');
  }
  const obj = payload as Record<string, any>;
  // Read strictly from buySummary.medianPrice (or data.buySummary.medianPrice), NOT buy.summary
  const buySummary = obj.buySummary ?? obj.data?.buySummary;
  if (!buySummary || typeof buySummary !== 'object') {
    throw new Error('Missing buySummary in exchange rate response');
  }
  const median = Number((buySummary as Record<string, unknown>).medianPrice);
  if (
    !Number.isFinite(median) ||
    median < MIN_REASONABLE_USDT_SDG_RATE ||
    median > MAX_REASONABLE_USDT_SDG_RATE
  ) {
    throw new Error('Invalid or out-of-bounds buySummary.medianPrice');
  }
  return median;
}

export interface ExchangeRateLog {
  warn?: (...args: any[]) => void;
  error?: (...args: any[]) => void;
  info?: (...args: any[]) => void;
}

export class SudaExchHttpProvider implements IExchangeRateProvider {
  constructor(
    private readonly env: NodeJS.ProcessEnv = process.env,
    private readonly fetchFn: typeof fetch = fetch
  ) {}

  async fetchP2PQuote(): Promise<SudaExchP2PResponse> {
    const apiKey = this.env['SUDAEXCH_API_KEY']?.trim();
    if (!apiKey) {
      throw new Error('SUDAEXCH_API_KEY is not configured');
    }
    const apiUrl = this.env['SUDAEXCH_API_URL']?.trim() || DEFAULT_SUDAEXCH_API_URL;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), EXCHANGE_RATE_TIMEOUT_MS);

    try {
      const response = await this.fetchFn(apiUrl, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-api-key': apiKey,
        },
        body: JSON.stringify({
          asset: 'USDT',
          fiat: 'SDG',
          tradeType: 'BOTH',
          bank: 'BankofKhartoum',
          rows: 10,
          page: 1,
        }),
        signal: controller.signal,
      });

      if (!response.ok) {
        throw new Error(`Exchange rate provider responded with HTTP ${response.status}`);
      }

      return (await response.json()) as SudaExchP2PResponse;
    } catch (err: any) {
      if (err?.name === 'AbortError') {
        throw new Error('Exchange rate request timed out after 5s');
      }
      // Re-throw sanitized message without leaking API key or URL
      if (err instanceof Error && err.message.includes('HTTP ')) {
        throw err;
      }
      throw new Error('Exchange rate provider request failed');
    } finally {
      clearTimeout(timer);
    }
  }
}

export class MockExchangeRateProvider implements IExchangeRateProvider {
  constructor(
    private quoteOrFactory: SudaExchP2PResponse | (() => SudaExchP2PResponse | Promise<SudaExchP2PResponse>)
  ) {}

  setResponse(
    quoteOrFactory: SudaExchP2PResponse | (() => SudaExchP2PResponse | Promise<SudaExchP2PResponse>)
  ): void {
    this.quoteOrFactory = quoteOrFactory;
  }

  async fetchP2PQuote(): Promise<SudaExchP2PResponse> {
    if (typeof this.quoteOrFactory === 'function') {
      return await this.quoteOrFactory();
    }
    return this.quoteOrFactory;
  }
}

export interface ExchangeRateServiceOptions {
  provider?: IExchangeRateProvider;
  prisma?: PrismaClient;
  log?: ExchangeRateLog;
  now?: () => number;
  cacheTtlMs?: number;
}

interface MemoryRateCache {
  rate: number;
  rawMedianPrice: number | null;
  marginPercent: number;
  source: string | null;
  updatedAt: Date;
}

export class ExchangeRateService implements IExchangeRateService {
  private readonly provider: IExchangeRateProvider;
  private readonly prisma: PrismaClient;
  private readonly log: ExchangeRateLog | undefined;
  private readonly now: () => number;
  private readonly cacheTtlMs: number;

  private memoryCache: MemoryRateCache | null = null;
  private refreshLock: Promise<ExchangeRateResult> | null = null;
  private lastGuardTriggered = false;
  private lastError: string | null = null;

  constructor(options: ExchangeRateServiceOptions = {}) {
    this.provider = options.provider ?? new SudaExchHttpProvider();
    this.prisma = options.prisma ?? defaultPrisma;
    this.log = options.log;
    this.now = options.now ?? (() => Date.now());
    this.cacheTtlMs = options.cacheTtlMs ?? EXCHANGE_RATE_CACHE_TTL_MS;
  }

  clearCache(): void {
    this.memoryCache = null;
    this.lastGuardTriggered = false;
    this.lastError = null;
  }

  async getCurrentRate(options?: { forceRefresh?: boolean }): Promise<ExchangeRateResult> {
    const settings = await this.readSettingsSafely();
    const mode: ExchangeRateMode =
      settings?.usdtRateMode === 'MANUAL' ? 'MANUAL' : 'AUTO';
    const marginPercent =
      settings?.usdtMarginPercent != null && Number.isFinite(Number(settings.usdtMarginPercent))
        ? Number(settings.usdtMarginPercent)
        : 0;

    const dbRate =
      settings?.usdtToSdgRate != null && Number(settings.usdtToSdgRate) > 0
        ? Number(settings.usdtToSdgRate)
        : null;
    const dbUpdatedAt = settings?.usdtRateUpdatedAt
      ? new Date(settings.usdtRateUpdatedAt)
      : null;
    const dbSource: string | null = settings?.usdtRateSource ?? null;

    // 1. MANUAL mode strictly returns stored manual rate without external API call
    if (mode === 'MANUAL') {
      const manualRate = dbRate ?? this.memoryCache?.rate ?? null;
      return {
        rate: manualRate,
        rawMedianPrice: manualRate,
        marginPercent,
        mode: 'MANUAL',
        source: dbSource ?? 'MANUAL',
        updatedAt: dbUpdatedAt ?? this.memoryCache?.updatedAt ?? null,
        stale: manualRate === null,
        guardTriggered: false,
        lastError: manualRate === null ? 'MANUAL_RATE_NOT_SET' : null,
      };
    }

    // 2. AUTO mode: determine freshest valid cached snapshot (DB first, then in-memory fallback)
    const effectiveStoredRate = dbRate ?? this.memoryCache?.rate ?? null;
    const effectiveUpdatedAt = dbUpdatedAt ?? this.memoryCache?.updatedAt ?? null;
    const effectiveSource = dbSource ?? this.memoryCache?.source ?? null;

    const currentNow = this.now();
    const isFresh =
      !options?.forceRefresh &&
      effectiveStoredRate !== null &&
      effectiveUpdatedAt !== null &&
      currentNow - effectiveUpdatedAt.getTime() < this.cacheTtlMs &&
      currentNow >= effectiveUpdatedAt.getTime();

    if (isFresh) {
      return {
        rate: effectiveStoredRate,
        rawMedianPrice:
          this.memoryCache?.rawMedianPrice ??
          Number((effectiveStoredRate! / (1 + marginPercent / 100)).toFixed(4)),
        marginPercent,
        mode: 'AUTO',
        source: effectiveSource ?? 'SUDAEXCH',
        updatedAt: effectiveUpdatedAt,
        stale: false,
        guardTriggered: this.lastGuardTriggered,
        lastError: this.lastError,
      };
    }

    // 3. Lazy refresh on demand with single-flight lock to avoid duplicate concurrent API calls
    if (this.refreshLock) {
      return this.refreshLock;
    }

    this.refreshLock = this.performRefresh({
      settingsId: settings?.id ?? null,
      previousRate: effectiveStoredRate,
      previousUpdatedAt: effectiveUpdatedAt,
      previousSource: effectiveSource,
      marginPercent,
    }).finally(() => {
      this.refreshLock = null;
    });

    return this.refreshLock;
  }

  private async readSettingsSafely(): Promise<any | null> {
    try {
      return await findFirstPlatformSettingsSafe(this.prisma);
    } catch {
      return null;
    }
  }

  private async performRefresh(ctx: {
    settingsId: string | null;
    previousRate: number | null;
    previousUpdatedAt: Date | null;
    previousSource: string | null;
    marginPercent: number;
  }): Promise<ExchangeRateResult> {
    try {
      const quote = await this.provider.fetchP2PQuote();
      const rawMedian = extractBuyMedianPrice(quote);
      const computedRate = Number((rawMedian * (1 + ctx.marginPercent / 100)).toFixed(4));

      if (
        !Number.isFinite(computedRate) ||
        computedRate < MIN_REASONABLE_USDT_SDG_RATE ||
        computedRate > MAX_REASONABLE_USDT_SDG_RATE
      ) {
        throw new Error('Computed USDT/SDG rate exceeds reasonable bounds');
      }

      // 10% jump guard against last known stored rate
      if (ctx.previousRate !== null && ctx.previousRate > 0) {
        const changeRatio = Math.abs(computedRate - ctx.previousRate) / ctx.previousRate;
        if (changeRatio > MAX_AUTO_RATE_CHANGE_RATIO) {
          this.lastGuardTriggered = true;
          this.lastError = 'RATE_CHANGE_EXCEEDS_10_PERCENT';
          this.log?.warn?.(
            {
              previousRate: ctx.previousRate,
              attemptedRate: computedRate,
              changePercent: Number((changeRatio * 100).toFixed(2)),
            },
            'Rejected automatic USDT/SDG rate update: change exceeds 10% threshold (manual approval required)'
          );
          return {
            rate: ctx.previousRate,
            rawMedianPrice: this.memoryCache?.rawMedianPrice ?? null,
            marginPercent: ctx.marginPercent,
            mode: 'AUTO',
            source: ctx.previousSource ?? 'SUDAEXCH',
            updatedAt: ctx.previousUpdatedAt,
            stale: true,
            guardTriggered: true,
            lastError: this.lastError,
          };
        }
      }

      const nowDate = new Date(this.now());
      const source = 'SUDAEXCH';

      this.memoryCache = {
        rate: computedRate,
        rawMedianPrice: rawMedian,
        marginPercent: ctx.marginPercent,
        source,
        updatedAt: nowDate,
      };
      this.lastGuardTriggered = false;
      this.lastError = null;

      if (ctx.settingsId) {
        try {
          await updatePlatformSettingsUsdtSafe(this.prisma, ctx.settingsId, {
            usdtToSdgRate: computedRate,
            usdtRateUpdatedAt: nowDate,
            usdtRateSource: source,
            usdtRateMode: 'AUTO',
          });
        } catch {
          // Non-fatal: keep in-memory cache even if DB update fails
        }
      }

      return {
        rate: computedRate,
        rawMedianPrice: rawMedian,
        marginPercent: ctx.marginPercent,
        mode: 'AUTO',
        source,
        updatedAt: nowDate,
        stale: false,
        guardTriggered: false,
        lastError: null,
      };
    } catch (err: any) {
      this.lastError = err instanceof Error ? err.message : 'Exchange rate fetch failed';
      this.log?.warn?.(
        { reason: this.lastError },
        'USDT/SDG exchange rate fetch failed; falling back to last known rate as stale'
      );

      const fallbackRate = ctx.previousRate ?? this.memoryCache?.rate ?? null;
      const fallbackUpdatedAt = ctx.previousUpdatedAt ?? this.memoryCache?.updatedAt ?? null;
      const fallbackSource = ctx.previousSource ?? this.memoryCache?.source ?? null;

      return {
        rate: fallbackRate,
        rawMedianPrice: this.memoryCache?.rawMedianPrice ?? null,
        marginPercent: ctx.marginPercent,
        mode: 'AUTO',
        source: fallbackSource,
        updatedAt: fallbackUpdatedAt,
        stale: true,
        guardTriggered: this.lastGuardTriggered,
        lastError: this.lastError,
      };
    }
  }
}

export const defaultExchangeRateService = new ExchangeRateService();
