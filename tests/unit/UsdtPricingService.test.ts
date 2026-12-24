// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/unit/UsdtPricingService.test.ts
// Unit Tests: ExchangeRateService, SudaExch JSON Fixture, Caching, 10% Guard, & Schema Fallback
// ============================================================================

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  ExchangeRateService,
  MockExchangeRateProvider,
  SudaExchHttpProvider,
  extractBuyMedianPrice,
  roundSdgToNearest100,
} from '../../src/infrastructure/services/ExchangeRateService.js';
import {
  GetPublicSettingsUseCase,
} from '../../src/application/use-cases/settings/GetPublicSettingsUseCase.js';
import { UpdatePlatformSettingsUseCase } from '../../src/application/use-cases/settings/UpdatePlatformSettingsUseCase.js';
import {
  clearMaintenanceCache,
  getMaintenanceConfig,
} from '../../src/presentation/http/middlewares/maintenanceMiddleware.js';
import {
  findManySubscriptionPlansSafe,
  hasUsdtRequestColumns,
  isMissingColumnError,
} from '../../src/infrastructure/database/usdtSchemaFallback.js';
import { seedOptionalUsdtPlanPrices } from '../../src/infrastructure/database/seedUsdtPrices.js';

const sampleFixturePath = path.resolve(
  process.cwd(),
  'tests/fixtures/sudaexch-p2p-sample.json'
);
const sampleFixture = JSON.parse(fs.readFileSync(sampleFixturePath, 'utf8'));

function createInMemorySettingsPrisma(initial: Record<string, any> = {}, failUsdtCols = false) {
  let state: Record<string, any> = {
    id: 'default-platform-settings',
    supportEmail: 'jalsahnetwork@gmail.com',
    whatsappNumbers: ['0115715672'],
    primaryColorHex: '#3B2FA0',
    accentColorHex: '#F5C94B',
    appName: 'Jalsah',
    defaultTrialDays: 7,
    maintenance: { enabled: false, messageAr: 'صيانة', messageEn: 'Maintenance', expectedEndAt: null },
    update: { latestVersionCode: 1, minVersionCode: 1, updateUrl: '', changelogAr: '', changelogEn: '' },
    usdtToSdgRate: null,
    usdtRateUpdatedAt: null,
    usdtRateSource: null,
    usdtRateMode: null,
    usdtMarginPercent: 0,
    updatedAt: new Date(),
    ...initial,
  };

  const p2022Error = Object.assign(
    new Error('The column `platform_settings.usdtToSdgRate` does not exist in the current database.'),
    { code: 'P2022' }
  );

  return {
    getState: () => state,
    platformSettings: {
      findFirst: async (args?: any) => {
        if (failUsdtCols && !args?.select) {
          throw p2022Error;
        }
        if (args?.select) {
          const picked: Record<string, any> = {};
          for (const k of Object.keys(args.select)) {
            if (args.select[k]) picked[k] = state[k];
          }
          return picked;
        }
        return { ...state };
      },
      update: async ({ data, select }: any) => {
        if (failUsdtCols && !select) {
          throw p2022Error;
        }
        state = { ...state, ...data, updatedAt: new Date() };
        if (select) {
          const picked: Record<string, any> = {};
          for (const k of Object.keys(select)) {
            if (select[k]) picked[k] = state[k];
          }
          return picked;
        }
        return { ...state };
      },
      create: async ({ data }: any) => {
        state = { ...state, ...data };
        return { ...state };
      },
    },
    user: {
      findUnique: async () => ({ tenantId: 'tenant-platform' }),
    },
    subscriptionPlan: {
      findMany: async (args?: any) => {
        if (failUsdtCols && !args?.select) {
          throw Object.assign(
            new Error('The column `subscription_plans.priceUsdt` does not exist'),
            { code: 'P2022' }
          );
        }
        return [
          {
            id: 'plan-1-month',
            name: 'باقة شهر واحد',
            durationDays: 30,
            price: 15000,
            currency: 'SDG',
            description: 'Legacy plan',
            maxRoutersLimit: 5,
            isActive: true,
            createdAt: new Date(),
            updatedAt: new Date(),
          },
        ];
      },
    },
    subscriptionRequest: {
      findFirst: async (args?: any) => {
        if (failUsdtCols && args?.select?.basePriceUsdt) {
          throw Object.assign(
            new Error('The column `subscription_requests.basePriceUsdt` does not exist'),
            { code: 'P2022' }
          );
        }
        return null;
      },
    },
  } as any;
}

describe('USDT Pricing & ExchangeRateService Unit Tests', () => {
  it('1. Parses actual SudaExch JSON fixture (buySummary.medianPrice) and rejects legacy buy.summary', () => {
    assert.ok(sampleFixture.buySummary);
    assert.ok(sampleFixture.sellSummary);
    assert.ok(Array.isArray(sampleFixture.offers));
    assert.strictEqual(extractBuyMedianPrice(sampleFixture), 2500);

    // Reject incorrect/non-actual nested path buy.summary
    assert.throws(
      () => extractBuyMedianPrice({ buy: { summary: { medianPrice: 2500 } } }),
      /Missing buySummary/
    );

    // Reject non-positive or out-of-bounds medianPrice
    assert.throws(
      () => extractBuyMedianPrice({ buySummary: { medianPrice: 0 } }),
      /out-of-bounds/
    );
    assert.throws(
      () => extractBuyMedianPrice({ buySummary: { medianPrice: -50 } }),
      /out-of-bounds/
    );
    assert.throws(
      () => extractBuyMedianPrice({ buySummary: { medianPrice: 10_000_000 } }),
      /out-of-bounds/
    );
  });

  it('2. Computes margin and rounds SDG amount cleanly to nearest 100 SDG', () => {
    assert.strictEqual(roundSdgToNearest100(5 * 2510), 12600); // 12550 -> 12600
    assert.strictEqual(roundSdgToNearest100(5 * 2505), 12500); // 12525 -> 12500
    assert.strictEqual(roundSdgToNearest100(8 * 2562.5), 20500); // 20500 -> 20500
    assert.strictEqual(roundSdgToNearest100(0), 0);
  });

  it('3. Applies margin formula: buySummary.medianPrice * (1 + usdtMarginPercent/100)', async () => {
    const mockPrisma = createInMemorySettingsPrisma({
      usdtRateMode: 'AUTO',
      usdtMarginPercent: 4,
    });
    const provider = new MockExchangeRateProvider(sampleFixture);
    const service = new ExchangeRateService({
      provider,
      prisma: mockPrisma,
      now: () => 1_700_000_000_000,
    });

    const result = await service.getCurrentRate();
    assert.strictEqual(result.rawMedianPrice, 2500);
    assert.strictEqual(result.marginPercent, 4);
    assert.strictEqual(result.rate, 2600); // 2500 * 1.04
    assert.strictEqual(result.stale, false);
    assert.strictEqual(result.source, 'SUDAEXCH');
    assert.strictEqual(mockPrisma.getState().usdtToSdgRate, 2600);
  });

  it('4. Rejects automatic rate update > 10% change, logs warning, and keeps previous rate as stale', async () => {
    let clock = 1_700_000_000_000;
    const warnings: any[] = [];
    const mockPrisma = createInMemorySettingsPrisma({
      usdtRateMode: 'AUTO',
      usdtMarginPercent: 0,
      usdtToSdgRate: 2500,
      usdtRateUpdatedAt: new Date(clock - 20 * 60 * 1000), // expired > 15m
      usdtRateSource: 'SUDAEXCH',
    });

    const provider = new MockExchangeRateProvider({
      ...sampleFixture,
      buySummary: { ...sampleFixture.buySummary, medianPrice: 2900 }, // +16% jump (>10%)
    });

    const service = new ExchangeRateService({
      provider,
      prisma: mockPrisma,
      now: () => clock,
      log: { warn: (...args: any[]) => warnings.push(args) },
    });

    const result = await service.getCurrentRate();
    assert.strictEqual(result.rate, 2500); // preserved previous rate
    assert.strictEqual(result.stale, true);
    assert.strictEqual(result.guardTriggered, true);
    assert.strictEqual(result.lastError, 'RATE_CHANGE_EXCEEDS_10_PERCENT');
    assert.strictEqual(mockPrisma.getState().usdtToSdgRate, 2500); // DB untouched
    assert.ok(warnings.length >= 1);
  });

  it('5. Caches for 15 minutes lazily and deduplicates concurrent refreshes via lock', async () => {
    let clock = 1_700_000_000_000;
    let fetchCount = 0;
    let currentQuote = sampleFixture;
    const mockPrisma = createInMemorySettingsPrisma({
      usdtRateMode: 'AUTO',
      usdtMarginPercent: 0,
    });

    const provider = new MockExchangeRateProvider(async () => {
      fetchCount += 1;
      await new Promise((r) => setTimeout(r, 25));
      return currentQuote;
    });

    const service = new ExchangeRateService({
      provider,
      prisma: mockPrisma,
      now: () => clock,
    });

    // Two concurrent calls trigger only 1 fetch
    const [r1, r2] = await Promise.all([service.getCurrentRate(), service.getCurrentRate()]);
    assert.strictEqual(fetchCount, 1);
    assert.strictEqual(r1.rate, 2500);
    assert.strictEqual(r2.rate, 2500);

    // Within 14 minutes -> cache hit (no fetch)
    clock += 14 * 60 * 1000;
    const r3 = await service.getCurrentRate();
    assert.strictEqual(fetchCount, 1);
    assert.strictEqual(r3.stale, false);

    // After 15 minutes -> lazy re-fetch triggers once
    clock += 2 * 60 * 1000;
    currentQuote = {
      ...sampleFixture,
      buySummary: { ...sampleFixture.buySummary, medianPrice: 2550 }, // +2% (within 10%)
    };
    const r4 = await service.getCurrentRate();
    assert.strictEqual(fetchCount, 2);
    assert.strictEqual(r4.rate, 2550);
    assert.strictEqual(r4.stale, false);
  });

  it('6. Returns last known rate with stale=true when API fails', async () => {
    let clock = 1_700_000_000_000;
    const mockPrisma = createInMemorySettingsPrisma({
      usdtRateMode: 'AUTO',
      usdtToSdgRate: 2520,
      usdtRateUpdatedAt: new Date(clock - 30 * 60 * 1000),
      usdtRateSource: 'SUDAEXCH',
    });

    const failingProvider = new MockExchangeRateProvider(async () => {
      throw new Error('upstream connection failed');
    });

    const service = new ExchangeRateService({
      provider: failingProvider,
      prisma: mockPrisma,
      now: () => clock,
    });

    const res = await service.getCurrentRate();
    assert.strictEqual(res.rate, 2520);
    assert.strictEqual(res.stale, true);
    assert.ok(res.lastError);
  });

  it('7. SudaExchHttpProvider sends expected POST body & x-api-key header without leaking secrets', async () => {
    let capturedUrl = '';
    let capturedInit: any = null;
    const fakeSecret = 'dummy-test-only-token-value-000';
    const fakeUrl = 'https://mock-exchange.local/api/p2p';

    const mockFetch: typeof fetch = async (input: any, init?: any) => {
      capturedUrl = String(input);
      capturedInit = init;
      return {
        ok: true,
        status: 200,
        json: async () => sampleFixture,
      } as any;
    };

    const provider = new SudaExchHttpProvider(
      { SUDAEXCH_API_KEY: fakeSecret, SUDAEXCH_API_URL: fakeUrl } as any,
      mockFetch
    );

    const quote = await provider.fetchP2PQuote();
    assert.strictEqual(quote.buySummary.medianPrice, 2500);
    assert.strictEqual(capturedUrl, fakeUrl);
    assert.strictEqual(capturedInit.method, 'POST');
    assert.strictEqual(capturedInit.headers['x-api-key'], fakeSecret);
    assert.deepStrictEqual(JSON.parse(capturedInit.body), {
      asset: 'USDT',
      fiat: 'SDG',
      tradeType: 'BOTH',
      bank: 'BankofKhartoum',
      rows: 10,
      page: 1,
    });

    // Ensure errors never leak the API key or URL
    const failingFetch: typeof fetch = async () => {
      throw new Error(`request to ${fakeUrl} with ${fakeSecret} failed`);
    };
    const failProvider = new SudaExchHttpProvider(
      { SUDAEXCH_API_KEY: fakeSecret, SUDAEXCH_API_URL: fakeUrl } as any,
      failingFetch
    );
    await assert.rejects(
      () => failProvider.fetchP2PQuote(),
      (err: Error) => !err.message.includes(fakeSecret) && !err.message.includes(fakeUrl)
    );
  });

  it('8. Gracefully falls back when new USDT columns are missing in DB (P2022)', async () => {
    clearMaintenanceCache();
    const prismaMissingCols = createInMemorySettingsPrisma({}, true);

    assert.strictEqual(isMissingColumnError({ code: 'P2022', message: 'column does not exist' }), true);
    assert.strictEqual(await hasUsdtRequestColumns(prismaMissingCols), false);

    // GetPublicSettingsUseCase still works and preserves maintenance/update
    const publicSettings = await new GetPublicSettingsUseCase(prismaMissingCols).execute();
    assert.strictEqual(publicSettings.appName, 'Jalsah');
    assert.strictEqual(publicSettings.maintenance.messageAr, 'صيانة');

    // maintenanceMiddleware still works
    const maint = await getMaintenanceConfig(prismaMissingCols);
    assert.strictEqual(maint.enabled, false);

    // UpdatePlatformSettingsUseCase still updates legacy settings cleanly
    const noopAuditLogger = { log: async () => {} };
    const updated = await new UpdatePlatformSettingsUseCase(
      prismaMissingCols,
      noopAuditLogger as any
    ).execute({
      adminUserId: 'admin-1',
      data: { appName: 'Jalsah Pro' },
    });
    assert.strictEqual(updated.appName, 'Jalsah Pro');

    // Subscription plans fallback omits priceUsdt without crashing
    const plans = await findManySubscriptionPlansSafe(prismaMissingCols);
    assert.strictEqual(plans.length, 1);
    assert.strictEqual(plans[0].price, 15000);

    // ExchangeRateService still operates via in-memory cache without crashing
    const service = new ExchangeRateService({
      provider: new MockExchangeRateProvider(sampleFixture),
      prisma: prismaMissingCols,
    });
    const rateRes = await service.getCurrentRate();
    assert.strictEqual(rateRes.rate, 2500);
    assert.strictEqual(rateRes.stale, false);
  });

  it('9. seedOptionalUsdtPlanPrices sets 5/8/12/15 idempotently without modifying SDG prices', async () => {
    const fakePlans: Record<string, { durationDays: number; price: number; priceUsdt: number | null }> = {
      'plan-1-month': { durationDays: 30, price: 15000, priceUsdt: null },
      'plan-3-months': { durationDays: 90, price: 40000, priceUsdt: null },
      'plan-6-months': { durationDays: 180, price: 75000, priceUsdt: null },
      'plan-1-year': { durationDays: 365, price: 140000, priceUsdt: null },
    };

    const mockSeedClient = {
      subscriptionPlan: {
        updateMany: async ({ where, data }: any) => {
          let count = 0;
          for (const [id, plan] of Object.entries(fakePlans)) {
            const matchesOr = where.OR.some(
              (cond: any) =>
                (cond.id && cond.id === id) ||
                (cond.durationDays && cond.durationDays === plan.durationDays)
            );
            if (matchesOr && plan.priceUsdt === null) {
              plan.priceUsdt = data.priceUsdt;
              count += 1;
            }
          }
          return { count };
        },
      },
    };

    const first = await seedOptionalUsdtPlanPrices(mockSeedClient);
    assert.strictEqual(first.updatedCount, 4);
    assert.strictEqual(fakePlans['plan-1-month']!.priceUsdt, 5);
    assert.strictEqual(fakePlans['plan-3-months']!.priceUsdt, 8);
    assert.strictEqual(fakePlans['plan-6-months']!.priceUsdt, 12);
    assert.strictEqual(fakePlans['plan-1-year']!.priceUsdt, 15);
    // SDG prices strictly untouched
    assert.strictEqual(fakePlans['plan-1-month']!.price, 15000);
    assert.strictEqual(fakePlans['plan-1-year']!.price, 140000);

    // Second execution is idempotent (0 updates)
    const second = await seedOptionalUsdtPlanPrices(mockSeedClient);
    assert.strictEqual(second.updatedCount, 0);
    assert.strictEqual(second.skippedCount, 4);
  });
});
