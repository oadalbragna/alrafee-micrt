// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/presentation/UsdtSubscriptionRoutes.test.ts
// Integration Tests (Local DB + MockExchangeRateProvider):
//   USDT Pricing, Conversion Rounding, Currency-Matched Payment Methods,
//   24h Snapshot Locking, Client Tamper Rejection, & Admin Exchange Controls
// ============================================================================

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { FastifyInstance } from 'fastify';
import jwt from 'jsonwebtoken';
import { buildApp } from '../../src/presentation/http/server.js';
import { prisma, pgPool } from '../../src/infrastructure/database/prisma.js';
import { getJwtSecret } from '../../src/infrastructure/config/env.js';
import {
  ExchangeRateService,
  MockExchangeRateProvider,
} from '../../src/infrastructure/services/ExchangeRateService.js';

const sampleFixturePath = path.resolve(
  process.cwd(),
  'tests/fixtures/sudaexch-p2p-sample.json'
);
const sampleFixture = JSON.parse(fs.readFileSync(sampleFixturePath, 'utf8'));

describe('USDT Subscription Pricing & Admin Exchange Rate Routes Integration Tests', () => {
  let app: FastifyInstance;
  let mockProvider: MockExchangeRateProvider;
  let exchangeRateService: ExchangeRateService;

  let tenantId: string;
  let superAdminUserId: string;
  let tenantAdminUserId: string;
  let superAdminToken: string;
  let tenantAdminToken: string;

  let legacySdgPlanId: string;
  let usdtPricedPlanId: string;
  let sdgMethodId: string;
  let usdtMethodId: string;

  const createdRequestIds: string[] = [];
  let originalSettings: any = null;

  before(async () => {
    const dbUrl = process.env['DATABASE_URL'] || '';
    if (!dbUrl.includes('localhost') && !dbUrl.includes('127.0.0.1')) {
      throw new Error('Safety guard: UsdtSubscriptionRoutes tests must run against local DB only.');
    }

    // Snapshot original platform_settings so tests restore cleanly in after()
    originalSettings = await prisma.platformSettings.findFirst();
    if (!originalSettings) {
      originalSettings = await prisma.platformSettings.create({
        data: {
          id: 'default-platform-settings',
          supportEmail: 'jalsahnetwork@gmail.com',
          whatsappNumbers: ['0115715672'],
          primaryColorHex: '#3B2FA0',
          accentColorHex: '#F5C94B',
          appName: 'Jalsah',
          defaultTrialDays: 7,
        },
      });
    }

    await (prisma.platformSettings as any).update({
      where: { id: originalSettings.id },
      data: {
        usdtToSdgRate: null,
        usdtRateUpdatedAt: null,
        usdtRateSource: null,
        usdtRateMode: 'AUTO',
        usdtMarginPercent: 0,
      },
    });

    mockProvider = new MockExchangeRateProvider(sampleFixture);
    exchangeRateService = new ExchangeRateService({
      provider: mockProvider,
      prisma,
    });

    app = await buildApp({ exchangeRateService });
    await app.ready();

    const suffix = Date.now();
    const tenant = await prisma.tenant.create({
      data: {
        name: `USDT Test Tenant ${suffix}`,
        slug: `usdt-test-${suffix}`,
        subscriptionStatus: 'TRIAL',
        approvalStatus: 'APPROVED',
        status: 'ACTIVE',
      },
    });
    tenantId = tenant.id;

    const superAdmin = await prisma.user.create({
      data: {
        tenantId,
        username: `super_usdt_${suffix}`,
        email: `super_usdt_${suffix}@platform.local`,
        passwordHash: 'dummyhash',
        fullName: 'Super Admin USDT Test',
        role: 'SUPER_ADMIN',
        status: 'ACTIVE',
      },
    });
    superAdminUserId = superAdmin.id;

    const tenantAdmin = await prisma.user.create({
      data: {
        tenantId,
        username: `tenant_usdt_${suffix}`,
        email: `tenant_usdt_${suffix}@tenant.local`,
        passwordHash: 'dummyhash',
        fullName: 'Tenant Admin USDT Test',
        role: 'TENANT_ADMIN',
        status: 'ACTIVE',
      },
    });
    tenantAdminUserId = tenantAdmin.id;

    const secret = getJwtSecret();
    superAdminToken = jwt.sign(
      { userId: superAdminUserId, tenantId, role: 'SUPER_ADMIN', username: superAdmin.username },
      secret,
      { expiresIn: '1h' }
    );
    tenantAdminToken = jwt.sign(
      { userId: tenantAdminUserId, tenantId, role: 'TENANT_ADMIN', username: tenantAdmin.username },
      secret,
      { expiresIn: '1h' }
    );
  });

  after(async () => {
    try {
      await prisma.subscriptionRequest.deleteMany({ where: { tenantId } });
      if (legacySdgPlanId) {
        await prisma.subscriptionPlan.deleteMany({ where: { id: legacySdgPlanId } });
      }
      if (usdtPricedPlanId) {
        await prisma.subscriptionPlan.deleteMany({ where: { id: usdtPricedPlanId } });
      }
      if (sdgMethodId) {
        await prisma.manualPaymentMethod.deleteMany({ where: { id: sdgMethodId } });
      }
      if (usdtMethodId) {
        await prisma.manualPaymentMethod.deleteMany({ where: { id: usdtMethodId } });
      }
      await prisma.user.deleteMany({ where: { tenantId } });
      await prisma.tenant.deleteMany({ where: { id: tenantId } });

      if (originalSettings) {
        await (prisma.platformSettings as any).update({
          where: { id: originalSettings.id },
          data: {
            usdtToSdgRate: originalSettings.usdtToSdgRate ?? null,
            usdtRateUpdatedAt: originalSettings.usdtRateUpdatedAt ?? null,
            usdtRateSource: originalSettings.usdtRateSource ?? null,
            usdtRateMode: originalSettings.usdtRateMode ?? null,
            usdtMarginPercent: originalSettings.usdtMarginPercent ?? null,
          },
        });
      }

      await app.close();
      await pgPool.end();
    } catch (_) {}
  });

  test('1. Admin creates legacy SDG plan without priceUsdt and client GET /plans preserves legacy shape', async () => {
    const createRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/subscription-plans',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        name: 'باقة تجريبية بالجنيه فقط',
        durationDays: 30,
        price: 15000,
        currency: 'SDG',
      },
    });
    assert.strictEqual(createRes.statusCode, 201);
    const createdBody = createRes.json();
    assert.strictEqual(createdBody.data.priceUsdt, null);
    legacySdgPlanId = createdBody.data.id;

    const clientPlansRes = await app.inject({
      method: 'GET',
      url: '/api/v1/subscription/plans',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
    });
    assert.strictEqual(clientPlansRes.statusCode, 200);
    const found = clientPlansRes.json().data.find((p: any) => p.id === legacySdgPlanId);
    assert.ok(found);
    assert.strictEqual(found.price, 15000);
    assert.strictEqual(found.currency, 'SDG');
    assert.strictEqual('priceUsdt' in found, false);
    assert.strictEqual('sdgAmount' in found, false);
    assert.strictEqual('rate' in found, false);
  });

  test('2. Admin validates & creates plan with priceUsdt and GET /plans returns converted sdgAmount rounded to 100', async () => {
    // Reject invalid negative priceUsdt
    const invalidRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/subscription-plans',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        name: 'باقة غير صالحة',
        durationDays: 30,
        price: 15000,
        priceUsdt: -5,
      },
    });
    assert.strictEqual(invalidRes.statusCode, 400);

    // Use rate producing non-100-multiple: 2510 * 5 = 12550 -> rounds to 12600
    mockProvider.setResponse({
      ...sampleFixture,
      buySummary: { ...sampleFixture.buySummary, medianPrice: 2510 },
    });

    const createRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/subscription-plans',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        name: 'باقة USDT شهرية تجريبية',
        durationDays: 30,
        price: 15000,
        priceUsdt: 5,
        currency: 'SDG',
      },
    });
    assert.strictEqual(createRes.statusCode, 201);
    usdtPricedPlanId = createRes.json().data.id;
    assert.strictEqual(createRes.json().data.priceUsdt, 5);

    const plansRes = await app.inject({
      method: 'GET',
      url: '/api/v1/subscription/plans',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
    });
    assert.strictEqual(plansRes.statusCode, 200);
    const data = plansRes.json().data;

    const usdtPlan = data.find((p: any) => p.id === usdtPricedPlanId);
    assert.ok(usdtPlan);
    assert.strictEqual(usdtPlan.priceUsdt, 5);
    assert.strictEqual(usdtPlan.rate, 2510);
    assert.strictEqual(usdtPlan.sdgAmount, 12600); // rounded nearest 100
    assert.strictEqual(usdtPlan.stale, false);
    assert.ok(usdtPlan.rateUpdatedAt);

    // Plan without priceUsdt still omits USDT fields
    const legacyPlan = data.find((p: any) => p.id === legacySdgPlanId);
    assert.strictEqual('priceUsdt' in legacyPlan, false);
    assert.strictEqual('sdgAmount' in legacyPlan, false);
  });

  test('3. Admin creates SDG and USDT (with walletNetwork TRC20) payment methods and enforces currency enum', async () => {
    const badCurrencyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/payment-methods',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        providerName: 'Bad Currency',
        accountName: 'Test',
        accountNumber: '12345',
        currency: 'EUR',
      },
    });
    assert.strictEqual(badCurrencyRes.statusCode, 400);

    const sdgRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/payment-methods',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        providerName: 'بنكك USDT Audit SDG',
        accountName: 'حساب المنصة بالجنيه',
        accountNumber: '99887766',
        currency: 'SDG',
      },
    });
    assert.strictEqual(sdgRes.statusCode, 201);
    sdgMethodId = sdgRes.json().data.id;

    const usdtRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/payment-methods',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        providerName: 'Binance Pay / USDT Wallet',
        accountName: 'Jalsah Treasury',
        accountNumber: 'TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE',
        walletNetwork: 'TRC20',
        instructions: 'يرجى التحويل عبر شبكة TRC20 فقط',
        currency: 'USDT',
      },
    });
    assert.strictEqual(usdtRes.statusCode, 201);
    const usdtBody = usdtRes.json().data;
    usdtMethodId = usdtBody.id;
    assert.strictEqual(usdtBody.currency, 'USDT');
    assert.strictEqual(usdtBody.walletNetwork, 'TRC20');
    assert.strictEqual(usdtBody.beneficiaryName, 'TRC20');
  });

  test('4. Rejects payment method currency mismatch and rejects client-supplied price/rate tampering', async () => {
    // Mismatch: paidCurrency SDG with USDT payment method
    const mismatch1 = await app.inject({
      method: 'POST',
      url: '/api/v1/subscription/request-activation',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
      payload: {
        planId: usdtPricedPlanId,
        paymentMethodId: usdtMethodId,
        paidCurrency: 'SDG',
        referenceNumber: `MISMATCH1-${Date.now()}`,
      },
    });
    assert.strictEqual(mismatch1.statusCode, 400);
    assert.strictEqual(mismatch1.json().errorCode, 'PAYMENT_CURRENCY_MISMATCH');

    // Mismatch: paidCurrency USDT with SDG payment method
    const mismatch2 = await app.inject({
      method: 'POST',
      url: '/api/v1/subscription/request-activation',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
      payload: {
        planId: usdtPricedPlanId,
        paymentMethodId: sdgMethodId,
        paidCurrency: 'USDT',
        referenceNumber: `MISMATCH2-${Date.now()}`,
      },
    });
    assert.strictEqual(mismatch2.statusCode, 400);
    assert.strictEqual(mismatch2.json().errorCode, 'PAYMENT_CURRENCY_MISMATCH');

    // Submit valid USDT request with malicious client-supplied price/amount/rate (must be ignored!)
    const usdtReqRes = await app.inject({
      method: 'POST',
      url: '/api/v1/subscription/request-activation',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
      payload: {
        planId: usdtPricedPlanId,
        paymentMethodId: usdtMethodId,
        paidCurrency: 'USDT',
        senderName: 'أحمد علي',
        referenceNumber: `USDT-TX-${Date.now()}`,
        price: 0.01,
        amount: 0.01,
        priceSnapshot: 0.01,
        exchangeRateSnapshot: 1,
      },
    });
    assert.strictEqual(usdtReqRes.statusCode, 201);
    const reqData = usdtReqRes.json().data;
    createdRequestIds.push(reqData.id);
    assert.strictEqual(reqData.price, 5); // server plan.priceUsdt, NOT 0.01
    assert.strictEqual(reqData.currency, 'USDT');
    assert.strictEqual(reqData.paidCurrency, 'USDT');
    assert.strictEqual(reqData.basePriceUsdt, 5);
    assert.strictEqual(reqData.exchangeRateSnapshot, 2510);
    assert.ok(reqData.snapshotExpiresAt);

    // Verify snapshot lock expires ~24h ahead
    const diffHours =
      (new Date(reqData.snapshotExpiresAt).getTime() - new Date(reqData.createdAt).getTime()) /
      (1000 * 60 * 60);
    assert.ok(diffHours > 23.9 && diffHours <= 24.1);

    // Cancel pending request so next test can submit SDG request
    const cancelRes = await app.inject({
      method: 'POST',
      url: `/api/v1/subscription/my-requests/${reqData.id}/cancel`,
      headers: { authorization: `Bearer ${tenantAdminToken}` },
    });
    assert.strictEqual(cancelRes.statusCode, 200);
  });

  test('5. Submits SDG request, freezes snapshot against subsequent rate changes, and approves cleanly', async () => {
    const sdgReqRes = await app.inject({
      method: 'POST',
      url: '/api/v1/subscription/request-activation',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
      payload: {
        planId: usdtPricedPlanId,
        paymentMethodId: sdgMethodId,
        paidCurrency: 'SDG',
        senderName: 'سارة محمد',
        referenceNumber: `SDG-TX-${Date.now()}`,
        price: 100, // client tamper attempt ignored
      },
    });
    assert.strictEqual(sdgReqRes.statusCode, 201);
    const reqData = sdgReqRes.json().data;
    createdRequestIds.push(reqData.id);

    assert.strictEqual(reqData.price, 12600);
    assert.strictEqual(reqData.currency, 'SDG');
    assert.strictEqual(reqData.paidCurrency, 'SDG');
    assert.strictEqual(reqData.basePriceUsdt, 5);
    assert.strictEqual(reqData.exchangeRateSnapshot, 2510);

    // Admin manually changes exchange rate (>10% jump) + margin
    const adminRateRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/exchange-rate',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        usdtRateMode: 'MANUAL',
        usdtToSdgRate: 3000,
        usdtMarginPercent: 5,
      },
    });
    assert.strictEqual(adminRateRes.statusCode, 200);
    assert.strictEqual(adminRateRes.json().data.mode, 'MANUAL');
    assert.strictEqual(adminRateRes.json().data.rate, 3000);

    // Existing PENDING request snapshot MUST remain frozen at 12600 SDG / 2510 rate!
    const myRequestsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/subscription/my-requests',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
    });
    assert.strictEqual(myRequestsRes.statusCode, 200);
    const savedReq = myRequestsRes.json().data.find((r: any) => r.id === reqData.id);
    assert.strictEqual(savedReq.price, 12600);
    assert.strictEqual(savedReq.exchangeRateSnapshot, 2510);

    // Approve request cleanly
    const approveRes = await app.inject({
      method: 'POST',
      url: `/api/v1/admin/subscription-requests/${reqData.id}/approve`,
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { reviewNotes: 'تأكيد التحويل بالجنيه باللقطة المجمدة' },
    });
    assert.strictEqual(approveRes.statusCode, 200);
    assert.strictEqual(approveRes.json().data.status, 'APPROVED');
  });

  test('6. Legacy PENDING request (null USDT snapshot fields) remains untouched & approvable, and admin stale fallback works', async () => {
    const legacyReq = await prisma.subscriptionRequest.create({
      data: {
        tenantId,
        userId: tenantAdminUserId,
        planId: legacySdgPlanId,
        status: 'PENDING',
        priceSnapshot: 15000,
        currencySnapshot: 'SDG',
        durationDaysSnapshot: 30,
        referenceNumber: `LEGACY-${Date.now()}`,
      },
    });

    const listRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/subscription-requests',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(listRes.statusCode, 200);
    const listed = listRes.json().data.find((r: any) => r.id === legacyReq.id);
    assert.ok(listed);
    assert.strictEqual(listed.plan.price, 15000);
    assert.strictEqual(listed.plan.currency, 'SDG');
    assert.strictEqual(listed.basePriceUsdt, null);
    assert.strictEqual(listed.snapshotExpired, false);

    const approveLegacy = await app.inject({
      method: 'POST',
      url: `/api/v1/admin/subscription-requests/${legacyReq.id}/approve`,
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(approveLegacy.statusCode, 200);
    assert.strictEqual(approveLegacy.json().data.status, 'APPROVED');

    // Non-admin rejected on admin exchange rate endpoint
    const forbiddenRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/exchange-rate',
      headers: { authorization: `Bearer ${tenantAdminToken}` },
    });
    assert.strictEqual(forbiddenRes.statusCode, 403);

    // Switch back to AUTO while provider fails -> stale=true with last known rate 3000
    mockProvider.setResponse(async () => {
      throw new Error('upstream timeout');
    });
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/exchange-rate',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { usdtRateMode: 'AUTO' },
    });

    const rateStatusRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/exchange-rate',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(rateStatusRes.statusCode, 200);
    const statusBody = rateStatusRes.json().data;
    assert.strictEqual(statusBody.mode, 'AUTO');
    assert.strictEqual(statusBody.rate, 3000);
    assert.strictEqual(statusBody.stale, true);
  });
});
