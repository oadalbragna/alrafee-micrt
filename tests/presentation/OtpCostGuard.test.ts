// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/presentation/OtpCostGuard.test.ts
// Tests: WhatsApp OTP Cost Guard (100% mocked — zero external calls)
//   - Defaults: waDailyCap=30, waMonthlyCap=300, whatsappKillSwitch=false
//   - Kill switch stops WhatsApp immediately (OTP_CHANNEL_UNAVAILABLE), Email untouched
//   - Daily cap & monthly cap enforcement (no silent fallback, Email stays available)
//   - Retry accounting (counts toward 2/10m user window, daily/monthly caps, otp_requests)
//   - GET /admin/otp/usage: today/month vs caps, byChannel, byPurpose, last 20 masked
//     recentSends, and 80% warning alert flags
//   - Graceful fail-closed behavior without new DB columns/tables (P2021/P2022)
// ============================================================================

import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../../src/presentation/http/server.js';
import { prisma } from '../../src/infrastructure/database/prisma.js';
import { hashPassword } from '../../src/infrastructure/security/password.js';
import { signToken } from '../../src/infrastructure/security/jwt.js';
import { OtpService } from '../../src/application/services/OtpService.js';
import {
  DEFAULT_OTP_POLICY,
  OtpConfigService,
} from '../../src/application/services/OtpConfigService.js';
import { OrchestratedOtpService } from '../../src/application/services/OrchestratedOtpService.js';
import {
  Msg91WidgetClient,
  MSG91_WIDGET_RETRY_CHANNELS,
  MSG91_WIDGET_RETRY_URL,
  MSG91_WIDGET_SEND_URL,
  type Msg91WidgetFetchLike,
} from '../../src/infrastructure/otp/Msg91WidgetClient.js';
import { OTP_CHANNELS, type IOtpProvider } from '../../src/application/interfaces/IOtpProvider.js';
import { OtpChannelUnavailableException } from '../../src/domain/exceptions/OtpExceptions.js';

describe('WhatsApp OTP Cost Guard (Daily/Monthly Caps, Kill Switch, Retry Accounting & Usage Alerts)', () => {
  let app: FastifyInstance;
  let tenantId = '';
  let userId = '';
  let superAdminToken = '';
  let userToken = '';
  let userEmail = '';
  const userPhone = '+249912340777';
  let originalSettings: any = null;
  let msg91Calls: Array<{ url: string; body: any }> = [];
  let reqSeq = 0;

  before(async () => {
    originalSettings = await (prisma.platformSettings as any).findFirst();

    const ts = Date.now();
    userEmail = `cost_user_${ts}@jalsah.test`;

    const tenant = await prisma.tenant.create({
      data: {
        name: `Cost Guard Net ${ts}`,
        slug: `cost-net-${ts}`,
        approvalStatus: 'APPROVED',
        subscriptionStatus: 'ACTIVE',
      },
    });
    tenantId = tenant.id;

    const passHash = await hashPassword('StrongPassword123!');
    const user = await prisma.user.create({
      data: {
        tenantId,
        username: `cost_user_${ts}`,
        email: userEmail,
        phone: userPhone,
        phoneE164: userPhone,
        phoneVerifiedAt: new Date(),
        passwordHash: passHash,
        fullName: 'Cost Guard User',
        role: 'TENANT_ADMIN',
        status: 'ACTIVE',
      },
    });
    userId = user.id;
    userToken = signToken({ userId: user.id, tenantId, role: 'TENANT_ADMIN' });

    const admin = await prisma.user.create({
      data: {
        tenantId,
        username: `cost_admin_${ts}`,
        email: `cost_admin_${ts}@jalsah.test`,
        passwordHash: passHash,
        fullName: 'Cost Guard Super Admin',
        role: 'SUPER_ADMIN',
        status: 'ACTIVE',
      },
    });
    superAdminToken = signToken({ userId: admin.id, tenantId, role: 'SUPER_ADMIN' });

    const mockEmailProvider: IOtpProvider = {
      channel: OTP_CHANNELS.EMAIL,
      send: async () => ({ ok: true, providerRef: `email-cost-${Date.now()}` }),
    };

    const mockFetch: Msg91WidgetFetchLike = async (url, init) => {
      msg91Calls.push({ url, body: init.body ? JSON.parse(init.body) : undefined });
      if (url === MSG91_WIDGET_SEND_URL || url === MSG91_WIDGET_RETRY_URL) {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', message: `cost_req_${++reqSeq}` }),
        };
      }
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ type: 'success' }),
      };
    };

    app = await buildApp({
      otpService: new OtpService(prisma, { emailProvider: mockEmailProvider }),
      msg91WidgetClient: new Msg91WidgetClient({ fetchFn: mockFetch }),
    });
    await app.ready();

    // Configure dummy encrypted MSG91 credentials & USER_CHOICE mode
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/msg91-config',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        authKey: 'DUMMY_COST_AUTHKEY_1111',
        widgetId: 'DUMMY_COST_WIDGET_2222',
        tokenAuth: 'DUMMY_COST_TOKEN_3333',
      },
    });
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'USER_CHOICE' },
    });
  });

  afterEach(async () => {
    msg91Calls = [];
    try {
      await (prisma as any).otpRequest.deleteMany({
        where: { OR: [{ userId }, { phoneE164: userPhone }] },
      });
      await (prisma as any).otpWhatsappState.deleteMany({
        where: { phoneE164: userPhone },
      });
      await prisma.otpEvent.deleteMany({
        where: { OR: [{ userId }, { ip: '127.0.0.1' }] },
      });
      await prisma.otpDailyQuota.deleteMany({
        where: { channel: 'WHATSAPP' },
      });
      await prisma.phoneVerificationOtp.deleteMany({ where: { userId } });
      await prisma.passwordResetOtp.deleteMany({ where: { userId } });
      await (prisma.platformSettings as any).update({
        where: { id: originalSettings.id },
        data: { otpPolicy: null },
      });
    } catch (_) {}
  });

  after(async () => {
    try {
      if (originalSettings) {
        await (prisma.platformSettings as any).update({
          where: { id: originalSettings.id },
          data: {
            otpChannelMode: originalSettings.otpChannelMode ?? null,
            msg91AuthKeyEnc: originalSettings.msg91AuthKeyEnc ?? null,
            msg91WidgetId: originalSettings.msg91WidgetId ?? null,
            msg91TokenAuthEnc: originalSettings.msg91TokenAuthEnc ?? null,
            msg91ConfigUpdatedAt: originalSettings.msg91ConfigUpdatedAt ?? null,
            msg91ConfigUpdatedBy: originalSettings.msg91ConfigUpdatedBy ?? null,
            otpPolicy: originalSettings.otpPolicy ?? null,
          },
        });
      }
      if (tenantId) {
        await prisma.tenant.delete({ where: { id: tenantId } });
      }
    } catch (_) {}
    await app.close();
  });

  it('1. exposes safe defaults (waDailyCap=30, waMonthlyCap=300, whatsappKillSwitch=false)', async () => {
    assert.strictEqual(DEFAULT_OTP_POLICY.waDailyCap, 30);
    assert.strictEqual(DEFAULT_OTP_POLICY.waMonthlyCap, 300);
    assert.strictEqual(DEFAULT_OTP_POLICY.whatsappKillSwitch, false);

    const res = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(res.statusCode, 200);
    const policy = JSON.parse(res.body).data.policy;
    assert.strictEqual(policy.waDailyCap, 30);
    assert.strictEqual(policy.waMonthlyCap, 300);
    assert.strictEqual(policy.whatsappKillSwitch, false);
  });

  it('2. whatsappKillSwitch=true stops WhatsApp immediately (OTP_CHANNEL_UNAVAILABLE) while Email stays available', async () => {
    const patchRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { whatsappKillSwitch: true },
    });
    assert.strictEqual(patchRes.statusCode, 200);
    assert.strictEqual(JSON.parse(patchRes.body).data.whatsappKillSwitch, true);

    // Public settings immediately reflects whatsappEnabled=false
    const pubRes = await app.inject({ method: 'GET', url: '/api/v1/settings/public' });
    const pubData = JSON.parse(pubRes.body).data;
    assert.strictEqual(pubData.whatsappEnabled, false);
    assert.deepStrictEqual(pubData.availableChannels, ['EMAIL']);

    // WhatsApp request blocked immediately without calling MSG91
    const waRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: userPhone },
    });
    assert.strictEqual(waRes.statusCode, 503);
    assert.strictEqual(JSON.parse(waRes.body).errorCode, 'OTP_CHANNEL_UNAVAILABLE');
    assert.strictEqual(msg91Calls.length, 0);

    // Email remains 100% unaffected and succeeds
    const emailRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'EMAIL', phone: userPhone },
    });
    assert.strictEqual(emailRes.statusCode, 200);
    assert.strictEqual(JSON.parse(emailRes.body).data.channel, 'EMAIL');
  });

  it('3. counts initial send + retries (including alternate retryChannel) against user 2/10m window, otp_requests, daily cap, and monthly cap', async () => {
    // Set daily cap = 5, monthly cap = 5 to track exact increments
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { waDailyCap: 5, waMonthlyCap: 5 },
    });

    // Send #1 (initial)
    const s1 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: userPhone },
    });
    assert.strictEqual(s1.statusCode, 200);
    const req1Id = JSON.parse(s1.body).data.requestId;

    // Backdate > 60s to pass cooldown, then RETRY via alternate retryChannel (SMS=11)
    await (prisma as any).otpRequest.updateMany({
      where: { phoneE164: userPhone },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });

    const s2 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: {
        purpose: 'PHONE_VERIFY',
        channel: 'WHATSAPP',
        phone: userPhone,
        retryRequestId: req1Id,
        retryChannel: MSG91_WIDGET_RETRY_CHANNELS.SMS,
      },
    });
    assert.strictEqual(s2.statusCode, 200);
    assert.strictEqual(msg91Calls.length, 2);
    assert.strictEqual(msg91Calls[1]!.url, MSG91_WIDGET_RETRY_URL);
    assert.strictEqual(msg91Calls[1]!.body.retryChannel, 11);

    // Both initial send AND retry must be recorded in otp_requests AND quota (= 2)
    const reqCount = await (prisma as any).otpRequest.count({ where: { phoneE164: userPhone } });
    assert.strictEqual(reqCount, 2);

    const usageAfter2 = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/otp/usage',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    const u2 = JSON.parse(usageAfter2.body).data;
    assert.strictEqual(u2.today.whatsapp, 2);
    assert.strictEqual(u2.month.whatsapp, 2);

    // 3rd attempt within 10m window MUST be blocked (retry counted toward 2/10m!)
    await (prisma as any).otpRequest.updateMany({
      where: { phoneE164: userPhone },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });
    const s3 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: userPhone },
    });
    assert.strictEqual(s3.statusCode, 429);
    assert.strictEqual(JSON.parse(s3.body).errorCode, 'OTP_WHATSAPP_BLOCKED');
    assert.strictEqual(msg91Calls.length, 2); // NO uncounted send happened!
  });

  it('4. enforces monthly cap across multiple days, triggers 80% warning alerts, and returns byChannel/byPurpose/recentSends (masked, <=20) on GET /admin/otp/usage', async () => {
    const now = new Date();
    const todayStr = now.toISOString().slice(0, 10);
    const monthPrefix = todayStr.slice(0, 7);
    const earlierDay = todayStr.endsWith('-01') ? `${monthPrefix}-02` : `${monthPrefix}-01`;

    // Seed earlier day usage = 8 in current month, set waDailyCap=10, waMonthlyCap=10
    await prisma.otpDailyQuota.upsert({
      where: { day_channel: { day: earlierDay, channel: 'WHATSAPP' } },
      create: { day: earlierDay, channel: 'WHATSAPP', count: 8 },
      update: { count: 8 },
    });
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { waDailyCap: 10, waMonthlyCap: 10 },
    });

    // Usage is 8/10 (80%) monthly -> alerts.monthlyWarning80=true, dailyWarning80=false
    const u80Res = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/otp/usage',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(u80Res.statusCode, 200);
    const u80 = JSON.parse(u80Res.body).data;
    assert.strictEqual(u80.alerts.thresholdPercent, 80);
    assert.strictEqual(u80.alerts.monthlyWarning80, true);
    assert.strictEqual(u80.alerts.dailyWarning80, false);
    assert.strictEqual(u80.alerts.anyWarning80, true);
    assert.strictEqual(u80.waRemainingMonth, 2);

    // Send 2 WhatsApp messages today -> monthly hits 10/10 (daily is only 2/10!)
    const m1 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: userPhone },
    });
    assert.strictEqual(m1.statusCode, 200);

    await (prisma as any).otpRequest.updateMany({
      where: { phoneE164: userPhone },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });
    const m2 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      payload: { purpose: 'PASSWORD_RESET', channel: 'WHATSAPP', email: userEmail },
    });
    assert.strictEqual(m2.statusCode, 200);

    // Reset user send window so ONLY monthly cap (10/10) stops next request
    await (prisma as any).otpWhatsappState.updateMany({
      where: { phoneE164: userPhone },
      data: { sendsInWindow: 0 },
    });
    await (prisma as any).otpRequest.updateMany({
      where: { phoneE164: userPhone },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });

    const overMonthly = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: userPhone },
    });
    assert.strictEqual(overMonthly.statusCode, 503);
    const overBody = JSON.parse(overMonthly.body);
    assert.strictEqual(overBody.errorCode, 'OTP_CHANNEL_UNAVAILABLE');
    assert.strictEqual(overBody.suggestedChannel, 'EMAIL');

    // Email STILL works even when monthly WhatsApp cap is reached!
    const emailOk = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'EMAIL', phone: userPhone },
    });
    assert.strictEqual(emailOk.statusCode, 200);

    // Inspect rich usage payload (byChannel, byPurpose, recentSends masked <= 20, alerts)
    const uFinalRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/otp/usage',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(uFinalRes.statusCode, 200);
    assert.ok(!uFinalRes.body.includes(userPhone)); // NEVER unmasked phone!

    const uFinal = JSON.parse(uFinalRes.body).data;
    assert.strictEqual(uFinal.today.whatsapp, 2);
    assert.strictEqual(uFinal.month.whatsapp, 10);
    assert.strictEqual(uFinal.alerts.monthlyReached, true);
    assert.strictEqual(uFinal.byChannel.today.WHATSAPP, 2);
    assert.ok(uFinal.byChannel.today.EMAIL >= u80.byChannel.today.EMAIL + 1);
    assert.ok(uFinal.byPurpose.today.PHONE_VERIFY >= 2);
    assert.ok(uFinal.byPurpose.today.PASSWORD_RESET >= 1);
    assert.ok(Array.isArray(uFinal.recentSends));
    assert.ok(uFinal.recentSends.length > 0 && uFinal.recentSends.length <= 20);
    for (const item of uFinal.recentSends) {
      assert.ok(!String(item.maskedDestination).includes('912340'));
      assert.ok(item.purpose);
      assert.ok(item.outcome);
    }
  });

  it('5. degrades fail-closed (WhatsApp disabled) and usage stats stay safe when DB columns/tables are absent', async () => {
    const missingErr = Object.assign(new Error('column/table does not exist'), { code: 'P2022' });
    const fakePrisma: any = {
      platformSettings: {
        findFirst: async (args?: any) => {
          if (!args?.select) throw missingErr;
          return {
            id: 'legacy',
            supportEmail: 'support@jalsah.test',
            whatsappNumbers: ['0115715672'],
            primaryColorHex: '#3B2FA0',
            accentColorHex: '#F5C94B',
            appName: 'Jalsah',
            defaultTrialDays: 7,
            updatedAt: new Date(),
          };
        },
      },
      otpDailyQuota: { findMany: async () => { throw missingErr; } },
      otpEvent: { findMany: async () => { throw missingErr; } },
    };

    const cfgSvc = new OtpConfigService(fakePrisma);
    const status = await cfgSvc.getEffectiveChannelStatus();
    assert.strictEqual(status.whatsappEnabled, false);
    assert.deepStrictEqual(status.availableChannels, ['EMAIL']);

    const orchSvc = new OrchestratedOtpService(fakePrisma, { configService: cfgSvc });
    await assert.rejects(
      () =>
        orchSvc.requestOtp({
          purpose: 'PHONE_VERIFY',
          channel: 'WHATSAPP',
          userId: 'u1',
          phoneE164: userPhone,
          ip: '127.0.0.1',
        }),
      (err: any) => err instanceof OtpChannelUnavailableException
    );

    const safeUsage = await orchSvc.getUsageStats();
    assert.strictEqual(safeUsage.waDailyCap, 30);
    assert.strictEqual(safeUsage.waMonthlyCap, 300);
    assert.strictEqual(safeUsage.today.whatsapp, 0);
    assert.deepStrictEqual(safeUsage.recentSends, []);
  });
});
