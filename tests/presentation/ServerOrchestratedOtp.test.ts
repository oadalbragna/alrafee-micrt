// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/presentation/ServerOrchestratedOtp.test.ts
// Integration Tests (100% mocked MSG91 & Email — zero external calls):
//   - Encrypted MSG91 DB config (AES-256-GCM), write-only API, AuditLog hygiene
//   - POST /admin/otp/msg91-test (getWidgetProcess ONLY — zero OTP send)
//   - GET /settings/public exposes zero secrets (no widgetId/tokenAuth/authKey)
//   - All 3 purposes x 2 channels (LOGIN_DEVICE, PHONE_VERIFY, PASSWORD_RESET)
//   - F-01..F-07 closures (fail-closed missing/mismatched ID, replay CONSUMED,
//     purpose/user binding, phoneVerifiedAt required, EMAIL rejects WA,
//     removed /otp/verify-widget-token & widgetAccessToken, masked destinations)
//   - WhatsApp policy: window limit -> block + strike, expired -> strike,
//     3 strikes -> lock, lockBoth toggle, admin locks list & unlock, daily cap
//     (no silent fallback), 5 wrong attempts -> OTP_LOCKED
//   - Graceful degradation without new DB columns/tables (WhatsApp fail-closed)
// ============================================================================

import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../../src/presentation/http/server.js';
import { prisma } from '../../src/infrastructure/database/prisma.js';
import { hashPassword } from '../../src/infrastructure/security/password.js';
import { signToken } from '../../src/infrastructure/security/jwt.js';
import { OtpService } from '../../src/application/services/OtpService.js';
import { OtpConfigService } from '../../src/application/services/OtpConfigService.js';
import { OrchestratedOtpService } from '../../src/application/services/OrchestratedOtpService.js';
import {
  Msg91WidgetClient,
  MSG91_WIDGET_PROCESS_URL,
  MSG91_WIDGET_SEND_URL,
  MSG91_WIDGET_VERIFY_OTP_URL,
  MSG91_WIDGET_VERIFY_TOKEN_URL,
  type Msg91WidgetFetchLike,
} from '../../src/infrastructure/otp/Msg91WidgetClient.js';
import { OTP_CHANNELS, type IOtpProvider } from '../../src/application/interfaces/IOtpProvider.js';
import { OtpChannelUnavailableException } from '../../src/domain/exceptions/OtpExceptions.js';

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.sig`;
}

describe('Server-Orchestrated OTP, WhatsApp Policy & Super Admin Controls', () => {
  let app: FastifyInstance;
  let tenantId = '';
  let userId = '';
  let otherUserId = '';
  let superAdminId = '';
  let userToken = '';
  let otherUserToken = '';
  let superAdminToken = '';
  let userEmail = '';
  let otherUserEmail = '';
  const initialPassword = 'StrongPassword123!';
  const userPhone = '+249912340111';
  const otherPhone = '+249912340222';

  let originalSettings: any = null;
  let lastEmailCode = '';
  let msg91Calls: string[] = [];
  let mockVerifyMode: 'MATCH' | 'BAD_CODE' | 'MISSING_ID' | 'MISMATCH_ID' = 'MATCH';
  let mockSendShouldFail = false;
  let mockProcessShouldFail = false;
  let reqSeq = 0;
  const reqIdToPhone = new Map<string, string>();

  const savedEnv = {
    MSG91_AUTH_KEY: process.env.MSG91_AUTH_KEY,
    MSG91_WIDGET_ID: process.env.MSG91_WIDGET_ID,
    MSG91_WIDGET_TOKEN_AUTH: process.env.MSG91_WIDGET_TOKEN_AUTH,
    OTP_SMS_ENABLED: process.env.OTP_SMS_ENABLED,
  };

  before(async () => {
    delete process.env.MSG91_AUTH_KEY;
    delete process.env.MSG91_WIDGET_ID;
    delete process.env.MSG91_WIDGET_TOKEN_AUTH;
    delete process.env.OTP_SMS_ENABLED;

    originalSettings = await (prisma.platformSettings as any).findFirst();

    const ts = Date.now();
    userEmail = `orch_user_${ts}@jalsah.test`;
    otherUserEmail = `orch_other_${ts}@jalsah.test`;

    const tenant = await prisma.tenant.create({
      data: {
        name: `Orch Test Net ${ts}`,
        slug: `orch-net-${ts}`,
        approvalStatus: 'APPROVED',
        subscriptionStatus: 'ACTIVE',
      },
    });
    tenantId = tenant.id;

    const passHash = await hashPassword(initialPassword);
    const user = await prisma.user.create({
      data: {
        tenantId,
        username: `orch_user_${ts}`,
        email: userEmail,
        phone: userPhone,
        phoneE164: userPhone,
        phoneVerifiedAt: null, // starts unverified to test F-03!
        passwordHash: passHash,
        fullName: 'Orchestrated User',
        role: 'TENANT_ADMIN',
        status: 'ACTIVE',
      },
    });
    userId = user.id;
    userToken = signToken({ userId: user.id, tenantId, role: 'TENANT_ADMIN' });

    const otherUser = await prisma.user.create({
      data: {
        tenantId,
        username: `orch_other_${ts}`,
        email: otherUserEmail,
        phone: otherPhone,
        phoneE164: otherPhone,
        phoneVerifiedAt: new Date(),
        passwordHash: passHash,
        fullName: 'Other User',
        role: 'OPERATOR',
        status: 'ACTIVE',
      },
    });
    otherUserId = otherUser.id;
    otherUserToken = signToken({ userId: otherUser.id, tenantId, role: 'OPERATOR' });

    const admin = await prisma.user.create({
      data: {
        tenantId,
        username: `orch_admin_${ts}`,
        email: `orch_admin_${ts}@jalsah.test`,
        passwordHash: passHash,
        fullName: 'Orchestrated Super Admin',
        role: 'SUPER_ADMIN',
        status: 'ACTIVE',
      },
    });
    superAdminId = admin.id;
    superAdminToken = signToken({ userId: admin.id, tenantId, role: 'SUPER_ADMIN' });

    const mockEmailProvider: IOtpProvider = {
      channel: OTP_CHANNELS.EMAIL,
      send: async (_purpose, _to, code) => {
        lastEmailCode = code;
        return { ok: true, providerRef: `email-ref-${Date.now()}` };
      },
    };

    const mockFetch: Msg91WidgetFetchLike = async (url, init) => {
      msg91Calls.push(url);
      if (url.startsWith(MSG91_WIDGET_PROCESS_URL)) {
        if (mockProcessShouldFail) {
          return {
            status: 401,
            ok: false,
            text: async () => JSON.stringify({ type: 'error', code: '401', message: 'Invalid token' }),
          };
        }
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', data: { processes: ['whatsapp'] } }),
        };
      }

      if (url === MSG91_WIDGET_SEND_URL) {
        if (mockSendShouldFail) {
          return {
            status: 500,
            ok: false,
            text: async () => JSON.stringify({ type: 'error', message: 'Provider down' }),
          };
        }
        const body = JSON.parse(init.body!);
        const reqId = `msg91_req_${++reqSeq}`;
        reqIdToPhone.set(reqId, body.identifier);
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', message: reqId }),
        };
      }

      if (url === MSG91_WIDGET_VERIFY_OTP_URL) {
        const body = JSON.parse(init.body!);
        if (mockVerifyMode === 'BAD_CODE' || body.otp !== '654321') {
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ type: 'error', message: 'Invalid OTP' }),
          };
        }
        const phoneDigits = reqIdToPhone.get(body.reqId) ?? '249912340111';
        const jwt =
          mockVerifyMode === 'MISSING_ID'
            ? makeFakeJwt({ ok: true })
            : mockVerifyMode === 'MISMATCH_ID'
              ? makeFakeJwt({ identifier: '249999999888' })
              : makeFakeJwt({ identifier: phoneDigits });
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', message: jwt }),
        };
      }

      if (url === MSG91_WIDGET_VERIFY_TOKEN_URL) {
        const body = JSON.parse(init.body!);
        if (mockVerifyMode === 'MISSING_ID') {
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ type: 'success', message: 'Token verified' }),
          };
        }
        if (mockVerifyMode === 'MISMATCH_ID') {
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ type: 'success', message: '249999999888' }),
          };
        }
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', message: 'Verified', token: body['access-token'] }),
        };
      }

      throw new Error(`Unexpected mocked URL: ${url}`);
    };

    const otpService = new OtpService(prisma, { emailProvider: mockEmailProvider });
    const widgetClient = new Msg91WidgetClient({ fetchFn: mockFetch });

    app = await buildApp({
      otpService,
      msg91WidgetClient: widgetClient,
    });
    await app.ready();
  });

  afterEach(async () => {
    msg91Calls = [];
    mockVerifyMode = 'MATCH';
    mockSendShouldFail = false;
    mockProcessShouldFail = false;
    try {
      await (prisma as any).otpRequest.deleteMany({
        where: { OR: [{ userId }, { userId: otherUserId }, { phoneE164: { in: [userPhone, otherPhone] } }] },
      });
      await (prisma as any).otpWhatsappState.deleteMany({
        where: { phoneE164: { in: [userPhone, otherPhone] } },
      });
      await prisma.otpEvent.deleteMany({
        where: { OR: [{ userId }, { userId: otherUserId }, { ip: '127.0.0.1' }] },
      });
      await prisma.otpDailyQuota.deleteMany({
        where: { channel: 'WHATSAPP' },
      });
      await prisma.loginOtp.deleteMany({ where: { userId: { in: [userId, otherUserId] } } });
      await prisma.passwordResetOtp.deleteMany({ where: { userId: { in: [userId, otherUserId] } } });
      await prisma.phoneVerificationOtp.deleteMany({ where: { userId: { in: [userId, otherUserId] } } });
    } catch (_) {}
  });

  after(async () => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete (process.env as any)[k];
      else (process.env as any)[k] = v;
    }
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

  it('1. Super Admin stores encrypted MSG91 config (AES-256-GCM), tests getWidgetProcess only, and never leaks secrets in API/AuditLog/public settings', async () => {
    const dummyAuthKey = 'DUMMY_AUTHKEY_ENC_TEST_8899';
    const dummyWidgetId = 'DUMMY_WIDGET_ENC_TEST_7766';
    const dummyTokenAuth = 'DUMMY_TOKENAUTH_ENC_TEST_5544';

    // Regular user forbidden
    const forbidden = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/msg91-config',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { authKey: dummyAuthKey },
    });
    assert.strictEqual(forbidden.statusCode, 403);

    // Partial config -> configured must stay false (F-06!)
    const partialRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/msg91-config',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { widgetId: dummyWidgetId, tokenAuth: dummyTokenAuth, authKey: '' },
    });
    assert.strictEqual(partialRes.statusCode, 200);
    assert.strictEqual(JSON.parse(partialRes.body).data.configured, false);

    // Save all 3 values
    const saveRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/msg91-config',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: {
        authKey: dummyAuthKey,
        widgetId: dummyWidgetId,
        tokenAuth: dummyTokenAuth,
      },
    });
    assert.strictEqual(saveRes.statusCode, 200);
    assert.ok(!saveRes.body.includes(dummyAuthKey));
    assert.ok(!saveRes.body.includes(dummyWidgetId));
    assert.ok(!saveRes.body.includes(dummyTokenAuth));

    const saveBody = JSON.parse(saveRes.body);
    assert.strictEqual(saveBody.data.configured, true);
    assert.strictEqual(saveBody.data.authKeyLast4, '****8899');
    assert.strictEqual(saveBody.data.widgetIdLast4, '****7766');
    assert.strictEqual(saveBody.data.tokenAuthLast4, '****5544');
    assert.ok(saveBody.data.updatedAt);

    // Verify encrypted at rest in DB (v1:<iv>:<tag>:<cipher>, no plaintext)
    const dbRow = await (prisma.platformSettings as any).findFirst();
    assert.ok(dbRow.msg91AuthKeyEnc.startsWith('v1:'));
    assert.ok(dbRow.msg91TokenAuthEnc.startsWith('v1:'));
    assert.ok(!dbRow.msg91AuthKeyEnc.includes(dummyAuthKey));
    assert.ok(!dbRow.msg91TokenAuthEnc.includes(dummyTokenAuth));

    // Verify AuditLog has ZERO secret values
    const auditLogs = await prisma.auditLog.findMany({
      where: { userId: superAdminId },
      orderBy: { createdAt: 'desc' },
      take: 5,
    });
    const auditDump = JSON.stringify(auditLogs);
    assert.ok(!auditDump.includes(dummyAuthKey));
    assert.ok(!auditDump.includes(dummyTokenAuth));

    // POST /admin/otp/msg91-test calls ONLY getWidgetProcess (never sendOtp!)
    const testRes = await app.inject({
      method: 'POST',
      url: '/api/v1/admin/otp/msg91-test',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(testRes.statusCode, 200);
    assert.strictEqual(JSON.parse(testRes.body).data.ok, true);
    assert.strictEqual(msg91Calls.length, 1);
    assert.ok(msg91Calls[0]!.startsWith(MSG91_WIDGET_PROCESS_URL));

    // Set mode to USER_CHOICE and check /settings/public has ZERO widgetId/tokenAuth/secrets
    const modeRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'USER_CHOICE' },
    });
    assert.strictEqual(modeRes.statusCode, 200);

    const pubRes = await app.inject({ method: 'GET', url: '/api/v1/settings/public' });
    assert.strictEqual(pubRes.statusCode, 200);
    assert.ok(!pubRes.body.includes(dummyAuthKey));
    assert.ok(!pubRes.body.includes(dummyWidgetId));
    assert.ok(!pubRes.body.includes(dummyTokenAuth));
    assert.ok(!pubRes.body.includes('widgetId'));
    assert.ok(!pubRes.body.includes('tokenAuth'));

    const pubData = JSON.parse(pubRes.body).data;
    assert.strictEqual(pubData.otpChannelMode, 'USER_CHOICE');
    assert.deepStrictEqual(pubData.availableChannels, ['EMAIL', 'WHATSAPP']);
    assert.strictEqual(pubData.whatsappEnabled, true);
  });

  it('2. closes F-04 & removes client widgetAccessToken paths (/otp/verify-widget-token -> 404, mode=EMAIL rejects WHATSAPP)', async () => {
    // Removed endpoint must return 404
    const removedRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify-widget-token',
      payload: { accessToken: 'anything.jwt.token' },
    });
    assert.strictEqual(removedRes.statusCode, 404);

    // Client widgetAccessToken is no longer accepted on legacy routes
    const badVerify = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/verify',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { widgetAccessToken: 'fake.jwt.token', phone: userPhone },
    });
    assert.strictEqual(badVerify.statusCode, 400);

    // Set mode = EMAIL -> WHATSAPP requests must fail with 503 OTP_CHANNEL_UNAVAILABLE
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'EMAIL' },
    });

    const waReq = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: userPhone },
    });
    assert.strictEqual(waReq.statusCode, 503);
    assert.strictEqual(JSON.parse(waReq.body).errorCode, 'OTP_CHANNEL_UNAVAILABLE');
    assert.strictEqual(msg91Calls.length, 0);
  });

  it('3. completes all 3 purposes (PHONE_VERIFY, LOGIN_DEVICE, PASSWORD_RESET) across WHATSAPP & EMAIL with F-01/F-02/F-03/F-07 enforced', async () => {
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'USER_CHOICE' },
    });

    // F-03: PASSWORD_RESET on WHATSAPP BEFORE phoneVerifiedAt MUST fail with OTP_CHANNEL_UNAVAILABLE
    const resetUnverified = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      payload: { purpose: 'PASSWORD_RESET', channel: 'WHATSAPP', email: userEmail },
    });
    assert.strictEqual(resetUnverified.statusCode, 503);
    assert.strictEqual(JSON.parse(resetUnverified.body).errorCode, 'OTP_CHANNEL_UNAVAILABLE');

    // A) PHONE_VERIFY via WHATSAPP -> marks phoneVerifiedAt
    const pvReq = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: '0912340111' },
    });
    assert.strictEqual(pvReq.statusCode, 200);
    const pvData = JSON.parse(pvReq.body).data;
    assert.ok(pvData.requestId);
    assert.strictEqual(pvData.channel, 'WHATSAPP');
    assert.strictEqual(pvData.retryAfterSeconds, 60);
    assert.strictEqual(pvData.expiresIn, 300);
    assert.ok(!pvData.maskedDestination.includes('912340'));

    // F-02: Other user cannot verify this requestId
    const crossUser = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { requestId: pvData.requestId, code: '654321' },
    });
    assert.strictEqual(crossUser.statusCode, 400);

    // F-02: Cannot use PHONE_VERIFY requestId for PASSWORD_RESET
    const crossPurpose = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      payload: {
        requestId: pvData.requestId,
        code: '654321',
        purpose: 'PASSWORD_RESET',
        newPassword: 'HackedPassword123!',
      },
    });
    assert.strictEqual(crossPurpose.statusCode, 400);

    // F-01: Missing identifier in verifyAccessToken -> fail-closed
    mockVerifyMode = 'MISSING_ID';
    const failMissingId = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { requestId: pvData.requestId, code: '654321' },
    });
    assert.strictEqual(failMissingId.statusCode, 400);

    // F-01: Mismatched phone identifier -> fail-closed
    mockVerifyMode = 'MISMATCH_ID';
    const failMismatchId = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { requestId: pvData.requestId, code: '654321' },
    });
    assert.strictEqual(failMismatchId.statusCode, 400);

    // Matching identifier -> succeeds & marks CONSUMED + phoneVerifiedAt
    mockVerifyMode = 'MATCH';
    const pvVerify = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { requestId: pvData.requestId, code: '654321' },
    });
    assert.strictEqual(pvVerify.statusCode, 200);
    assert.ok(JSON.parse(pvVerify.body).data.phoneVerifiedAt);

    // F-02: Replaying the exact same requestId MUST fail (CONSUMED)
    const replayRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      headers: { authorization: `Bearer ${userToken}` },
      payload: { requestId: pvData.requestId, code: '654321' },
    });
    assert.strictEqual(replayRes.statusCode, 400);

    // B) LOGIN_DEVICE via WHATSAPP (password verified FIRST, no unmasked phone in login response!)
    const badLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        identifier: userEmail,
        password: 'WrongPassword!',
        deviceFingerprint: 'fp-orch-1',
      },
    });
    assert.strictEqual(badLogin.statusCode, 401);

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        identifier: userEmail,
        password: initialPassword,
        deviceFingerprint: 'fp-orch-1',
        deviceLabel: 'Orch Pixel',
      },
    });
    assert.strictEqual(loginRes.statusCode, 200);
    assert.ok(!loginRes.body.includes('249912340111')); // F-07: never unmasked phone!
    const loginData = JSON.parse(loginRes.body).data;
    assert.strictEqual(loginData.requiresDeviceVerification, true);
    assert.deepStrictEqual(loginData.availableChannels, ['EMAIL', 'WHATSAPP']);

    const devReq = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      payload: {
        purpose: 'LOGIN_DEVICE',
        channel: 'WHATSAPP',
        tempToken: loginData.tempToken,
      },
    });
    assert.strictEqual(devReq.statusCode, 200);
    const devReqId = JSON.parse(devReq.body).data.requestId;

    const devVerify = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      payload: {
        requestId: devReqId,
        code: '654321',
        tempToken: loginData.tempToken,
        deviceFingerprint: 'fp-orch-1',
        deviceLabel: 'Orch Pixel',
      },
    });
    assert.strictEqual(devVerify.statusCode, 200);
    assert.ok(JSON.parse(devVerify.body).data.token);

    // C) PASSWORD_RESET via WHATSAPP (now works because phoneVerifiedAt is set!)
    const prWaReq = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      payload: { purpose: 'PASSWORD_RESET', channel: 'WHATSAPP', email: userEmail },
    });
    assert.strictEqual(prWaReq.statusCode, 200);
    const prWaReqId = JSON.parse(prWaReq.body).data.requestId;

    const prWaVerify = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      payload: {
        requestId: prWaReqId,
        code: '654321',
        newPassword: 'ResetViaWaPassword123!',
      },
    });
    assert.strictEqual(prWaVerify.statusCode, 200);

    // D) PASSWORD_RESET via EMAIL (backdate previous request to pass 60s cooldown)
    await (prisma as any).otpRequest.updateMany({
      where: { userId },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });
    const prEmailReq = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      payload: { purpose: 'PASSWORD_RESET', channel: 'EMAIL', email: userEmail },
    });
    assert.strictEqual(prEmailReq.statusCode, 200);
    const prEmailReqId = JSON.parse(prEmailReq.body).data.requestId;
    assert.ok(lastEmailCode.length === 6);

    const prEmailVerify = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      payload: {
        requestId: prEmailReqId,
        code: lastEmailCode,
        newPassword: initialPassword,
      },
    });
    assert.strictEqual(prEmailVerify.statusCode, 200);
  });

  it('4. enforces WhatsApp policy: window block + strikes, expired strike, 3 strikes -> lock, lockBoth, admin unlock, daily cap (no silent fallback), and 5 wrong attempts OTP_LOCKED', async () => {
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'USER_CHOICE' },
    });

    // Check default policy & update via admin endpoint
    const getPol = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(getPol.statusCode, 200);
    assert.strictEqual(JSON.parse(getPol.body).data.policy.waSendsPerWindow, 2);

    // Send #1 on WhatsApp
    const r1 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: otherPhone },
    });
    assert.strictEqual(r1.statusCode, 200);

    // Immediate retry within 60s -> 429 OTP_RATE_LIMITED
    const tooFast = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: otherPhone },
    });
    assert.strictEqual(tooFast.statusCode, 429);
    assert.strictEqual(JSON.parse(tooFast.body).errorCode, 'OTP_RATE_LIMITED');

    // Backdate r1 > 60s and send #2
    await (prisma as any).otpRequest.updateMany({
      where: { phoneE164: otherPhone },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });
    const r2 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: otherPhone },
    });
    assert.strictEqual(r2.statusCode, 200);

    // Backdate r2 > 60s (still within 10m window!) -> Send #3 exceeds waSendsPerWindow=2 -> 429 OTP_WHATSAPP_BLOCKED + Strike #1
    await (prisma as any).otpRequest.updateMany({
      where: { phoneE164: otherPhone },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });
    const r3 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: otherPhone },
    });
    assert.strictEqual(r3.statusCode, 429);
    const r3Body = JSON.parse(r3.body);
    assert.strictEqual(r3Body.errorCode, 'OTP_WHATSAPP_BLOCKED');
    assert.ok(r3Body.retryAfterSeconds > 0);

    // Expire r2 without verifying + lift temporary block -> triggers Strike #2 (expired unverified) and Strike #3 (window exceeded) -> OTP_WHATSAPP_LOCKED!
    await (prisma as any).otpRequest.update({
      where: { id: JSON.parse(r2.body).data.requestId },
      data: { expiresAt: new Date(Date.now() - 60_000) },
    });
    await (prisma as any).otpWhatsappState.update({
      where: { phoneE164: otherPhone },
      data: { blockedUntil: new Date(Date.now() - 10_000) },
    });

    const r4 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: otherPhone },
    });
    assert.strictEqual(r4.statusCode, 423);
    assert.strictEqual(JSON.parse(r4.body).errorCode, 'OTP_WHATSAPP_LOCKED');

    // EMAIL still works when lockBoth=false
    const emailStillWorks = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'EMAIL', phone: otherPhone },
    });
    assert.strictEqual(emailStillWorks.statusCode, 200);

    // Enable lockBoth=true -> EMAIL is now also locked!
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { lockBoth: true },
    });
    await (prisma as any).otpRequest.updateMany({
      where: { phoneE164: otherPhone },
      data: { createdAt: new Date(Date.now() - 120_000) },
    });
    const emailLocked = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'EMAIL', phone: otherPhone },
    });
    assert.strictEqual(emailLocked.statusCode, 423);
    assert.strictEqual(JSON.parse(emailLocked.body).errorCode, 'OTP_WHATSAPP_LOCKED');

    // Admin lists locks (masked phone ONLY!) & unlocks
    const locksRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/otp/locks',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(locksRes.statusCode, 200);
    assert.ok(!locksRes.body.includes(otherPhone));
    const locks = JSON.parse(locksRes.body).data;
    assert.ok(locks.length >= 1);
    assert.strictEqual(locks[0].phoneMasked, '+*********222');

    const unlockRes = await app.inject({
      method: 'POST',
      url: `/api/v1/admin/otp/locks/${locks[0].id}/unlock`,
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(unlockRes.statusCode, 200);
    assert.strictEqual(JSON.parse(unlockRes.body).data.unlocked, true);

    // Restore lockBoth=false & set waDailyCap=1 to test daily cap + usage endpoint + NO silent fallback
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { lockBoth: false, waDailyCap: 2 },
    });

    const usageRes = await app.inject({
      method: 'GET',
      url: '/api/v1/admin/otp/usage',
      headers: { authorization: `Bearer ${superAdminToken}` },
    });
    assert.strictEqual(usageRes.statusCode, 200);
    const usage = JSON.parse(usageRes.body).data;
    assert.strictEqual(usage.today.whatsapp, 2);
    assert.strictEqual(usage.waDailyCap, 2);
    assert.strictEqual(usage.waRemainingToday, 0);

    // Daily cap reached -> 503 OTP_CHANNEL_UNAVAILABLE + suggestedChannel='EMAIL' (NO silent fallback!)
    const cappedRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: otherPhone },
    });
    assert.strictEqual(cappedRes.statusCode, 503);
    const cappedBody = JSON.parse(cappedRes.body);
    assert.strictEqual(cappedBody.errorCode, 'OTP_CHANNEL_UNAVAILABLE');
    assert.strictEqual(cappedBody.suggestedChannel, 'EMAIL');

    // Restore waDailyCap=200 & test 5 wrong verification attempts -> 429 OTP_LOCKED
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/otp/policy',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { waDailyCap: 200 },
    });
    const freshReq = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/request',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { purpose: 'PHONE_VERIFY', channel: 'WHATSAPP', phone: otherPhone },
    });
    assert.strictEqual(freshReq.statusCode, 200);
    const freshReqId = JSON.parse(freshReq.body).data.requestId;

    mockVerifyMode = 'BAD_CODE';
    for (let i = 1; i <= 4; i++) {
      const bad = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/otp/verify',
        headers: { authorization: `Bearer ${otherUserToken}` },
        payload: { requestId: freshReqId, code: '000000' },
      });
      assert.strictEqual(bad.statusCode, 400);
    }
    const fifth = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify',
      headers: { authorization: `Bearer ${otherUserToken}` },
      payload: { requestId: freshReqId, code: '000000' },
    });
    assert.strictEqual(fifth.statusCode, 429);
    assert.strictEqual(JSON.parse(fifth.body).errorCode, 'OTP_LOCKED');
    assert.ok(JSON.parse(fifth.body).retryAfterSeconds > 0);
  });

  it('5. degrades fail-closed (WhatsApp disabled) when new DB columns/tables are missing (P2022/P2021)', async () => {
    const missingTableErr = Object.assign(new Error('The table `public.otp_requests` does not exist'), {
      code: 'P2021',
    });
    const missingColErr = Object.assign(new Error('The column `platform_settings.msg91AuthKeyEnc` does not exist'), {
      code: 'P2022',
    });

    const fakePrisma: any = {
      platformSettings: {
        findFirst: async (args?: any) => {
          if (!args?.select) throw missingColErr;
          return {
            id: 'legacy-settings',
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
      otpRequest: {
        findFirst: async () => {
          throw missingTableErr;
        },
      },
      otpWhatsappState: {
        findFirst: async () => {
          throw missingTableErr;
        },
      },
    };

    const cfgSvc = new OtpConfigService(fakePrisma);
    const status = await cfgSvc.getEffectiveChannelStatus();
    assert.strictEqual(status.schemaReady, false);
    assert.strictEqual(status.whatsappEnabled, false);
    assert.strictEqual(status.otpChannelMode, 'EMAIL');
    assert.deepStrictEqual(status.availableChannels, ['EMAIL']);

    const orchSvc = new OrchestratedOtpService(fakePrisma, { configService: cfgSvc });
    await assert.rejects(
      () =>
        orchSvc.requestOtp({
          purpose: 'PHONE_VERIFY',
          channel: 'WHATSAPP',
          userId: 'u1',
          phoneE164: '+249912345678',
          ip: '127.0.0.1',
        }),
      (err: any) => err instanceof OtpChannelUnavailableException && err.code === 'OTP_CHANNEL_UNAVAILABLE'
    );
  });
});
