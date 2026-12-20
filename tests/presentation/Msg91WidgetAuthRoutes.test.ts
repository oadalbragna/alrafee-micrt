// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/presentation/Msg91WidgetAuthRoutes.test.ts
// Integration Tests:
//  - Admin OTP delivery channel switcher (PATCH /api/v1/admin/settings)
//  - Public settings exposure of otpChannelMode & msg91Widget (zero secret leak)
//  - Login + verify-device-otp via MSG91 Widget JWT access-token
//  - Cross-account identifier mismatch rejection
//  - Phone verification (/auth/phone/verify) via widgetAccessToken
//  - Password reset (/auth/reset-password) via widgetAccessToken
//  - Standalone /auth/otp/verify-widget-token
// ============================================================================

import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../../src/presentation/http/server.js';
import { prisma } from '../../src/infrastructure/database/prisma.js';
import { hashPassword } from '../../src/infrastructure/security/password.js';
import { signToken } from '../../src/infrastructure/security/jwt.js';
import {
  Msg91WidgetVerifier,
  type Msg91WidgetVerifyResult,
} from '../../src/infrastructure/otp/Msg91WidgetVerifier.js';

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.sig`;
}

describe('MSG91 OTP Widget & Admin OTP Channel Mode Routes', () => {
  let app: FastifyInstance;
  let tenantId = '';
  let userId = '';
  let superAdminId = '';
  let superAdminToken = '';
  let userToken = '';
  let userEmail = '';
  const userPhoneE164 = '+249912340987';
  const userPassword = 'InitialPassword123!';
  let savedOtpChannelMode: string | null = null;
  let originalSettingsId: string | null = null;

  let nextVerifyResult: Msg91WidgetVerifyResult = {
    ok: true,
    identifier: userPhoneE164,
    normalizedPhoneE164: userPhoneE164,
    normalizedEmail: null,
  };

  const savedEnv = {
    MSG91_WIDGET_ID: process.env.MSG91_WIDGET_ID,
    MSG91_WIDGET_TOKEN_AUTH: process.env.MSG91_WIDGET_TOKEN_AUTH,
    MSG91_AUTH_KEY: process.env.MSG91_AUTH_KEY,
  };

  before(async () => {
    const existingSettings = await (prisma.platformSettings as any).findFirst();
    if (existingSettings) {
      originalSettingsId = existingSettings.id;
      savedOtpChannelMode = existingSettings.otpChannelMode ?? null;
    }

    const ts = Date.now();
    userEmail = `widget_user_${ts}@jalsah.test`;

    const tenant = await prisma.tenant.create({
      data: {
        name: `Widget Test Net ${ts}`,
        slug: `widget-net-${ts}`,
        approvalStatus: 'APPROVED',
        subscriptionStatus: 'ACTIVE',
      },
    });
    tenantId = tenant.id;

    const passHash = await hashPassword(userPassword);
    const user = await prisma.user.create({
      data: {
        tenantId,
        username: `widget_user_${ts}`,
        email: userEmail,
        phone: userPhoneE164,
        phoneE164: userPhoneE164,
        passwordHash: passHash,
        fullName: 'Widget Test User',
        role: 'TENANT_ADMIN',
        status: 'ACTIVE',
      },
    });
    userId = user.id;
    userToken = signToken({ userId: user.id, tenantId, role: 'TENANT_ADMIN' });

    const admin = await prisma.user.create({
      data: {
        tenantId,
        username: `widget_admin_${ts}`,
        email: `widget_admin_${ts}@jalsah.test`,
        passwordHash: passHash,
        fullName: 'Widget Super Admin',
        role: 'SUPER_ADMIN',
        status: 'ACTIVE',
      },
    });
    superAdminId = admin.id;
    superAdminToken = signToken({ userId: admin.id, tenantId, role: 'SUPER_ADMIN' });

    const fakeVerifier: Msg91WidgetVerifier = {
      verifyAccessToken: async (_token: string) => nextVerifyResult,
    } as Msg91WidgetVerifier;

    app = await buildApp({ msg91WidgetVerifier: fakeVerifier });
    await app.ready();
  });

  afterEach(async () => {
    // Restore env
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete (process.env as any)[k];
      else (process.env as any)[k] = v;
    }
    // Clear OTP events so IP rate limit never bleeds across tests
    try {
      await prisma.otpEvent.deleteMany({
        where: {
          OR: [{ userId }, { ip: '127.0.0.1' }],
        },
      });
    } catch (_) {}
  });

  after(async () => {
    try {
      if (originalSettingsId) {
        await (prisma.platformSettings as any).update({
          where: { id: originalSettingsId },
          data: { otpChannelMode: savedOtpChannelMode },
        });
      }
      if (tenantId) {
        await prisma.tenant.delete({ where: { id: tenantId } });
      }
    } catch (_) {}
    await app.close();
  });

  it('1. Super Admin can switch otpChannelMode via PATCH /api/v1/admin/settings and invalid modes are rejected', async () => {
    // Invalid mode -> 400
    const badRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'CARRIER_PIGEON' },
    });
    assert.strictEqual(badRes.statusCode, 400);

    // Switch to WHATSAPP
    const okRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'WHATSAPP' },
    });
    assert.strictEqual(okRes.statusCode, 200);
    const okBody = JSON.parse(okRes.body);
    assert.strictEqual(okBody.success, true);
    assert.strictEqual(okBody.data.otpChannelMode, 'WHATSAPP');

    // Public settings reflects WHATSAPP + widget config ONLY when env vars exist, NEVER authkey
    process.env.MSG91_WIDGET_ID = 'test_widget_id_123';
    process.env.MSG91_WIDGET_TOKEN_AUTH = 'test_token_auth_456';
    process.env.MSG91_AUTH_KEY = 'SERVER_ONLY_SECRET_KEY_NEVER_PUBLIC';

    const pubRes = await app.inject({
      method: 'GET',
      url: '/api/v1/settings/public',
    });
    assert.strictEqual(pubRes.statusCode, 200);
    assert.ok(!pubRes.body.includes('SERVER_ONLY_SECRET_KEY_NEVER_PUBLIC'));
    const pubBody = JSON.parse(pubRes.body);
    assert.strictEqual(pubBody.data.otpChannelMode, 'WHATSAPP');
    assert.deepStrictEqual(pubBody.data.msg91Widget, {
      enabled: true,
      widgetId: 'test_widget_id_123',
      tokenAuth: 'test_token_auth_456',
    });

    // Switch back to EMAIL -> msg91Widget becomes disabled with null config
    const emailRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'EMAIL' },
    });
    assert.strictEqual(emailRes.statusCode, 200);

    const pubEmailRes = await app.inject({
      method: 'GET',
      url: '/api/v1/settings/public',
    });
    const pubEmailBody = JSON.parse(pubEmailRes.body);
    assert.strictEqual(pubEmailBody.data.otpChannelMode, 'EMAIL');
    assert.deepStrictEqual(pubEmailBody.data.msg91Widget, {
      enabled: false,
      widgetId: null,
      tokenAuth: null,
    });
  });

  it('2. Login on new device under WHATSAPP mode returns MSG91_WIDGET challenge and verify-device-otp accepts widgetAccessToken', async () => {
    process.env.MSG91_WIDGET_ID = 'test_widget_id_123';
    process.env.MSG91_WIDGET_TOKEN_AUTH = 'test_token_auth_456';

    await app.inject({
      method: 'PATCH',
      url: '/api/v1/admin/settings',
      headers: { authorization: `Bearer ${superAdminToken}` },
      payload: { otpChannelMode: 'WHATSAPP' },
    });

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        identifier: userEmail,
        password: userPassword,
        deviceFingerprint: 'fp-widget-device-001',
        deviceLabel: 'Test Pixel',
      },
    });
    assert.strictEqual(loginRes.statusCode, 200);
    const loginBody = JSON.parse(loginRes.body);
    assert.strictEqual(loginBody.data.requiresDeviceVerification, true);
    assert.strictEqual(loginBody.data.otpProvider, 'MSG91_WIDGET');
    assert.strictEqual(loginBody.data.channel, 'WHATSAPP');
    assert.strictEqual(loginBody.data.widgetIdentifier, '249912340987');
    const tempToken = loginBody.data.tempToken;
    assert.ok(tempToken);

    // Mismatched phone token -> rejected (cross-account protection)
    nextVerifyResult = {
      ok: true,
      identifier: '+249999999999',
      normalizedPhoneE164: '+249999999999',
      normalizedEmail: null,
    };
    const mismatchRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      payload: {
        tempToken,
        widgetAccessToken: makeFakeJwt({ identifier: '249999999999' }),
        deviceFingerprint: 'fp-widget-device-001',
      },
    });
    assert.strictEqual(mismatchRes.statusCode, 400);
    assert.strictEqual(JSON.parse(mismatchRes.body).errorCode, 'INVALID_OR_EXPIRED_OTP');

    // Matching phone token -> verified, device trusted, full JWT issued
    nextVerifyResult = {
      ok: true,
      identifier: userPhoneE164,
      normalizedPhoneE164: userPhoneE164,
      normalizedEmail: null,
    };
    const verifyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      payload: {
        tempToken,
        widgetAccessToken: makeFakeJwt({ identifier: '249912340987' }),
        deviceFingerprint: 'fp-widget-device-001',
        deviceLabel: 'Test Pixel',
      },
    });
    assert.strictEqual(verifyRes.statusCode, 200);
    const verifyBody = JSON.parse(verifyRes.body);
    assert.strictEqual(verifyBody.success, true);
    assert.ok(verifyBody.data.token);
    assert.strictEqual(verifyBody.data.user.id, userId);
  });

  it('3. POST /api/v1/auth/phone/verify accepts widgetAccessToken and marks phoneVerifiedAt', async () => {
    const newPhone = '+249911223344';
    nextVerifyResult = {
      ok: true,
      identifier: newPhone,
      normalizedPhoneE164: newPhone,
      normalizedEmail: null,
    };

    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/verify',
      headers: { authorization: `Bearer ${userToken}` },
      payload: {
        phone: '0911223344',
        widgetAccessToken: makeFakeJwt({ identifier: '249911223344' }),
      },
    });
    assert.strictEqual(res.statusCode, 200);
    const body = JSON.parse(res.body);
    assert.strictEqual(body.success, true);
    assert.strictEqual(body.data.phoneE164, newPhone);
    assert.ok(body.data.phoneVerifiedAt);
  });

  it('4. POST /api/v1/auth/reset-password accepts widgetAccessToken and updates password', async () => {
    nextVerifyResult = {
      ok: true,
      identifier: userEmail,
      normalizedPhoneE164: null,
      normalizedEmail: userEmail,
    };

    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      payload: {
        email: userEmail,
        widgetAccessToken: makeFakeJwt({ email: userEmail }),
        newPassword: 'NewStrongPassword123!',
      },
    });
    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(JSON.parse(res.body).success, true);

    // Confirm login works with new password
    const loginAfter = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        identifier: userEmail,
        password: 'NewStrongPassword123!',
      },
    });
    assert.strictEqual(loginAfter.statusCode, 200);
    assert.ok(JSON.parse(loginAfter.body).data.token);
  });

  it('5. POST /api/v1/auth/otp/verify-widget-token validates and rejects tokens cleanly', async () => {
    nextVerifyResult = {
      ok: true,
      identifier: '+249912345678',
      normalizedPhoneE164: '+249912345678',
      normalizedEmail: null,
    };
    const okRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify-widget-token',
      payload: { accessToken: makeFakeJwt({ identifier: '249912345678' }) },
    });
    assert.strictEqual(okRes.statusCode, 200);
    const okBody = JSON.parse(okRes.body);
    assert.strictEqual(okBody.data.verified, true);
    assert.strictEqual(okBody.data.phoneMasked, '+*********678');

    nextVerifyResult = { ok: false, error: 'MSG91_WIDGET_REJECTED' };
    const badRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/otp/verify-widget-token',
      payload: { accessToken: 'invalid.jwt.tokenvalue' },
    });
    assert.strictEqual(badRes.statusCode, 400);
    assert.strictEqual(JSON.parse(badRes.body).errorCode, 'INVALID_OR_EXPIRED_OTP');
  });
});
