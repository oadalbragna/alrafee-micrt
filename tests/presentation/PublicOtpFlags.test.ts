// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/presentation/PublicOtpFlags.test.ts
// Tests: Public OTP Feature Flags on GET /api/v1/settings/public
//        (phoneRequiredOnRegister, smsOtpEnabled), zero secret leakage,
//        backward compatibility, and production default REQUIRE_PHONE_ON_REGISTER=false.
// ============================================================================

import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../../src/presentation/http/server.js';
import { GetPublicSettingsUseCase } from '../../src/application/use-cases/settings/GetPublicSettingsUseCase.js';
import { isPhoneRequiredOnRegister } from '../../src/application/use-cases/auth/RegisterTenantUseCase.js';
import { prisma } from '../../src/infrastructure/database/prisma.js';

describe('Public OTP Feature Flags (GET /api/v1/settings/public)', () => {
  let app: FastifyInstance;
  const createdTenantIds: string[] = [];

  const envKeys = [
    'REQUIRE_PHONE_ON_REGISTER',
    'OTP_SMS_ENABLED',
    'OTP_SMS_DAILY_LIMIT',
    'OTP_DAILY_LIMIT',
    'OTP_PEPPER',
    'MSG91_AUTH_KEY',
    'MSG91_TEMPLATE_ID',
    'SMTP_APP_PASSWORD',
  ] as const;

  const savedEnv: Record<string, string | undefined> = {};

  before(async () => {
    for (const k of envKeys) {
      savedEnv[k] = process.env[k];
    }
    app = await buildApp();
    await app.ready();
  });

  afterEach(() => {
    for (const k of envKeys) {
      if (savedEnv[k] === undefined) delete process.env[k];
      else process.env[k] = savedEnv[k];
    }
  });

  after(async () => {
    for (const tenantId of createdTenantIds) {
      try {
        await prisma.tenant.delete({ where: { id: tenantId } });
      } catch (_) {}
    }
    await app.close();
  });

  it('1. returns strict booleans for all combinations of REQUIRE_PHONE_ON_REGISTER and OTP_SMS_ENABLED (defaults false/false)', async () => {
    const cases: Array<{
      reqPhone: string | undefined;
      smsEnabled: string | undefined;
      expectedPhoneRequired: boolean;
      expectedSmsEnabled: boolean;
    }> = [
      { reqPhone: undefined, smsEnabled: undefined, expectedPhoneRequired: false, expectedSmsEnabled: false },
      { reqPhone: 'false', smsEnabled: 'false', expectedPhoneRequired: false, expectedSmsEnabled: false },
      { reqPhone: 'true', smsEnabled: 'false', expectedPhoneRequired: true, expectedSmsEnabled: false },
      { reqPhone: 'false', smsEnabled: 'true', expectedPhoneRequired: false, expectedSmsEnabled: true },
      { reqPhone: 'true', smsEnabled: 'true', expectedPhoneRequired: true, expectedSmsEnabled: true },
      { reqPhone: '1', smsEnabled: 'yes', expectedPhoneRequired: false, expectedSmsEnabled: false },
    ];

    for (const tc of cases) {
      if (tc.reqPhone === undefined) delete process.env.REQUIRE_PHONE_ON_REGISTER;
      else process.env.REQUIRE_PHONE_ON_REGISTER = tc.reqPhone;

      if (tc.smsEnabled === undefined) delete process.env.OTP_SMS_ENABLED;
      else process.env.OTP_SMS_ENABLED = tc.smsEnabled;

      const res = await app.inject({
        method: 'GET',
        url: '/api/v1/settings/public',
      });

      assert.strictEqual(res.statusCode, 200);
      const body = JSON.parse(res.body);
      assert.strictEqual(body.success, true);
      assert.strictEqual(typeof body.data.phoneRequiredOnRegister, 'boolean');
      assert.strictEqual(typeof body.data.smsOtpEnabled, 'boolean');
      assert.strictEqual(body.data.phoneRequiredOnRegister, tc.expectedPhoneRequired);
      assert.strictEqual(body.data.smsOtpEnabled, tc.expectedSmsEnabled);

      // Direct use-case parity check
      const direct = await new GetPublicSettingsUseCase(prisma).execute();
      assert.strictEqual(direct.phoneRequiredOnRegister, tc.expectedPhoneRequired);
      assert.strictEqual(direct.smsOtpEnabled, tc.expectedSmsEnabled);
    }
  });

  it('2. never leaks any secret, authkey, template ID, pepper, or extra env variable in GET /api/v1/settings/public', async () => {
    process.env.REQUIRE_PHONE_ON_REGISTER = 'true';
    process.env.OTP_SMS_ENABLED = 'true';
    process.env.MSG91_AUTH_KEY = 'DUMMY_SECRET_KEY_MUST_NOT_LEAK';
    process.env.MSG91_TEMPLATE_ID = '6b26b286dff48191ff052a23';
    process.env.OTP_PEPPER = 'DUMMY_PEPPER_MUST_NOT_LEAK';
    process.env.OTP_SMS_DAILY_LIMIT = '200';
    process.env.OTP_DAILY_LIMIT = '500';
    process.env.SMTP_APP_PASSWORD = 'DUMMY_SMTP_PASS_MUST_NOT_LEAK';

    const res = await app.inject({
      method: 'GET',
      url: '/api/v1/settings/public',
    });

    assert.strictEqual(res.statusCode, 200);
    const raw = res.body;
    assert.ok(!raw.includes('DUMMY_SECRET_KEY_MUST_NOT_LEAK'));
    assert.ok(!raw.includes('6b26b286dff48191ff052a23'));
    assert.ok(!raw.includes('DUMMY_PEPPER_MUST_NOT_LEAK'));
    assert.ok(!raw.includes('DUMMY_SMTP_PASS_MUST_NOT_LEAK'));
    assert.ok(!raw.includes('authkey'));
    assert.ok(!raw.includes('tokenAuth'));
    assert.ok(!raw.includes('widgetId'));
    assert.ok(!raw.includes('template'));
    assert.ok(!raw.includes('OTP_SMS_DAILY_LIMIT'));

    const body = JSON.parse(raw);
    const expectedKeys = [
      'id',
      'supportEmail',
      'whatsappNumbers',
      'primaryColorHex',
      'accentColorHex',
      'appName',
      'updatedAt',
      'update',
      'maintenance',
      'phoneRequiredOnRegister',
      'smsOtpEnabled',
      'otpChannelMode',
      'availableChannels',
      'whatsappEnabled',
    ].sort();
    assert.deepStrictEqual(Object.keys(body.data).sort(), expectedKeys);
    assert.strictEqual(typeof body.data.whatsappEnabled, 'boolean');
    assert.ok(Array.isArray(body.data.availableChannels));
    assert.ok(['EMAIL', 'WHATSAPP', 'USER_CHOICE'].includes(body.data.otpChannelMode));
  });

  it('3. preserves backward-compatible fields for older app versions', async () => {
    delete process.env.REQUIRE_PHONE_ON_REGISTER;
    delete process.env.OTP_SMS_ENABLED;

    const res = await app.inject({
      method: 'GET',
      url: '/api/v1/settings/public',
    });

    assert.strictEqual(res.statusCode, 200);
    const { data } = JSON.parse(res.body);
    assert.strictEqual(typeof data.id, 'string');
    assert.strictEqual(typeof data.supportEmail, 'string');
    assert.ok(Array.isArray(data.whatsappNumbers));
    assert.strictEqual(typeof data.appName, 'string');
    assert.ok(data.update && typeof data.update.latestVersionCode === 'number');
    assert.ok(data.maintenance && typeof data.maintenance.enabled === 'boolean');
    assert.strictEqual(data.phoneRequiredOnRegister, false);
    assert.strictEqual(data.smsOtpEnabled, false);
  });

  it('4. defaults REQUIRE_PHONE_ON_REGISTER to false so registration without phone succeeds until SMS is enabled', async () => {
    delete process.env.REQUIRE_PHONE_ON_REGISTER;
    assert.strictEqual(isPhoneRequiredOnRegister(), false);

    const ts = Date.now();
    const resNoPhone = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        networkName: 'شبكة افتراضي بدون هاتف',
        adminFullName: 'اختبار افتراضي',
        username: `default_nophone_${ts}`,
        email: `default_nophone_${ts}@jalsah.test`,
        password: 'ValidPassword123!',
      },
    });

    assert.strictEqual(resNoPhone.statusCode, 201);
    const body = JSON.parse(resNoPhone.body);
    assert.strictEqual(body.success, true);
    assert.strictEqual(body.data.user.phone, null);
    createdTenantIds.push(body.data.tenant.id);

    // Invalid phone when supplied is STILL rejected even when optional
    const resBadPhone = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        networkName: 'شبكة رقم خاطئ',
        adminFullName: 'اختبار خطأ',
        username: `default_badphone_${ts}`,
        email: `default_badphone_${ts}@jalsah.test`,
        password: 'ValidPassword123!',
        phone: 'invalid-phone',
      },
    });
    assert.strictEqual(resBadPhone.statusCode, 400);
    assert.strictEqual(JSON.parse(resBadPhone.body).errorCode, 'INVALID_PHONE');
  });
});
