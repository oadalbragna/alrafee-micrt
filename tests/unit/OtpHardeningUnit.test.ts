// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/unit/OtpHardeningUnit.test.ts
// Unit Tests: Phone Normalizer, HMAC-SHA256+Salt/Bcrypt Hashing, IOtpProviders,
//             and Graceful Fallback When Optional DB Columns/Tables Are Absent
// ============================================================================

import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import bcrypt from 'bcryptjs';
import { normalizePhone, maskPhone } from '../../src/domain/utils/phoneNormalizer.js';
import {
  OtpService,
  generateOtpCode,
  generateOtpSalt,
  hashOtpWithSalt,
  verifyOtpHash,
} from '../../src/application/services/OtpService.js';
import { EmailOtpProvider } from '../../src/infrastructure/otp/EmailOtpProvider.js';
import { MockWhatsAppProvider } from '../../src/infrastructure/otp/MockWhatsAppProvider.js';
import {
  WhatsAppMsg91Provider,
  Msg91NotConfiguredError,
} from '../../src/infrastructure/otp/WhatsAppMsg91Provider.js';
import {
  hasUserOtpColumns,
  findUserUniqueSafe,
  findUserFirstSafe,
  updateUserSafe,
  createUserWithOtpFallback,
  isMissingOtpSchemaError,
} from '../../src/infrastructure/database/otpSchemaFallback.js';
import type { IEmailService } from '../../src/infrastructure/email/EmailService.js';

describe('OTP Hardening Unit Tests', () => {
  const savedEnv = {
    MSG91_AUTH_KEY: process.env.MSG91_AUTH_KEY,
    MSG91_TEMPLATE_NAME: process.env.MSG91_TEMPLATE_NAME,
    MSG91_SENDER: process.env.MSG91_SENDER,
    OTP_WHATSAPP_ENABLED: process.env.OTP_WHATSAPP_ENABLED,
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  // --------------------------------------------------------------------------
  // 1. Phone Normalization & Masking (Sudan +249 default + edge cases)
  // --------------------------------------------------------------------------
  describe('normalizePhone & maskPhone', () => {
    it('normalizes all valid Sudanese formats to strict E.164 (+249...)', () => {
      assert.strictEqual(normalizePhone('0912345678'), '+249912345678');
      assert.strictEqual(normalizePhone('0123456789'), '+249123456789');
      assert.strictEqual(normalizePhone('912345678'), '+249912345678');
      assert.strictEqual(normalizePhone('123456789'), '+249123456789');
      assert.strictEqual(normalizePhone('+249912345678'), '+249912345678');
      assert.strictEqual(normalizePhone('+249 91-234-5678'), '+249912345678');
      assert.strictEqual(normalizePhone('(+249) 12.345.6789'), '+249123456789');
      assert.strictEqual(normalizePhone('+2490912345678'), '+249912345678');
      assert.strictEqual(normalizePhone('+2490123456789'), '+249123456789');
      assert.strictEqual(normalizePhone('00249912345678'), '+249912345678');
      assert.strictEqual(normalizePhone('002490912345678'), '+249912345678');
      assert.strictEqual(normalizePhone('249912345678'), '+249912345678');
      assert.strictEqual(normalizePhone('2490912345678'), '+249912345678');
      // Arabic-Indic digits and Unicode bidi directional marks
      assert.strictEqual(normalizePhone('٠٩١٢٣٤٥٦٧٨'), '+249912345678');
      assert.strictEqual(normalizePhone('\u200E+249 912 345 678\u200F'), '+249912345678');
    });

    it('accepts valid international E.164 numbers', () => {
      assert.strictEqual(normalizePhone('+966501234567'), '+966501234567');
      assert.strictEqual(normalizePhone('00201012345678'), '+201012345678');
      assert.strictEqual(normalizePhone('+14155552671'), '+14155552671');
    });

    it('rejects invalid phone inputs and malformed Sudanese numbers', () => {
      assert.strictEqual(normalizePhone(''), null);
      assert.strictEqual(normalizePhone('   '), null);
      assert.strictEqual(normalizePhone(null), null);
      assert.strictEqual(normalizePhone(undefined), null);
      assert.strictEqual(normalizePhone(912345678), null);
      assert.strictEqual(normalizePhone('abc1234567'), null);
      assert.strictEqual(normalizePhone('0912345'), null); // too short
      assert.strictEqual(normalizePhone('091234567890'), null); // too long
      assert.strictEqual(normalizePhone('0512345678'), null); // invalid Sudanese prefix
      assert.strictEqual(normalizePhone('+249512345678'), null); // invalid Sudanese prefix
      assert.strictEqual(normalizePhone('+24991234567'), null); // only 8 national digits
      assert.strictEqual(normalizePhone('+2499123456789'), null); // 10 national digits
      assert.strictEqual(normalizePhone('24991234'), null); // malformed 249
      assert.strictEqual(normalizePhone('++249912345678'), null);
      assert.strictEqual(normalizePhone('+0123456789'), null); // country code 0
      assert.strictEqual(normalizePhone('+1234567890123456'), null); // >15 E.164 digits
    });

    it('maskPhone reveals ONLY the last 3 digits and never leaks full phone', () => {
      const masked = maskPhone('+249912345678');
      assert.strictEqual(masked, '+*********678');
      assert.ok(masked && !masked.includes('912345'));
      assert.strictEqual(maskPhone('123'), '***');
      assert.strictEqual(maskPhone(''), null);
      assert.strictEqual(maskPhone(null), null);
    });
  });

  // --------------------------------------------------------------------------
  // 2. OTP Generation, HMAC-SHA256+Salt Hashing, & Legacy Bcrypt Compatibility
  // --------------------------------------------------------------------------
  describe('OTP hashing & legacy bcrypt verification', () => {
    it('generates 6-digit numeric OTP codes', () => {
      for (let i = 0; i < 20; i++) {
        const code = generateOtpCode();
        assert.match(code, /^\d{6}$/);
      }
    });

    it('hashes OTP with HMAC-SHA256 + salt and verifies in constant time', async () => {
      const code = '482913';
      const salt1 = generateOtpSalt();
      const salt2 = generateOtpSalt();
      assert.notStrictEqual(salt1, salt2);

      const hash1 = hashOtpWithSalt(code, salt1);
      const hash2 = hashOtpWithSalt(code, salt2);
      assert.match(hash1, /^[0-9a-f]{64}$/);
      assert.notStrictEqual(hash1, hash2);

      assert.strictEqual(await verifyOtpHash(code, hash1, salt1), true);
      assert.strictEqual(await verifyOtpHash('000000', hash1, salt1), false);
      assert.strictEqual(await verifyOtpHash(code, hash1, salt2), false);
      assert.strictEqual(await verifyOtpHash(code, hash1, null), false);

      // Self-contained fallback format (when salt column is absent in DB)
      const embedded = `hmac-sha256:${salt1}:${hash1}`;
      assert.strictEqual(await verifyOtpHash(code, embedded, null), true);
      assert.strictEqual(await verifyOtpHash('999999', embedded, null), false);
    });

    it('maintains compatibility with legacy bcrypt-hashed OTP records', async () => {
      const legacyCode = '739104';
      const legacyHash = await bcrypt.hash(legacyCode, 10);

      assert.strictEqual(await verifyOtpHash(legacyCode, legacyHash, null), true);
      assert.strictEqual(await verifyOtpHash('000000', legacyHash, null), false);
    });
  });

  // --------------------------------------------------------------------------
  // 3. IOtpProvider Implementations (Email, MockWhatsApp, MSG91 Skeleton)
  // --------------------------------------------------------------------------
  describe('IOtpProvider implementations', () => {
    it('EmailOtpProvider routes LOGIN_DEVICE and other purposes cleanly and handles failure', async () => {
      const calls: string[] = [];
      const emailStub: IEmailService = {
        async sendOtpEmail(to, code) {
          calls.push(`otp:${to}:${code}`);
          return true;
        },
        async sendDeviceVerificationOtpEmail(to, code) {
          calls.push(`device:${to}:${code}`);
          return true;
        },
        async sendWelcomeEmail() {
          return true;
        },
      };

      const provider = new EmailOtpProvider(emailStub);
      const r1 = await provider.send('LOGIN_DEVICE', 'a@b.com', '123456', 'ar');
      const r2 = await provider.send('PASSWORD_RESET', 'a@b.com', '654321', 'ar');
      assert.strictEqual(r1.ok, true);
      assert.strictEqual(r2.ok, true);
      assert.deepStrictEqual(calls, ['device:a@b.com:123456', 'otp:a@b.com:654321']);

      const failingEmail: IEmailService = {
        async sendOtpEmail() {
          return false;
        },
        async sendDeviceVerificationOtpEmail() {
          throw new Error('SMTP refused');
        },
        async sendWelcomeEmail() {
          return false;
        },
      };
      const failProvider = new EmailOtpProvider(failingEmail);
      const f1 = await failProvider.send('LOGIN_DEVICE', 'a@b.com', '123456');
      const f2 = await failProvider.send('PASSWORD_RESET', 'a@b.com', '123456');
      assert.strictEqual(f1.ok, false);
      assert.strictEqual(f2.ok, false);
    });

    it('MockWhatsAppProvider records deliveries and supports simulated failures', async () => {
      const mockWa = new MockWhatsAppProvider();
      const okRes = await mockWa.send('PHONE_VERIFY', '+249912345678', '112233', 'ar');
      assert.strictEqual(okRes.ok, true);
      assert.ok(okRes.providerRef?.startsWith('mock-wa-'));
      assert.strictEqual(mockWa.sentMessages.length, 1);
      assert.strictEqual(mockWa.sentMessages[0]!.code, '112233');

      mockWa.failNextSend('TEMP_OUTAGE');
      const failRes = await mockWa.send('PHONE_VERIFY', '+249912345678', '445566', 'ar');
      assert.strictEqual(failRes.ok, false);
      assert.strictEqual(failRes.error, 'TEMP_OUTAGE');

      // Subsequent send succeeds again
      const nextRes = await mockWa.send('PHONE_VERIFY', '+249912345678', '778899', 'ar');
      assert.strictEqual(nextRes.ok, true);
    });

    it('WhatsAppMsg91Provider reads env config and throws NotConfigured', async () => {
      delete process.env.MSG91_AUTH_KEY;
      delete process.env.MSG91_TEMPLATE_NAME;
      delete process.env.MSG91_SENDER;

      const msg91 = new WhatsAppMsg91Provider();
      await assert.rejects(
        () => msg91.send('LOGIN_DEVICE', '+249912345678', '123456', 'ar'),
        (err: any) => {
          assert.ok(err instanceof Msg91NotConfiguredError);
          assert.strictEqual(err.name, 'NotConfigured');
          assert.strictEqual(err.code, 'NOT_CONFIGURED');
          return true;
        }
      );

      // Even with dummy test env values present, still throws NotConfigured (no external call!)
      process.env.MSG91_AUTH_KEY = 'dummy-test-placeholder';
      process.env.MSG91_TEMPLATE_NAME = 'dummy_template';
      process.env.MSG91_SENDER = 'dummy_sender';
      const cfg = msg91.getConfig();
      assert.strictEqual(cfg.authKey, 'dummy-test-placeholder');
      assert.strictEqual(cfg.templateName, 'dummy_template');
      assert.strictEqual(cfg.sender, 'dummy_sender');

      await assert.rejects(
        () => msg91.send('LOGIN_DEVICE', '+249912345678', '123456', 'ar'),
        (err: any) => err instanceof Msg91NotConfiguredError && err.name === 'NotConfigured'
      );
    });
  });

  // --------------------------------------------------------------------------
  // 4. Schema Fallback Compatibility (Working WITHOUT New Columns/Tables)
  // --------------------------------------------------------------------------
  describe('Graceful fallback when optional OTP columns/tables are absent (P2021/P2022)', () => {
    it('detects missing schema errors accurately', () => {
      assert.strictEqual(isMissingOtpSchemaError({ code: 'P2022', message: 'col missing' }), true);
      assert.strictEqual(isMissingOtpSchemaError({ code: 'P2021', message: 'tbl missing' }), true);
      assert.strictEqual(isMissingOtpSchemaError({ code: '42703', message: 'undef col' }), true);
      assert.strictEqual(isMissingOtpSchemaError({ code: '42P01', message: 'undef rel' }), true);
      assert.strictEqual(isMissingOtpSchemaError({ code: 'P2002', message: 'unique' }), false);
    });

    it('OtpService issues and verifies HMAC OTPs even when salt/channel/attempts/lockedUntil/otp_events/otp_daily_quotas do not exist', async () => {
      const legacyLoginOtps: Array<{
        id: string;
        userId: string;
        otpHash: string;
        expiresAt: Date;
        used: boolean;
        createdAt: Date;
      }> = [];

      const p2022 = Object.assign(
        new Error('The column `login_otps.salt` does not exist in the current database.'),
        { code: 'P2022' }
      );
      const p2021 = Object.assign(
        new Error('The table `public.otp_events` does not exist in the current database.'),
        { code: 'P2021' }
      );

      const legacyPrisma: any = {
        loginOtp: {
          findMany: async (args: any) => {
            if (args?.select?.salt || args?.select?.lockedUntil || args?.select?.attempts) {
              throw p2022;
            }
            return legacyLoginOtps
              .filter((r) => {
                if (args?.where?.userId && r.userId !== args.where.userId) return false;
                if (args?.where?.used !== undefined && r.used !== args.where.used) return false;
                if (args?.where?.createdAt?.gte && r.createdAt < args.where.createdAt.gte) {
                  return false;
                }
                return true;
              })
              .sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
          },
          create: async (args: any) => {
            if (args?.data?.salt !== undefined || args?.data?.channel !== undefined) {
              throw p2022;
            }
            const rec = {
              id: `otp-${legacyLoginOtps.length + 1}`,
              userId: args.data.userId,
              otpHash: args.data.otpHash,
              expiresAt: args.data.expiresAt,
              used: false,
              createdAt: new Date(),
            };
            legacyLoginOtps.push(rec);
            return rec;
          },
          updateMany: async (args: any) => {
            for (const r of legacyLoginOtps) {
              if (r.userId === args.where.userId && r.used === args.where.used) {
                r.used = args.data.used;
              }
            }
            return { count: 1 };
          },
          update: async (args: any) => {
            if (args?.data?.attempts !== undefined || args?.data?.lockedUntil !== undefined) {
              throw p2022;
            }
            const rec = legacyLoginOtps.find((r) => r.id === args.where.id);
            if (rec && args?.data?.used !== undefined) rec.used = args.data.used;
            return rec;
          },
        },
        otpEvent: {
          create: async () => {
            throw p2021;
          },
          findMany: async () => {
            throw p2021;
          },
        },
        otpDailyQuota: {
          findUnique: async () => {
            throw p2021;
          },
          findMany: async () => {
            throw p2021;
          },
          upsert: async () => {
            throw p2021;
          },
        },
      };

      let sentCode = '';
      const capturingEmail: IEmailService = {
        async sendOtpEmail() {
          return true;
        },
        async sendDeviceVerificationOtpEmail(_to, code) {
          sentCode = code;
          return true;
        },
        async sendWelcomeEmail() {
          return true;
        },
      };

      process.env.OTP_WHATSAPP_ENABLED = 'false';
      const service = new OtpService(legacyPrisma, {
        emailProvider: new EmailOtpProvider(capturingEmail),
      });

      const issued = await service.issueAndSendOtp({
        userId: 'usr-legacy-1',
        purpose: 'LOGIN_DEVICE',
        email: 'legacy@jalsah.test',
        ip: '198.51.100.200',
      });

      assert.strictEqual(issued.channel, 'EMAIL');
      assert.match(sentCode, /^\d{6}$/);
      assert.strictEqual(legacyLoginOtps.length, 1);
      assert.ok(
        legacyLoginOtps[0]!.otpHash.startsWith('hmac-sha256:'),
        'Legacy fallback must store self-contained salted HMAC format'
      );

      // Verify works seamlessly against the self-contained HMAC hash
      const verified = await service.verifyOtp({
        userId: 'usr-legacy-1',
        purpose: 'LOGIN_DEVICE',
        code: sentCode,
        ip: '198.51.100.200',
      });
      assert.strictEqual(verified.otpId, legacyLoginOtps[0]!.id);
      assert.strictEqual(legacyLoginOtps[0]!.used, true);
    });

    it('User fallback helpers recover cleanly from P2022 when phoneE164/phoneVerifiedAt are absent', async () => {
      const p2022 = Object.assign(
        new Error('The column `users.phoneE164` does not exist in the current database.'),
        { code: 'P2022' }
      );
      const mockUser = {
        id: 'u1',
        tenantId: 't1',
        username: 'legacy_u',
        email: 'legacy@test.local',
        passwordHash: 'hash',
        fullName: 'Legacy User',
        phone: '+249912345678',
        avatarUrl: null,
        role: 'TENANT_ADMIN',
        status: 'ACTIVE',
        lastLoginAt: null,
        lastLoginIp: null,
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const legacyPrisma: any = {
        user: {
          findFirst: async (args: any) => {
            if (!args?.select || args.select.phoneE164) throw p2022;
            return mockUser;
          },
          findUnique: async (args: any) => {
            if (!args?.select || args.select.phoneE164) throw p2022;
            return mockUser;
          },
          update: async (args: any) => {
            if (args?.data?.phoneE164 !== undefined || !args?.select) throw p2022;
            return { ...mockUser, ...args.data };
          },
          create: async (args: any) => {
            if (args?.data?.phoneE164 !== undefined || !args?.select) throw p2022;
            return { ...mockUser, ...args.data };
          },
        },
      };

      assert.strictEqual(await hasUserOtpColumns(legacyPrisma), false);
      const u1 = await findUserUniqueSafe(legacyPrisma, { where: { id: 'u1' } });
      assert.strictEqual(u1.username, 'legacy_u');
      const u2 = await findUserFirstSafe(legacyPrisma, { where: { username: 'legacy_u' } });
      assert.strictEqual(u2.username, 'legacy_u');
      const u3 = await updateUserSafe(legacyPrisma, {
        where: { id: 'u1' },
        data: { fullName: 'Updated', phoneE164: '+249912345678' },
      });
      assert.strictEqual(u3.fullName, 'Updated');
      const u4 = await createUserWithOtpFallback<any>(
        legacyPrisma,
        {
          tenantId: 't1',
          username: 'new_u',
          email: 'new@test.local',
          passwordHash: 'h',
          fullName: 'New',
          phone: '+249912345678',
          phoneE164: '+249912345678',
          role: 'TENANT_ADMIN',
          status: 'ACTIVE',
        },
        undefined,
        false
      );
      assert.strictEqual(u4.username, 'new_u');
    });
  });
});
