// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/presentation/OtpHardeningRoutes.test.ts
// Integration Tests (Local PostgreSQL):
//   - 5-attempt 15-min lock & unlock (verify-device-otp & reset-password)
//   - 10/hour per-IP rate limit (send & verify)
//   - Fail-closed on delivery failure & NEVER auto-trust device
//   - 60s cooldown, 5/hour per user/phone, daily cap (OTP_SMS_DAILY_LIMIT -> email)
//   - SMS -> Email single fallback + MockSmsProvider
//   - HMAC-SHA256+salt hashing, legacy bcrypt compatibility, 5-min expiry
//   - Anti-enumeration & otp_events masking (last 3 digits, zero OTP codes)
//   - Phone normalization on /auth/register (REQUIRE_PHONE_ON_REGISTER true/false)
//   - Authenticated /auth/phone/send-otp & /auth/phone/verify
// ============================================================================

import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import bcrypt from 'bcryptjs';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../../src/presentation/http/server.js';
import { prisma } from '../../src/infrastructure/database/prisma.js';
import { hashPassword } from '../../src/infrastructure/security/password.js';
import { signToken } from '../../src/infrastructure/security/jwt.js';
import { OTP_CHANNELS } from '../../src/application/interfaces/IOtpProvider.js';
import { OtpService } from '../../src/application/services/OtpService.js';
import { EmailOtpProvider } from '../../src/infrastructure/otp/EmailOtpProvider.js';
import { MockSmsProvider } from '../../src/infrastructure/otp/MockSmsProvider.js';
import type { IEmailService } from '../../src/infrastructure/email/EmailService.js';

interface CapturedEmail {
  type: 'otp' | 'device';
  to: string;
  code: string;
}

class CapturingEmailService implements IEmailService {
  public sent: CapturedEmail[] = [];
  public shouldFail = false;

  clear() {
    this.sent.length = 0;
    this.shouldFail = false;
  }

  isConfigured(): boolean {
    return !this.shouldFail;
  }

  async sendOtpEmail(toEmail: string, otpCode: string): Promise<boolean> {
    if (this.shouldFail) return false;
    this.sent.push({ type: 'otp', to: toEmail, code: otpCode });
    return true;
  }

  async sendDeviceVerificationOtpEmail(toEmail: string, otpCode: string): Promise<boolean> {
    if (this.shouldFail) return false;
    this.sent.push({ type: 'device', to: toEmail, code: otpCode });
    return true;
  }

  async sendWelcomeEmail(): Promise<boolean> {
    return true;
  }
}

describe('OTP Hardening & Multi-Channel Integration Tests (Local DB)', () => {
  let app: FastifyInstance;
  let emailService: CapturingEmailService;
  let mockSms: MockSmsProvider;
  let otpService: OtpService;

  const createdTenantIds: string[] = [];
  const createdUserIds: string[] = [];
  const usedTestIps: string[] = [];
  const todayUtc = new Date().toISOString().slice(0, 10);

  let ipCounter = 10;
  function nextTestIp(): string {
    const ip = `198.51.100.${ipCounter++}`;
    usedTestIps.push(ip);
    return ip;
  }

  async function createTestUser(opts?: {
    email?: string | null;
    phone?: string | null;
    phoneE164?: string | null;
    phoneVerifiedAt?: Date | null;
  }) {
    const tenantId = randomUUID();
    const userId = randomUUID();
    const suffix = `${Date.now()}_${Math.floor(Math.random() * 100000)}`;
    const username = `otphard_${suffix}`;
    const email = opts?.email !== undefined ? opts.email : `${username}@jalsah.test`;
    const password = 'HardenedPassword123!';
    const passwordHash = await hashPassword(password);

    await prisma.tenant.create({
      data: {
        id: tenantId,
        name: `OTP Hardening Net ${suffix}`,
        slug: `otp-hard-${suffix}`,
        currency: 'SDG',
        subscriptionStatus: 'ACTIVE',
        approvalStatus: 'APPROVED',
      },
    });
    createdTenantIds.push(tenantId);

    await prisma.user.create({
      data: {
        id: userId,
        tenantId,
        username,
        email,
        passwordHash,
        fullName: 'OTP Test Admin',
        phone: opts?.phone ?? opts?.phoneE164 ?? null,
        phoneE164: opts?.phoneE164 ?? null,
        phoneVerifiedAt: opts?.phoneVerifiedAt ?? null,
        role: 'TENANT_ADMIN',
        status: 'ACTIVE',
      },
    });
    createdUserIds.push(userId);

    return { tenantId, userId, username, email, password };
  }

  const savedEnv = {
    OTP_SMS_ENABLED: process.env.OTP_SMS_ENABLED,
    OTP_SMS_DAILY_LIMIT: process.env.OTP_SMS_DAILY_LIMIT,
    REQUIRE_PHONE_ON_REGISTER: process.env.REQUIRE_PHONE_ON_REGISTER,
  };

  before(async () => {
    process.env.NODE_ENV = 'test';
    process.env.OTP_SMS_ENABLED = 'false';
    delete process.env.OTP_SMS_DAILY_LIMIT;
    delete process.env.REQUIRE_PHONE_ON_REGISTER;

    emailService = new CapturingEmailService();
    mockSms = new MockSmsProvider();
    otpService = new OtpService(prisma, {
      emailProvider: new EmailOtpProvider(emailService),
      smsProvider: mockSms,
    });

    app = await buildApp({ otpService });
    await app.ready();
  });

  afterEach(async () => {
    emailService.clear();
    mockSms.clear();
    process.env.OTP_SMS_ENABLED = 'false';
    delete process.env.OTP_SMS_DAILY_LIMIT;
    delete process.env.REQUIRE_PHONE_ON_REGISTER;
  });

  after(async () => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }

    try {
      if (usedTestIps.length > 0) {
        await prisma.otpEvent.deleteMany({ where: { ip: { in: usedTestIps } } });
      }
      if (createdUserIds.length > 0) {
        await prisma.otpEvent.deleteMany({ where: { userId: { in: createdUserIds } } });
        await prisma.phoneVerificationOtp.deleteMany({ where: { userId: { in: createdUserIds } } });
        await prisma.loginOtp.deleteMany({ where: { userId: { in: createdUserIds } } });
        await prisma.passwordResetOtp.deleteMany({ where: { userId: { in: createdUserIds } } });
        await prisma.trustedDevice.deleteMany({ where: { userId: { in: createdUserIds } } });
      }
      await prisma.otpDailyQuota.deleteMany({ where: { day: todayUtc } });
      for (const tenantId of createdTenantIds) {
        await prisma.auditLog.deleteMany({ where: { tenantId } });
        await prisma.user.deleteMany({ where: { tenantId } });
        await prisma.tenant.deleteMany({ where: { id: tenantId } });
      }
    } catch (_) {}
    await app.close();
  });

  // --------------------------------------------------------------------------
  // 1. Lock after 5 wrong attempts (15m) & unlock after 15m (device + reset)
  // --------------------------------------------------------------------------
  it('1. locks verify-device-otp after 5 wrong attempts for 15 minutes and unlocks after lock expires', async () => {
    const user = await createTestUser();
    const ip = nextTestIp();

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: ip,
      payload: {
        username: user.username,
        password: user.password,
        deviceFingerprint: 'fp-lock-device-1',
      },
    });
    assert.strictEqual(loginRes.statusCode, 200);
    const tempToken = JSON.parse(loginRes.body).data.tempToken as string;
    const validCode = emailService.sent[0]!.code;
    assert.match(validCode, /^\d{6}$/);

    // Verify OTP stored with HMAC-SHA256 + salt and 5-minute expiry (NOT 10 minutes)
    const dbOtp = await prisma.loginOtp.findFirst({
      where: { userId: user.userId, used: false },
      orderBy: { createdAt: 'desc' },
    });
    assert.ok(dbOtp);
    assert.ok(dbOtp.salt && dbOtp.salt.length === 32);
    assert.match(dbOtp.otpHash, /^[0-9a-f]{64}$/);
    const ttlMs = dbOtp.expiresAt.getTime() - dbOtp.createdAt.getTime();
    assert.ok(ttlMs > 4 * 60 * 1000 && ttlMs <= 5 * 60 * 1000 + 2000, `TTL must be ~5m, got ${ttlMs}`);

    // Wrong attempts 1..4 -> 400 INVALID_OR_EXPIRED_OTP
    for (let i = 1; i <= 4; i++) {
      const badRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/verify-device-otp',
        remoteAddress: ip,
        payload: {
          tempToken,
          otpCode: '000000',
          deviceFingerprint: 'fp-lock-device-1',
        },
      });
      assert.strictEqual(badRes.statusCode, 400, `Attempt ${i} should return 400`);
      assert.strictEqual(JSON.parse(badRes.body).errorCode, 'INVALID_OR_EXPIRED_OTP');
    }

    // 5th wrong attempt -> 429 OTP_LOCKED with retryAfterSeconds ~ 900
    const fifthRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      remoteAddress: ip,
      payload: {
        tempToken,
        otpCode: '000000',
        deviceFingerprint: 'fp-lock-device-1',
      },
    });
    assert.strictEqual(fifthRes.statusCode, 429);
    const fifthBody = JSON.parse(fifthRes.body);
    assert.strictEqual(fifthBody.errorCode, 'OTP_LOCKED');
    assert.ok(fifthBody.retryAfterSeconds >= 890 && fifthBody.retryAfterSeconds <= 900);

    // 6th attempt even with VALID code is still rejected with 429 OTP_LOCKED
    const lockedValidRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      remoteAddress: ip,
      payload: {
        tempToken,
        otpCode: validCode,
        deviceFingerprint: 'fp-lock-device-1',
      },
    });
    assert.strictEqual(lockedValidRes.statusCode, 429);
    assert.strictEqual(JSON.parse(lockedValidRes.body).errorCode, 'OTP_LOCKED');

    // Resend while locked is ALSO blocked with 429 OTP_LOCKED
    const resendWhileLocked = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/resend-device-otp',
      remoteAddress: ip,
      payload: { tempToken },
    });
    assert.strictEqual(resendWhileLocked.statusCode, 429);
    assert.strictEqual(JSON.parse(resendWhileLocked.body).errorCode, 'OTP_LOCKED');

    // Simulate 15 minutes passing (unlock): backdate lockedUntil to the past
    await prisma.loginOtp.update({
      where: { id: dbOtp.id },
      data: { lockedUntil: new Date(Date.now() - 1000) },
    });

    // Now the valid code succeeds and invalidates the OTP!
    const unlockedRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      remoteAddress: ip,
      payload: {
        tempToken,
        otpCode: validCode,
        deviceFingerprint: 'fp-lock-device-1',
      },
    });
    assert.strictEqual(unlockedRes.statusCode, 200);
    assert.ok(JSON.parse(unlockedRes.body).data.token);

    // Reuse is rejected immediately
    const reuseRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      remoteAddress: ip,
      payload: {
        tempToken,
        otpCode: validCode,
        deviceFingerprint: 'fp-lock-device-1',
      },
    });
    assert.strictEqual(reuseRes.statusCode, 400);
    assert.strictEqual(JSON.parse(reuseRes.body).errorCode, 'INVALID_OR_EXPIRED_OTP');
  });

  it('2. locks reset-password after 5 wrong attempts for 15 minutes and unlocks after expiry', async () => {
    const user = await createTestUser();
    const ip = nextTestIp();

    const reqRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      remoteAddress: ip,
      payload: { email: user.email },
    });
    assert.strictEqual(reqRes.statusCode, 200);
    const validCode = emailService.sent[0]!.code;

    const dbOtp = await prisma.passwordResetOtp.findFirst({
      where: { userId: user.userId, used: false },
      orderBy: { createdAt: 'desc' },
    });
    assert.ok(dbOtp);

    // 4 wrong attempts -> 400
    for (let i = 1; i <= 4; i++) {
      const r = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/reset-password',
        remoteAddress: ip,
        payload: {
          email: user.email,
          otpCode: '000000',
          newPassword: 'NewStrongPassword123!',
        },
      });
      assert.strictEqual(r.statusCode, 400);
      assert.strictEqual(JSON.parse(r.body).errorCode, 'INVALID_OR_EXPIRED_OTP');
    }

    // 5th wrong attempt -> 429 OTP_LOCKED
    const lockRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      remoteAddress: ip,
      payload: {
        email: user.email,
        otpCode: '000000',
        newPassword: 'NewStrongPassword123!',
      },
    });
    assert.strictEqual(lockRes.statusCode, 429);
    assert.strictEqual(JSON.parse(lockRes.body).errorCode, 'OTP_LOCKED');

    // Unlock after 15m
    await prisma.passwordResetOtp.update({
      where: { id: dbOtp.id },
      data: { lockedUntil: new Date(Date.now() - 1000) },
    });

    const okRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      remoteAddress: ip,
      payload: {
        email: user.email,
        otpCode: validCode,
        newPassword: 'NewStrongPassword123!',
      },
    });
    assert.strictEqual(okRes.statusCode, 200);
  });

  // --------------------------------------------------------------------------
  // 2. Per-IP Rate Limits (10/hour verify & 10/hour send)
  // --------------------------------------------------------------------------
  it('3. enforces 10/hour per-IP limit on OTP verification (even across non-existent accounts)', async () => {
    const ip = nextTestIp();

    for (let i = 1; i <= 10; i++) {
      const res = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/reset-password',
        remoteAddress: ip,
        payload: {
          email: `ghost_${i}@nonexistent.test`,
          otpCode: '123456',
          newPassword: 'SomeStrongPassword123!',
        },
      });
      assert.strictEqual(res.statusCode, 400);
      assert.strictEqual(JSON.parse(res.body).errorCode, 'INVALID_OR_EXPIRED_OTP');
    }

    // 11th verify attempt from same IP -> 429 OTP_RATE_LIMITED with retryAfterSeconds
    const eleventh = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      remoteAddress: ip,
      payload: {
        email: 'ghost_11@nonexistent.test',
        otpCode: '123456',
        newPassword: 'SomeStrongPassword123!',
      },
    });
    assert.strictEqual(eleventh.statusCode, 429);
    const body = JSON.parse(eleventh.body);
    assert.strictEqual(body.errorCode, 'OTP_RATE_LIMITED');
    assert.ok(body.retryAfterSeconds > 0);
  });

  it('4. enforces 10/hour per-IP limit on OTP sends without leaking account existence', async () => {
    const ip = nextTestIp();

    // Create 10 distinct users and send 1 forgot-password OTP each from same IP
    for (let i = 1; i <= 10; i++) {
      const u = await createTestUser();
      const res = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/forgot-password',
        remoteAddress: ip,
        payload: { email: u.email },
      });
      assert.strictEqual(res.statusCode, 200);
    }

    // 11th send from same IP (even for a non-existent email) -> 429 OTP_RATE_LIMITED
    const eleventh = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      remoteAddress: ip,
      payload: { email: 'nonexistent_ip_limit@jalsah.test' },
    });
    assert.strictEqual(eleventh.statusCode, 429);
    const body = JSON.parse(eleventh.body);
    assert.strictEqual(body.errorCode, 'OTP_RATE_LIMITED');
    assert.ok(body.retryAfterSeconds > 0);
  });

  // --------------------------------------------------------------------------
  // 3. Fail-Closed on Delivery Failure & NEVER Auto-Trust Device
  // --------------------------------------------------------------------------
  it('5. fails closed (503 OTP_SEND_FAILED) when delivery fails and NEVER auto-trusts the device', async () => {
    const user = await createTestUser();
    const ip = nextTestIp();
    emailService.shouldFail = true;

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: ip,
      payload: {
        username: user.username,
        password: user.password,
        deviceFingerprint: 'fp-must-never-auto-trust',
      },
    });

    assert.strictEqual(loginRes.statusCode, 503);
    const body = JSON.parse(loginRes.body);
    assert.strictEqual(body.success, false);
    assert.strictEqual(body.errorCode, 'OTP_SEND_FAILED');
    assert.strictEqual(body.data, undefined);

    // Crucial security assertion: device must NOT exist in trusted_devices!
    const trusted = await prisma.trustedDevice.findUnique({
      where: {
        userId_deviceFingerprint: {
          userId: user.userId,
          deviceFingerprint: 'fp-must-never-auto-trust',
        },
      },
    });
    assert.strictEqual(trusted, null, 'Device MUST NEVER be auto-trusted on OTP send failure');

    // forgot-password also fails closed when SMTP delivery fails
    const forgotRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      remoteAddress: ip,
      payload: { email: user.email },
    });
    assert.strictEqual(forgotRes.statusCode, 503);
    assert.strictEqual(JSON.parse(forgotRes.body).errorCode, 'OTP_SEND_FAILED');
  });

  // --------------------------------------------------------------------------
  // 4. 60s Cooldown, 5/Hour Target Limit, Daily Cap, & SMS -> Email Fallback
  // --------------------------------------------------------------------------
  it('6. enforces 60s cooldown and 5/hour per-user limit on resend-device-otp', async () => {
    const user = await createTestUser();
    const ip = nextTestIp();

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: ip,
      payload: {
        username: user.username,
        password: user.password,
        deviceFingerprint: 'fp-cooldown-1',
      },
    });
    assert.strictEqual(loginRes.statusCode, 200);
    const tempToken = JSON.parse(loginRes.body).data.tempToken as string;

    // Immediate resend within 60s -> 429 OTP_RATE_LIMITED with retryAfterSeconds
    const immediateResend = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/resend-device-otp',
      remoteAddress: ip,
      payload: { tempToken },
    });
    assert.strictEqual(immediateResend.statusCode, 429);
    const cdBody = JSON.parse(immediateResend.body);
    assert.strictEqual(cdBody.errorCode, 'OTP_RATE_LIMITED');
    assert.ok(cdBody.retryAfterSeconds >= 1 && cdBody.retryAfterSeconds <= 60);

    // Send 4 more after backdating >60s each time (total = 5/hour)
    for (let i = 2; i <= 5; i++) {
      await prisma.loginOtp.updateMany({
        where: { userId: user.userId },
        data: { createdAt: new Date(Date.now() - 90 * 1000) },
      });
      const r = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/resend-device-otp',
        remoteAddress: ip,
        payload: { tempToken },
      });
      assert.strictEqual(r.statusCode, 200, `Resend #${i} should succeed`);
    }

    // 6th send in same hour even after 60s cooldown -> 429 OTP_RATE_LIMITED
    await prisma.loginOtp.updateMany({
      where: { userId: user.userId },
      data: { createdAt: new Date(Date.now() - 90 * 1000) },
    });
    const sixth = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/resend-device-otp',
      remoteAddress: ip,
      payload: { tempToken },
    });
    assert.strictEqual(sixth.statusCode, 429);
    assert.strictEqual(JSON.parse(sixth.body).errorCode, 'OTP_RATE_LIMITED');
    assert.ok(JSON.parse(sixth.body).retryAfterSeconds > 0);
  });

  it('7. selects SMS when enabled & verified, falls back ONCE to Email on failure (recording errorCode), and downgrades to Email when OTP_SMS_DAILY_LIMIT is reached', async () => {
    process.env.OTP_SMS_ENABLED = 'true';
    process.env.OTP_SMS_DAILY_LIMIT = '2';

    // Reset today's SMS quota before testing daily limit
    await prisma.otpDailyQuota.deleteMany({ where: { day: todayUtc } });

    const verifiedUser = await createTestUser({
      phoneE164: '+249912345678',
      phoneVerifiedAt: new Date(),
    });
    const unverifiedUser = await createTestUser({
      phoneE164: '+249912345679',
      phoneVerifiedAt: null,
    });
    const ip = nextTestIp();

    // A) Unverified phone on LOGIN_DEVICE must use EMAIL (not SMS)
    const unverifiedLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: ip,
      payload: {
        username: unverifiedUser.username,
        password: unverifiedUser.password,
        deviceFingerprint: 'fp-unverified-sms',
      },
    });
    assert.strictEqual(unverifiedLogin.statusCode, 200);
    assert.strictEqual(JSON.parse(unverifiedLogin.body).data.channel, OTP_CHANNELS.EMAIL);
    assert.strictEqual(mockSms.sentMessages.length, 0);

    // B) Verified phone -> uses SMS (#1 of daily limit 2)
    const smsLogin1 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: ip,
      payload: {
        username: verifiedUser.username,
        password: verifiedUser.password,
        deviceFingerprint: 'fp-sms-1',
      },
    });
    assert.strictEqual(smsLogin1.statusCode, 200);
    const smsBody1 = JSON.parse(smsLogin1.body).data;
    assert.strictEqual(smsBody1.channel, OTP_CHANNELS.SMS);
    assert.strictEqual(smsBody1.phoneMasked, '+*********678');
    assert.strictEqual(mockSms.sentMessages.length, 1);

    // C) SMS failure -> single fallback to EMAIL (does NOT retry SMS) & logs raw errorCode in otp_events
    await prisma.loginOtp.updateMany({
      where: { userId: verifiedUser.userId },
      data: { createdAt: new Date(Date.now() - 90 * 1000) },
    });
    mockSms.failNextSend('HTTP_502');
    const fallbackRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/resend-device-otp',
      remoteAddress: ip,
      payload: { tempToken: smsBody1.tempToken },
    });
    assert.strictEqual(fallbackRes.statusCode, 200);
    assert.strictEqual(JSON.parse(fallbackRes.body).channel, OTP_CHANNELS.EMAIL);
    assert.strictEqual(mockSms.sentMessages.length, 1, 'Failed SMS attempt not added');

    // D) SMS succeeds again (#2 of daily limit 2)
    await prisma.loginOtp.updateMany({
      where: { userId: verifiedUser.userId },
      data: { createdAt: new Date(Date.now() - 90 * 1000) },
    });
    const smsRes2 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/resend-device-otp',
      remoteAddress: ip,
      payload: { tempToken: smsBody1.tempToken },
    });
    assert.strictEqual(smsRes2.statusCode, 200);
    assert.strictEqual(JSON.parse(smsRes2.body).channel, OTP_CHANNELS.SMS);
    assert.strictEqual(mockSms.sentMessages.length, 2);

    // E) Independent SMS daily limit (2) reached -> next send MUST downgrade to EMAIL without calling SMS
    await prisma.loginOtp.updateMany({
      where: { userId: verifiedUser.userId },
      data: { createdAt: new Date(Date.now() - 90 * 1000) },
    });
    const dailyCapRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/resend-device-otp',
      remoteAddress: ip,
      payload: { tempToken: smsBody1.tempToken },
    });
    assert.strictEqual(dailyCapRes.statusCode, 200);
    assert.strictEqual(JSON.parse(dailyCapRes.body).channel, OTP_CHANNELS.EMAIL);
    assert.strictEqual(mockSms.sentMessages.length, 2, 'SMS must NOT be called past daily limit');

    // F) Verify otp_events recorded raw sanitized errorCode and NEVER store full phone or OTP codes
    const events = await prisma.otpEvent.findMany({
      where: { userId: verifiedUser.userId },
    });
    assert.ok(events.length >= 4);
    const failedSmsEvent = events.find(
      (ev) => ev.channel === OTP_CHANNELS.SMS && ev.outcome === 'FAILED'
    );
    assert.ok(failedSmsEvent, 'Failed SMS event must be recorded');
    assert.strictEqual(failedSmsEvent.errorCode, 'HTTP_502');
    for (const ev of events) {
      if (ev.phoneE164) {
        assert.strictEqual(ev.phoneE164, '+*********678', 'Phone in otp_events must be masked to last 3 digits');
        assert.ok(!ev.phoneE164.includes('249912345'));
      }
      const serialized = JSON.stringify(ev);
      for (const msg of mockSms.sentMessages) {
        assert.ok(!serialized.includes(msg.code), 'OTP code must NEVER appear in otp_events');
      }
    }
  });

  // --------------------------------------------------------------------------
  // 5. 5-Minute Expiry & Legacy Bcrypt Verification
  // --------------------------------------------------------------------------
  it('8. rejects OTP after 5 minutes and verifies legacy bcrypt OTPs before expiry', async () => {
    const user = await createTestUser();
    const ip = nextTestIp();

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: ip,
      payload: {
        username: user.username,
        password: user.password,
        deviceFingerprint: 'fp-expiry-1',
      },
    });
    const tempToken = JSON.parse(loginRes.body).data.tempToken as string;
    const hmacCode = emailService.sent[0]!.code;

    // Backdate expiresAt to simulate >5 minutes elapsed
    await prisma.loginOtp.updateMany({
      where: { userId: user.userId },
      data: { expiresAt: new Date(Date.now() - 1000) },
    });

    const expiredRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      remoteAddress: ip,
      payload: {
        tempToken,
        otpCode: hmacCode,
        deviceFingerprint: 'fp-expiry-1',
      },
    });
    assert.strictEqual(expiredRes.statusCode, 400);
    assert.strictEqual(JSON.parse(expiredRes.body).errorCode, 'INVALID_OR_EXPIRED_OTP');

    // Plant a legacy bcrypt OTP (salt = null) and verify it still works!
    const legacyCode = '592841';
    await prisma.loginOtp.create({
      data: {
        userId: user.userId,
        otpHash: await bcrypt.hash(legacyCode, 10),
        salt: null,
        expiresAt: new Date(Date.now() + 4 * 60 * 1000),
        used: false,
      },
    });

    const legacyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-device-otp',
      remoteAddress: ip,
      payload: {
        tempToken,
        otpCode: legacyCode,
        deviceFingerprint: 'fp-expiry-1',
      },
    });
    assert.strictEqual(legacyRes.statusCode, 200);
    assert.ok(JSON.parse(legacyRes.body).data.token);
  });

  // --------------------------------------------------------------------------
  // 6. Registration Phone Normalization (REQUIRE_PHONE_ON_REGISTER)
  // --------------------------------------------------------------------------
  it('9. normalizes phone on /auth/register, rejects invalid/missing phone when REQUIRE_PHONE_ON_REGISTER=true, and allows missing by default (false)', async () => {
    const ts = Date.now();

    // Explicitly enable REQUIRE_PHONE_ON_REGISTER=true -> missing phone rejected with 400 INVALID_PHONE
    process.env.REQUIRE_PHONE_ON_REGISTER = 'true';
    const missingRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        networkName: 'شبكة اختبار هاتف 1',
        adminFullName: 'مستخدم اختبار',
        username: `nophone_${ts}`,
        email: `nophone_${ts}@jalsah.test`,
        password: 'ValidPassword123!',
      },
    });
    assert.strictEqual(missingRes.statusCode, 400);
    assert.strictEqual(JSON.parse(missingRes.body).errorCode, 'INVALID_PHONE');

    // Invalid phone rejected with 400 INVALID_PHONE
    const invalidRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        networkName: 'شبكة اختبار هاتف 2',
        adminFullName: 'مستخدم اختبار',
        username: `badphone_${ts}`,
        email: `badphone_${ts}@jalsah.test`,
        password: 'ValidPassword123!',
        phone: '0512345678',
      },
    });
    assert.strictEqual(invalidRes.statusCode, 400);
    assert.strictEqual(JSON.parse(invalidRes.body).errorCode, 'INVALID_PHONE');

    // Valid Sudanese local phone '0912345678' -> normalized to '+249912345678'
    const validRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        networkName: 'شبكة اختبار هاتف 3',
        adminFullName: 'مستخدم اختبار',
        username: `goodphone_${ts}`,
        email: `goodphone_${ts}@jalsah.test`,
        password: 'ValidPassword123!',
        phone: '0912345678',
      },
    });
    assert.strictEqual(validRes.statusCode, 201);
    const validBody = JSON.parse(validRes.body).data;
    createdTenantIds.push(validBody.tenant.id);
    createdUserIds.push(validBody.user.id);
    assert.strictEqual(validBody.user.phone, '+249912345678');
    assert.strictEqual(validBody.user.phoneE164, '+249912345678');

    // REQUIRE_PHONE_ON_REGISTER=false -> missing phone allowed, but invalid phone STILL rejected
    process.env.REQUIRE_PHONE_ON_REGISTER = 'false';

    const stillBadRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        networkName: 'شبكة اختبار هاتف 4',
        adminFullName: 'مستخدم اختبار',
        username: `stillbad_${ts}`,
        email: `stillbad_${ts}@jalsah.test`,
        password: 'ValidPassword123!',
        phone: 'not-a-phone',
      },
    });
    assert.strictEqual(stillBadRes.statusCode, 400);
    assert.strictEqual(JSON.parse(stillBadRes.body).errorCode, 'INVALID_PHONE');

    const optionalRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        networkName: 'شبكة اختبار هاتف 5',
        adminFullName: 'مستخدم اختبار',
        username: `optphone_${ts}`,
        email: `optphone_${ts}@jalsah.test`,
        password: 'ValidPassword123!',
      },
    });
    assert.strictEqual(optionalRes.statusCode, 201);
    const optBody = JSON.parse(optionalRes.body).data;
    createdTenantIds.push(optBody.tenant.id);
    createdUserIds.push(optBody.user.id);
    assert.strictEqual(optBody.user.phone, null);
  });

  // --------------------------------------------------------------------------
  // 7. Authenticated /auth/phone/send-otp & /auth/phone/verify
  // --------------------------------------------------------------------------
  it('10. verifies profile phone via authenticated /auth/phone/send-otp and /auth/phone/verify', async () => {
    process.env.OTP_SMS_ENABLED = 'true';
    const user = await createTestUser({ phoneE164: null, phoneVerifiedAt: null });
    const ip = nextTestIp();
    const token = signToken({
      userId: user.userId,
      tenantId: user.tenantId,
      role: 'TENANT_ADMIN',
    });

    // Unauthenticated call is rejected with 401
    const unauth = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/send-otp',
      remoteAddress: ip,
      payload: { phone: '0912345678' },
    });
    assert.strictEqual(unauth.statusCode, 401);

    // Invalid phone rejected with 400 INVALID_PHONE
    const badPhone = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/send-otp',
      remoteAddress: ip,
      headers: { authorization: `Bearer ${token}` },
      payload: { phone: '123' },
    });
    assert.strictEqual(badPhone.statusCode, 400);
    assert.strictEqual(JSON.parse(badPhone.body).errorCode, 'INVALID_PHONE');

    // Valid Sudanese phone -> sends OTP via MockSmsProvider
    const sendRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/send-otp',
      remoteAddress: ip,
      headers: { authorization: `Bearer ${token}` },
      payload: { phone: '0912345678' },
    });
    assert.strictEqual(sendRes.statusCode, 200);
    const sendBody = JSON.parse(sendRes.body).data;
    assert.strictEqual(sendBody.channel, OTP_CHANNELS.SMS);
    assert.strictEqual(sendBody.phoneMasked, '+*********678');
    assert.strictEqual(mockSms.sentMessages.length, 1);
    const code = mockSms.sentMessages[0]!.code;

    // Verifying against a DIFFERENT phone fails
    const wrongPhoneRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/verify',
      remoteAddress: ip,
      headers: { authorization: `Bearer ${token}` },
      payload: { phone: '0999999999', otpCode: code },
    });
    assert.strictEqual(wrongPhoneRes.statusCode, 400);
    assert.strictEqual(JSON.parse(wrongPhoneRes.body).errorCode, 'INVALID_OR_EXPIRED_OTP');

    // Verifying with correct phone & code marks user.phoneE164 & phoneVerifiedAt
    const verifyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/verify',
      remoteAddress: ip,
      headers: { authorization: `Bearer ${token}` },
      payload: { phone: '0912345678', otpCode: code },
    });
    assert.strictEqual(verifyRes.statusCode, 200);
    const verifyBody = JSON.parse(verifyRes.body).data;
    assert.strictEqual(verifyBody.phoneE164, '+249912345678');
    assert.ok(verifyBody.phoneVerifiedAt);

    // Check /auth/me reflects verified phone
    const meRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/me',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.strictEqual(meRes.statusCode, 200);
    const meBody = JSON.parse(meRes.body).data;
    assert.strictEqual(meBody.phoneE164, '+249912345678');
    assert.ok(meBody.phoneVerifiedAt);

    // Reusing the same code fails
    const reuse = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/phone/verify',
      remoteAddress: ip,
      headers: { authorization: `Bearer ${token}` },
      payload: { phone: '0912345678', otpCode: code },
    });
    assert.strictEqual(reuse.statusCode, 400);
    assert.strictEqual(JSON.parse(reuse.body).errorCode, 'INVALID_OR_EXPIRED_OTP');
  });

  // --------------------------------------------------------------------------
  // 8. Anti-Enumeration Check
  // --------------------------------------------------------------------------
  it('11. returns identical responses for existing and non-existent accounts on forgot-password and reset-password', async () => {
    const user = await createTestUser();
    const ip1 = nextTestIp();
    const ip2 = nextTestIp();

    const forgotExist = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      remoteAddress: ip1,
      payload: { email: user.email },
    });
    const forgotGhost = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/forgot-password',
      remoteAddress: ip2,
      payload: { email: 'does_not_exist_12345@jalsah.test' },
    });
    assert.strictEqual(forgotExist.statusCode, forgotGhost.statusCode);
    assert.deepStrictEqual(JSON.parse(forgotExist.body), JSON.parse(forgotGhost.body));

    const resetExistWrong = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      remoteAddress: ip1,
      payload: {
        email: user.email,
        otpCode: '000000',
        newPassword: 'AnotherStrongPassword1!',
      },
    });
    const resetGhost = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/reset-password',
      remoteAddress: ip2,
      payload: {
        email: 'does_not_exist_12345@jalsah.test',
        otpCode: '000000',
        newPassword: 'AnotherStrongPassword1!',
      },
    });
    assert.strictEqual(resetExistWrong.statusCode, resetGhost.statusCode);
    assert.deepStrictEqual(JSON.parse(resetExistWrong.body), JSON.parse(resetGhost.body));
  });
});
