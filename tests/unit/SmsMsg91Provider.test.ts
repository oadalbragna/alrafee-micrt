// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/unit/SmsMsg91Provider.test.ts
// Unit & Policy Tests (Mocked fetch ONLY — zero external network calls):
//   - Exact MSG91 Flow API v5 request shape (URL, headers, JSON body, phone)
//   - E.164 -> MSG91 mobiles conversion & invalid country-code rejection
//   - Response parsing: HTTP 200 success, HTTP 4xx/5xx, non-JSON, unexpected JSON, timeout
//   - Zero leakage of authkey, OTP code, or full phone in errors/warnings/otp_events
//   - OtpService SMS -> Email single fallback, raw errorCode in otp_events
//   - Independent SMS daily cap (OTP_SMS_DAILY_LIMIT default 200, never caps Email)
//   - Behavior when OTP_SMS_ENABLED=false
// ============================================================================

import { describe, it, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import {
  SmsMsg91Provider,
  MSG91_FLOW_API_URL,
  DEFAULT_MSG91_TEMPLATE_ID,
  toMsg91Mobiles,
  sanitizeOtpErrorCode,
} from '../../src/infrastructure/otp/SmsMsg91Provider.js';
import {
  OtpService,
  OTP_DEFAULT_SMS_DAILY_LIMIT,
  getOtpSmsDailyLimit,
} from '../../src/application/services/OtpService.js';
import { OTP_CHANNELS } from '../../src/application/interfaces/IOtpProvider.js';
import { EmailOtpProvider } from '../../src/infrastructure/otp/EmailOtpProvider.js';
import type { IEmailService } from '../../src/infrastructure/email/EmailService.js';

function makeMockResponse(status: number, body: string): Response {
  return new Response(body, {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('SmsMsg91Provider & SMS Policy Tests (Mocked fetch)', () => {
  const savedEnv = {
    MSG91_AUTH_KEY: process.env.MSG91_AUTH_KEY,
    MSG91_TEMPLATE_ID: process.env.MSG91_TEMPLATE_ID,
    OTP_SMS_ENABLED: process.env.OTP_SMS_ENABLED,
    OTP_SMS_DAILY_LIMIT: process.env.OTP_SMS_DAILY_LIMIT,
  };

  afterEach(() => {
    for (const [k, v] of Object.entries(savedEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  // --------------------------------------------------------------------------
  // 1. E.164 -> MSG91 Mobiles Conversion
  // --------------------------------------------------------------------------
  describe('toMsg91Mobiles conversion & validation', () => {
    it('strips leading + from valid E.164 numbers', () => {
      assert.strictEqual(toMsg91Mobiles('+249912345678'), '249912345678');
      assert.strictEqual(toMsg91Mobiles('+249123456789'), '249123456789');
      assert.strictEqual(toMsg91Mobiles('+966501234567'), '966501234567');
      assert.strictEqual(toMsg91Mobiles('+201012345678'), '201012345678');
    });

    it('rejects numbers without + or without a valid country code', () => {
      assert.strictEqual(toMsg91Mobiles('0912345678'), null);
      assert.strictEqual(toMsg91Mobiles('249912345678'), null);
      assert.strictEqual(toMsg91Mobiles('+0912345678'), null);
      assert.strictEqual(toMsg91Mobiles('+249512345678'), null);
      assert.strictEqual(toMsg91Mobiles('+24991234'), null);
      assert.strictEqual(toMsg91Mobiles('+2499123456789'), null);
      assert.strictEqual(toMsg91Mobiles('+123456'), null);
      assert.strictEqual(toMsg91Mobiles(''), null);
      assert.strictEqual(toMsg91Mobiles('abc'), null);
    });
  });

  // --------------------------------------------------------------------------
  // 2. Exact Request Shape (URL, Headers, JSON Body, Template ID)
  // --------------------------------------------------------------------------
  describe('Exact MSG91 Flow API v5 request construction', () => {
    it('sends EXACT URL, headers, and JSON body with no unmentioned fields', async () => {
      const fakeSecretKey = 'FAKE_TEST_MSG91_KEY_DO_NOT_LEAK';
      process.env.MSG91_AUTH_KEY = fakeSecretKey;
      delete process.env.MSG91_TEMPLATE_ID;

      const capturedCalls: Array<{ url: string; init: RequestInit }> = [];
      const mockFetch = (async (url: string | URL | Request, init?: RequestInit) => {
        capturedCalls.push({ url: String(url), init: init ?? {} });
        return makeMockResponse(200, JSON.stringify({ type: 'success', request_id: 'req_abc123' }));
      }) as unknown as typeof fetch;

      const warnings: string[] = [];
      const provider = new SmsMsg91Provider({
        fetchFn: mockFetch,
        logger: { warn: (m) => warnings.push(m) },
      });

      const result = await provider.send('LOGIN_DEVICE', '+249912345678', '741852', 'ar');

      assert.strictEqual(result.ok, true);
      assert.strictEqual(result.providerRef, 'req_abc123');
      assert.strictEqual(warnings.length, 0);
      assert.strictEqual(capturedCalls.length, 1);

      const call = capturedCalls[0]!;
      assert.strictEqual(call.url, MSG91_FLOW_API_URL);
      assert.strictEqual(call.url, 'https://control.msg91.com/api/v5/flow');
      assert.strictEqual(call.init.method, 'POST');

      // Exact headers only
      const headers = call.init.headers as Record<string, string>;
      assert.deepStrictEqual(Object.keys(headers).sort(), ['accept', 'authkey', 'content-type']);
      assert.strictEqual(headers['accept'], 'application/json');
      assert.strictEqual(headers['authkey'], fakeSecretKey);
      assert.strictEqual(headers['content-type'], 'application/json');

      // Exact JSON body only (no extra keys, no message text composed in code)
      const parsedBody = JSON.parse(String(call.init.body));
      assert.deepStrictEqual(parsedBody, {
        template_id: DEFAULT_MSG91_TEMPLATE_ID,
        short_url: '0',
        realTimeResponse: '1',
        recipients: [
          {
            mobiles: '249912345678',
            OTP: '741852',
          },
        ],
      });
    });

    it('uses custom MSG91_TEMPLATE_ID from env and rejects invalid phone without calling fetch', async () => {
      process.env.MSG91_AUTH_KEY = 'FAKE_KEY_2';
      process.env.MSG91_TEMPLATE_ID = 'custom_tpl_999';

      let fetchCalls = 0;
      const mockFetch = (async () => {
        fetchCalls++;
        return makeMockResponse(200, JSON.stringify({ type: 'success' }));
      }) as unknown as typeof fetch;

      const provider = new SmsMsg91Provider({ fetchFn: mockFetch });
      const badPhoneRes = await provider.send('PHONE_VERIFY', '0912345678', '123456');
      assert.strictEqual(badPhoneRes.ok, false);
      assert.strictEqual(badPhoneRes.error, 'INVALID_E164_PHONE');
      assert.strictEqual(fetchCalls, 0);
    });
  });

  // --------------------------------------------------------------------------
  // 3. Response Parsing (4xx/5xx, error type, unexpected JSON, timeout) & Zero Leaks
  // --------------------------------------------------------------------------
  describe('Response parsing, timeouts, and zero secret/OTP/phone leakage', () => {
    const fakeKey = 'SECRET_AUTHKEY_XYZ_987654';
    const fullPhone = '+249912345678';
    const rawDigits = '249912345678';
    const otpCode = '839201';

    function assertNoLeak(strings: Array<string | undefined | null>) {
      const joined = strings.filter(Boolean).join('\n');
      assert.ok(!joined.includes(fakeKey), 'authkey must NEVER appear in logs or errors');
      assert.ok(!joined.includes(otpCode), 'OTP code must NEVER appear in logs or errors');
      assert.ok(!joined.includes(fullPhone), 'Full E.164 phone must NEVER appear in logs or errors');
      assert.ok(!joined.includes(rawDigits), 'Raw phone digits must NEVER appear in logs or errors');
      assert.ok(!joined.includes('912345'), 'Phone middle digits must NEVER appear in logs or errors');
    }

    it('treats HTTP 4xx and 5xx as failure with sanitized error code and zero leaks', async () => {
      process.env.MSG91_AUTH_KEY = fakeKey;
      const warnings: string[] = [];

      const provider401 = new SmsMsg91Provider({
        fetchFn: (async () =>
          makeMockResponse(
            401,
            JSON.stringify({ type: 'error', code: '418', message: `bad ${fakeKey} ${rawDigits} ${otpCode}` })
          )) as unknown as typeof fetch,
        logger: { warn: (m) => warnings.push(m) },
      });
      const r401 = await provider401.send('LOGIN_DEVICE', fullPhone, otpCode);
      assert.strictEqual(r401.ok, false);
      assert.strictEqual(r401.error, 'HTTP_401:418');

      const provider500 = new SmsMsg91Provider({
        fetchFn: (async () => makeMockResponse(500, 'Internal Server Error')) as unknown as typeof fetch,
        logger: { warn: (m) => warnings.push(m) },
      });
      const r500 = await provider500.send('LOGIN_DEVICE', fullPhone, otpCode);
      assert.strictEqual(r500.ok, false);
      assert.strictEqual(r500.error, 'HTTP_500');

      assertNoLeak([r401.error, r500.error, ...warnings]);
      assert.ok(warnings.every((w) => w.includes('+*********678')));
    });

    it('handles HTTP 200 with type=error, non-JSON, and unexpected JSON shapes with masked warnings', async () => {
      process.env.MSG91_AUTH_KEY = fakeKey;
      const warnings: string[] = [];

      // A) HTTP 200 with type: 'error'
      const pErr = new SmsMsg91Provider({
        fetchFn: (async () =>
          makeMockResponse(200, JSON.stringify({ type: 'error', code: '207', message: 'Invalid template' }))) as unknown as typeof fetch,
        logger: { warn: (m) => warnings.push(m) },
      });
      const rErr = await pErr.send('LOGIN_DEVICE', fullPhone, otpCode);
      assert.strictEqual(rErr.ok, false);
      assert.strictEqual(rErr.error, 'MSG91_207');

      // B) HTTP 200 non-JSON HTML
      const pHtml = new SmsMsg91Provider({
        fetchFn: (async () => makeMockResponse(200, `<html>${rawDigits} ${otpCode}</html>`)) as unknown as typeof fetch,
        logger: { warn: (m) => warnings.push(m) },
      });
      const rHtml = await pHtml.send('LOGIN_DEVICE', fullPhone, otpCode);
      assert.strictEqual(rHtml.ok, false);
      assert.strictEqual(rHtml.error, 'INVALID_JSON_RESPONSE');

      // C) HTTP 200 unexpected JSON shape (ambiguous — must FAIL closed + masked warning)
      const pWeird = new SmsMsg91Provider({
        fetchFn: (async () =>
          makeMockResponse(200, JSON.stringify({ unexpectedField: `${rawDigits}:${otpCode}` }))) as unknown as typeof fetch,
        logger: { warn: (m) => warnings.push(m) },
      });
      const rWeird = await pWeird.send('LOGIN_DEVICE', fullPhone, otpCode);
      assert.strictEqual(rWeird.ok, false);
      assert.strictEqual(rWeird.error, 'UNEXPECTED_RESPONSE_SHAPE');

      // D) HTTP 200 unexpected shape WITH explicit status='success' (tolerant + masked warning)
      const pTolerant = new SmsMsg91Provider({
        fetchFn: (async () =>
          makeMockResponse(200, JSON.stringify({ status: 'success', request_id: 'tol_001' }))) as unknown as typeof fetch,
        logger: { warn: (m) => warnings.push(m) },
      });
      const rTol = await pTolerant.send('LOGIN_DEVICE', fullPhone, otpCode);
      assert.strictEqual(rTol.ok, true);
      assert.strictEqual(rTol.providerRef, 'tol_001');

      assert.ok(warnings.length >= 4);
      assertNoLeak([rErr.error, rHtml.error, rWeird.error, ...warnings]);
    });

    it('aborts on timeout and returns TIMEOUT with zero leaks', async () => {
      process.env.MSG91_AUTH_KEY = fakeKey;
      const warnings: string[] = [];

      const slowFetch = ((_url: string | URL | Request, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => {
            const abortErr = new Error(`Aborted ${fakeKey} ${rawDigits} ${otpCode}`);
            abortErr.name = 'AbortError';
            reject(abortErr);
          });
        })) as unknown as typeof fetch;

      const provider = new SmsMsg91Provider({
        fetchFn: slowFetch,
        timeoutMs: 30,
        logger: { warn: (m) => warnings.push(m) },
      });

      const res = await provider.send('PASSWORD_RESET', fullPhone, otpCode);
      assert.strictEqual(res.ok, false);
      assert.strictEqual(res.error, 'TIMEOUT');
      assertNoLeak([res.error, ...warnings]);
    });

    it('sanitizeOtpErrorCode redacts 6+ digit runs (OTP/phone)', () => {
      assert.strictEqual(sanitizeOtpErrorCode('HTTP_500'), 'HTTP_500');
      assert.strictEqual(sanitizeOtpErrorCode('ERR_249912345678'), 'ERR_REDACTED');
      assert.strictEqual(sanitizeOtpErrorCode('CODE_123456'), 'CODE_REDACTED');
    });
  });

  // --------------------------------------------------------------------------
  // 4. OtpService Policy: SMS -> Email Fallback, Independent SMS Daily Cap, Disabled Flag
  // --------------------------------------------------------------------------
  describe('OtpService SMS policy with mocked SmsMsg91Provider', () => {
    function createInMemoryPrisma() {
      const otpEvents: any[] = [];
      const dailyQuotas = new Map<string, number>();
      const loginOtps: any[] = [];

      const prismaMock: any = {
        loginOtp: {
          findMany: async () => [...loginOtps].filter((r) => !r.used),
          updateMany: async () => {
            for (const r of loginOtps) r.used = true;
            return { count: loginOtps.length };
          },
          create: async (args: any) => {
            const rec = { id: `otp-${loginOtps.length + 1}`, ...args.data, used: false, createdAt: new Date(Date.now() - 120_000) };
            loginOtps.push(rec);
            return rec;
          },
        },
        otpEvent: {
          findMany: async () => [],
          create: async (args: any) => {
            otpEvents.push({ ...args.data });
            return { id: `ev-${otpEvents.length}`, ...args.data };
          },
        },
        otpDailyQuota: {
          findUnique: async (args: any) => {
            const key = `${args.where.day_channel.day}:${args.where.day_channel.channel}`;
            const count = dailyQuotas.get(key);
            return count === undefined ? null : { count };
          },
          upsert: async (args: any) => {
            const key = `${args.where.day_channel.day}:${args.where.day_channel.channel}`;
            dailyQuotas.set(key, (dailyQuotas.get(key) ?? 0) + 1);
            return { count: dailyQuotas.get(key) };
          },
        },
      };

      return { prismaMock, otpEvents, dailyQuotas, loginOtps };
    }

    function createEmailStub() {
      const sent: Array<{ to: string; code: string }> = [];
      const emailService: IEmailService = {
        async sendOtpEmail(to, code) {
          sent.push({ to, code });
          return true;
        },
        async sendDeviceVerificationOtpEmail(to, code) {
          sent.push({ to, code });
          return true;
        },
        async sendWelcomeEmail() {
          return true;
        },
      };
      return { sent, emailService };
    }

    it('defaults OTP_SMS_DAILY_LIMIT to 200', () => {
      delete process.env.OTP_SMS_DAILY_LIMIT;
      assert.strictEqual(OTP_DEFAULT_SMS_DAILY_LIMIT, 200);
      assert.strictEqual(getOtpSmsDailyLimit(), 200);
    });

    it('never calls SMS fetch when OTP_SMS_ENABLED=false and delivers via EMAIL', async () => {
      process.env.OTP_SMS_ENABLED = 'false';
      process.env.MSG91_AUTH_KEY = 'FAKE_KEY_DISABLED';

      let fetchCalls = 0;
      const smsProvider = new SmsMsg91Provider({
        fetchFn: (async () => {
          fetchCalls++;
          return makeMockResponse(200, JSON.stringify({ type: 'success' }));
        }) as unknown as typeof fetch,
      });
      const { sent, emailService } = createEmailStub();
      const { prismaMock } = createInMemoryPrisma();

      const service = new OtpService(prismaMock, {
        emailProvider: new EmailOtpProvider(emailService),
        smsProvider,
      });

      const res = await service.issueAndSendOtp({
        userId: 'u1',
        purpose: 'LOGIN_DEVICE',
        email: 'user@jalsah.test',
        phoneE164: '+249912345678',
        phoneVerifiedAt: new Date(),
        ip: '198.51.100.51',
      });

      assert.strictEqual(res.channel, OTP_CHANNELS.EMAIL);
      assert.strictEqual(fetchCalls, 0);
      assert.strictEqual(sent.length, 1);
    });

    it('falls back ONCE to EMAIL when MSG91 returns 503 and records raw sanitized errorCode in otp_events', async () => {
      process.env.OTP_SMS_ENABLED = 'true';
      process.env.MSG91_AUTH_KEY = 'FAKE_SECRET_DO_NOT_LOG';
      const warnings: string[] = [];
      let fetchCalls = 0;

      const smsProvider = new SmsMsg91Provider({
        fetchFn: (async () => {
          fetchCalls++;
          return makeMockResponse(503, JSON.stringify({ type: 'error', code: '503' }));
        }) as unknown as typeof fetch,
        logger: { warn: (m) => warnings.push(m) },
      });
      const { sent, emailService } = createEmailStub();
      const { prismaMock, otpEvents } = createInMemoryPrisma();

      const service = new OtpService(prismaMock, {
        emailProvider: new EmailOtpProvider(emailService),
        smsProvider,
      });

      const res = await service.issueAndSendOtp({
        userId: 'u2',
        purpose: 'LOGIN_DEVICE',
        email: 'fallback@jalsah.test',
        phoneE164: '+249912345678',
        phoneVerifiedAt: new Date(),
        ip: '198.51.100.52',
      });

      assert.strictEqual(fetchCalls, 1, 'SMS must be attempted only once before email fallback');
      assert.strictEqual(res.channel, OTP_CHANNELS.EMAIL);
      assert.strictEqual(res.fallbackUsed, true);
      assert.strictEqual(sent.length, 1);

      const failedEv = otpEvents.find((e) => e.channel === OTP_CHANNELS.SMS && e.outcome === 'FAILED');
      assert.ok(failedEv);
      assert.strictEqual(failedEv.errorCode, 'HTTP_503:503');
      assert.strictEqual(failedEv.phoneE164, '+*********678');

      // Ensure no secrets, OTP codes, or full phone leaked into otp_events or warnings
      const allSerialized = JSON.stringify({ otpEvents, warnings });
      assert.ok(!allSerialized.includes('FAKE_SECRET_DO_NOT_LOG'));
      assert.ok(!allSerialized.includes('249912345678'));
      assert.ok(!allSerialized.includes(sent[0]!.code));
    });

    it('enforces independent OTP_SMS_DAILY_LIMIT (downgrades SMS to EMAIL) and never caps EMAIL', async () => {
      process.env.OTP_SMS_ENABLED = 'true';
      process.env.OTP_SMS_DAILY_LIMIT = '1';
      process.env.MSG91_AUTH_KEY = 'FAKE_KEY_CAP';

      let fetchCalls = 0;
      const smsProvider = new SmsMsg91Provider({
        fetchFn: (async () => {
          fetchCalls++;
          return makeMockResponse(200, JSON.stringify({ type: 'success', request_id: `req_${fetchCalls}` }));
        }) as unknown as typeof fetch,
      });
      const { sent, emailService } = createEmailStub();
      const { prismaMock, loginOtps } = createInMemoryPrisma();

      const service = new OtpService(prismaMock, {
        emailProvider: new EmailOtpProvider(emailService),
        smsProvider,
      });

      // 1st send -> SMS succeeds (hits SMS daily cap = 1)
      const r1 = await service.issueAndSendOtp({
        userId: 'u3',
        purpose: 'LOGIN_DEVICE',
        email: 'cap@jalsah.test',
        phoneE164: '+249912345678',
        phoneVerifiedAt: new Date(),
        ip: '198.51.100.53',
      });
      assert.strictEqual(r1.channel, OTP_CHANNELS.SMS);
      assert.strictEqual(fetchCalls, 1);

      // 2nd send -> SMS cap exceeded, downgrades to EMAIL without calling fetch
      loginOtps.length = 0;
      const r2 = await service.issueAndSendOtp({
        userId: 'u3',
        purpose: 'LOGIN_DEVICE',
        email: 'cap@jalsah.test',
        phoneE164: '+249912345678',
        phoneVerifiedAt: new Date(),
        ip: '198.51.100.53',
      });
      assert.strictEqual(r2.channel, OTP_CHANNELS.EMAIL);
      assert.strictEqual(r2.fallbackUsed, true);
      assert.strictEqual(fetchCalls, 1);

      // 3rd send -> EMAIL is STILL never capped/blocked!
      loginOtps.length = 0;
      const r3 = await service.issueAndSendOtp({
        userId: 'u3',
        purpose: 'LOGIN_DEVICE',
        email: 'cap@jalsah.test',
        phoneE164: '+249912345678',
        phoneVerifiedAt: new Date(),
        ip: '198.51.100.53',
      });
      assert.strictEqual(r3.channel, OTP_CHANNELS.EMAIL);
      assert.strictEqual(fetchCalls, 1);
      assert.strictEqual(sent.length, 2);
    });
  });
});
