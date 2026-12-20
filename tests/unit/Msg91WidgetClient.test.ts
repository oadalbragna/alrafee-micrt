// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/unit/Msg91WidgetClient.test.ts
// Unit Tests: Server-only Msg91WidgetClient (100% mocked fetch — zero network)
//   - Strict host allowlist (control.msg91.com ONLY — anti-SSRF)
//   - Exact sendOtp, retryOtp, verifyOtp, verifyAccessToken, getWidgetProcess
//   - F-01 fail-closed on missing or mismatched identifier in verifyOtpStrict
//   - 8s AbortController timeout & zero secret/PII leakage in warnings/errors
// ============================================================================

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  assertAllowedMsg91Url,
  MSG91_WIDGET_PROCESS_URL,
  MSG91_WIDGET_RETRY_CHANNELS,
  MSG91_WIDGET_RETRY_URL,
  MSG91_WIDGET_SEND_URL,
  MSG91_WIDGET_VERIFY_OTP_URL,
  MSG91_WIDGET_VERIFY_TOKEN_URL,
  Msg91WidgetClient,
  type Msg91WidgetCredentials,
  type Msg91WidgetFetchLike,
} from '../../src/infrastructure/otp/Msg91WidgetClient.js';

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.fake_sig`;
}

const DUMMY_CREDS: Msg91WidgetCredentials = {
  authKey: 'DUMMY_AUTH_KEY_TEST_0001',
  widgetId: 'DUMMY_WIDGET_ID_TEST_0002',
  tokenAuth: 'DUMMY_TOKEN_AUTH_TEST_0003',
};

describe('Msg91WidgetClient (mocked HTTP — zero external calls)', () => {
  it('1. enforces strict control.msg91.com host allowlist (blocks SSRF attempts)', () => {
    const allowed = assertAllowedMsg91Url(MSG91_WIDGET_SEND_URL);
    assert.strictEqual(allowed.hostname, 'control.msg91.com');

    const blockedUrls = [
      'http://control.msg91.com/api/v5/widget/sendOtpMobile', // non-HTTPS
      'https://evil.example.com/api/v5/widget/sendOtpMobile',
      'https://control.msg91.com.evil.com/api/v5/widget/sendOtpMobile',
      'https://127.0.0.1/api/v5/widget/sendOtpMobile',
      'https://169.254.169.254/latest/meta-data/',
      'https://control.msg91.com:8443/api/v5/widget/sendOtpMobile',
      'https://user:pass@control.msg91.com/api/v5/widget/sendOtpMobile',
      'https://control.msg91.com/api/v5/other/endpoint',
      'not-a-url',
    ];

    for (const bad of blockedUrls) {
      assert.throws(() => assertAllowedMsg91Url(bad), /SSRF_BLOCKED/);
    }
  });

  it('2. builds exact sendOtp, retryOtp, and getWidgetProcess requests matching sendotp_flutter_sdk', async () => {
    const calls: Array<{ url: string; method: string; body?: any }> = [];

    const mockFetch: Msg91WidgetFetchLike = async (url, init) => {
      calls.push({
        url,
        method: init.method,
        body: init.body ? JSON.parse(init.body) : undefined,
      });
      if (url.startsWith(MSG91_WIDGET_PROCESS_URL)) {
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', data: { processes: [] } }),
        };
      }
      return {
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ type: 'success', message: 'req_msg91_abc123' }),
      };
    };

    const client = new Msg91WidgetClient({ fetchFn: mockFetch });

    const sendRes = await client.sendOtp({
      credentials: DUMMY_CREDS,
      phoneE164: '+249912345678',
    });
    assert.strictEqual(sendRes.ok, true);
    assert.strictEqual(sendRes.reqId, 'req_msg91_abc123');

    const retryRes = await client.retryOtp({
      credentials: DUMMY_CREDS,
      reqId: 'req_msg91_abc123',
      retryChannel: MSG91_WIDGET_RETRY_CHANNELS.WHATSAPP,
    });
    assert.strictEqual(retryRes.ok, true);

    const procRes = await client.getWidgetProcess({
      credentials: { widgetId: DUMMY_CREDS.widgetId, tokenAuth: DUMMY_CREDS.tokenAuth },
    });
    assert.strictEqual(procRes.ok, true);

    assert.strictEqual(calls.length, 3);
    assert.strictEqual(calls[0]!.url, MSG91_WIDGET_SEND_URL);
    assert.deepStrictEqual(calls[0]!.body, {
      widgetId: DUMMY_CREDS.widgetId,
      tokenAuth: DUMMY_CREDS.tokenAuth,
      identifier: '249912345678',
    });

    assert.strictEqual(calls[1]!.url, MSG91_WIDGET_RETRY_URL);
    assert.deepStrictEqual(calls[1]!.body, {
      widgetId: DUMMY_CREDS.widgetId,
      tokenAuth: DUMMY_CREDS.tokenAuth,
      reqId: 'req_msg91_abc123',
      retryChannel: 12,
    });

    assert.ok(calls[2]!.url.startsWith(MSG91_WIDGET_PROCESS_URL));
    assert.strictEqual(calls[2]!.method, 'GET');
    assert.ok(calls[2]!.url.includes(`widgetId=${DUMMY_CREDS.widgetId}`));
    assert.ok(calls[2]!.url.includes(`tokenAuth=${DUMMY_CREDS.tokenAuth}`));
  });

  it('3. verifyOtpStrict chains verifyOtp -> verifyAccessToken and FAILS CLOSED on missing or mismatched identifier (F-01)', async () => {
    const jwtMatching = makeFakeJwt({ identifier: '249912345678' });
    const jwtMismatched = makeFakeJwt({ identifier: '249999999999' });
    const jwtNoIdentifier = makeFakeJwt({ foo: 'bar' });

    // Case A: Matching identifier -> ok=true
    let step2Called = false;
    const clientMatch = new Msg91WidgetClient({
      fetchFn: async (url, init) => {
        if (url === MSG91_WIDGET_VERIFY_OTP_URL) {
          assert.deepStrictEqual(JSON.parse(init.body!), {
            widgetId: DUMMY_CREDS.widgetId,
            tokenAuth: DUMMY_CREDS.tokenAuth,
            reqId: 'req_1',
            otp: '123456',
          });
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ type: 'success', message: jwtMatching }),
          };
        }
        if (url === MSG91_WIDGET_VERIFY_TOKEN_URL) {
          step2Called = true;
          assert.deepStrictEqual(JSON.parse(init.body!), {
            authkey: DUMMY_CREDS.authKey,
            'access-token': jwtMatching,
          });
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ type: 'success', message: '249912345678' }),
          };
        }
        throw new Error(`Unexpected URL ${url}`);
      },
    });

    const okRes = await clientMatch.verifyOtpStrict({
      credentials: DUMMY_CREDS,
      reqId: 'req_1',
      otp: '123456',
      expectedPhoneE164: '+249912345678',
    });
    assert.strictEqual(okRes.ok, true);
    assert.strictEqual(step2Called, true);
    assert.strictEqual(okRes.normalizedPhoneE164, '+249912345678');

    // Case B: F-01 Missing identifier in verifyAccessToken AND JWT -> MUST FAIL CLOSED
    const clientMissingId = new Msg91WidgetClient({
      fetchFn: async (url) => {
        if (url === MSG91_WIDGET_VERIFY_OTP_URL) {
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ type: 'success', message: jwtNoIdentifier }),
          };
        }
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', message: 'Token verified' }),
        };
      },
    });
    const missingRes = await clientMissingId.verifyOtpStrict({
      credentials: DUMMY_CREDS,
      reqId: 'req_2',
      otp: '123456',
      expectedPhoneE164: '+249912345678',
    });
    assert.strictEqual(missingRes.ok, false);
    assert.strictEqual(missingRes.error, 'MISSING_VERIFIED_IDENTIFIER');

    // Case C: F-01 Mismatched phone identifier -> MUST FAIL CLOSED
    const clientMismatch = new Msg91WidgetClient({
      fetchFn: async (url) => {
        if (url === MSG91_WIDGET_VERIFY_OTP_URL) {
          return {
            status: 200,
            ok: true,
            text: async () => JSON.stringify({ type: 'success', message: jwtMismatched }),
          };
        }
        return {
          status: 200,
          ok: true,
          text: async () => JSON.stringify({ type: 'success', message: '249999999999' }),
        };
      },
    });
    const mismatchRes = await clientMismatch.verifyOtpStrict({
      credentials: DUMMY_CREDS,
      reqId: 'req_3',
      otp: '123456',
      expectedPhoneE164: '+249912345678',
    });
    assert.strictEqual(mismatchRes.ok, false);
    assert.strictEqual(mismatchRes.error, 'IDENTIFIER_MISMATCH');
  });

  it('4. handles timeouts and malformed responses fail-closed without leaking secrets or phones', async () => {
    const warnings: string[] = [];
    const secretCreds: Msg91WidgetCredentials = {
      authKey: 'SUPER_SECRET_AUTH_KEY_XYZ',
      widgetId: 'SECRET_WIDGET_ID_ABC',
      tokenAuth: 'SUPER_SECRET_TOKEN_AUTH_XYZ',
    };

    const clientTimeout = new Msg91WidgetClient({
      timeoutMs: 15,
      warn: (m) => warnings.push(m),
      fetchFn: async (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => {
            const err = new Error('Aborted');
            err.name = 'AbortError';
            reject(err);
          });
        }),
    });
    const timeoutRes = await clientTimeout.sendOtp({
      credentials: secretCreds,
      phoneE164: '+249912345678',
    });
    assert.strictEqual(timeoutRes.ok, false);
    assert.strictEqual(timeoutRes.error, 'MSG91_WIDGET_TIMEOUT');

    const clientBadJson = new Msg91WidgetClient({
      warn: (m) => warnings.push(m),
      fetchFn: async () => ({
        status: 502,
        ok: false,
        text: async () => '<html>Bad Gateway</html>',
      }),
    });
    const badJsonRes = await clientBadJson.getWidgetProcess({
      credentials: { widgetId: secretCreds.widgetId, tokenAuth: secretCreds.tokenAuth },
    });
    assert.strictEqual(badJsonRes.ok, false);

    const allLogs = `${warnings.join('\n')} ${timeoutRes.error} ${badJsonRes.error}`;
    assert.ok(!allLogs.includes(secretCreds.authKey));
    assert.ok(!allLogs.includes(secretCreds.tokenAuth));
    assert.ok(!allLogs.includes('249912345678'));
  });
});
