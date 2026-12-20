// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: tests/unit/Msg91WidgetVerifier.test.ts
// Unit Tests: MSG91 OTP Widget verifyAccessToken (strictly mocked fetch)
// ============================================================================

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  MSG91_WIDGET_VERIFY_URL,
  Msg91WidgetVerifier,
  type WidgetFetchLike,
} from '../../src/infrastructure/otp/Msg91WidgetVerifier.js';

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.fake_sig`;
}

describe('Msg91WidgetVerifier (mocked fetch — zero external calls)', () => {
  it('1. builds the exact POST verifyAccessToken request and extracts verified phone from message', async () => {
    let capturedUrl = '';
    let capturedInit: any = null;
    const dummyAuthKey = 'DUMMY_AUTHKEY_UNIT_TEST_999';
    const dummyJwt = makeFakeJwt({ identifier: '249912345678' });

    const mockFetch: WidgetFetchLike = async (url, init) => {
      capturedUrl = url;
      capturedInit = init;
      return {
        status: 200,
        ok: true,
        text: async () =>
          JSON.stringify({
            type: 'success',
            message: '249912345678',
            request_id: 'req-widget-001',
          }),
      };
    };

    const verifier = new Msg91WidgetVerifier({
      authKey: dummyAuthKey,
      fetchFn: mockFetch,
    });

    const result = await verifier.verifyAccessToken(dummyJwt);

    assert.strictEqual(capturedUrl, MSG91_WIDGET_VERIFY_URL);
    assert.strictEqual(capturedInit.method, 'POST');
    assert.strictEqual(capturedInit.headers['Content-Type'], 'application/json');
    assert.deepStrictEqual(JSON.parse(capturedInit.body), {
      authkey: dummyAuthKey,
      'access-token': dummyJwt,
    });

    assert.strictEqual(result.ok, true);
    assert.strictEqual(result.normalizedPhoneE164, '+249912345678');
    assert.strictEqual(result.normalizedEmail, null);
    assert.strictEqual(result.providerRef, 'req-widget-001');
  });

  it('2. falls back to decoding verified JWT payload when MSG91 returns generic success message', async () => {
    const dummyJwt = makeFakeJwt({ email: 'Owner@Jalsah.Test' });
    const mockFetch: FetchLike = async () => ({
      status: 200,
      ok: true,
      text: async () => JSON.stringify({ type: 'success', message: 'Token verified successfully' }),
    });

    const verifier = new Msg91WidgetVerifier({
      authKey: 'DUMMY_KEY',
      fetchFn: mockFetch,
    });

    const result = await verifier.verifyAccessToken(dummyJwt);
    assert.strictEqual(result.ok, true);
    assert.strictEqual(result.normalizedEmail, 'owner@jalsah.test');
    assert.strictEqual(result.normalizedPhoneE164, null);
  });

  it('3. handles failure responses (HTTP 4xx/5xx, type=error, bad JSON, timeout) without leaking secrets', async () => {
    const warnings: string[] = [];
    const secretKey = 'SUPER_SECRET_AUTHKEY_XYZ';
    const secretToken = 'jwt.secret.tokenvalue12345';

    // HTTP 401
    const v401 = new Msg91WidgetVerifier({
      authKey: secretKey,
      fetchFn: async () => ({
        status: 401,
        ok: false,
        text: async () => JSON.stringify({ type: 'error', code: '401', message: 'Invalid authkey' }),
      }),
      warn: (m) => warnings.push(m),
    });
    const r401 = await v401.verifyAccessToken(secretToken);
    assert.strictEqual(r401.ok, false);
    assert.ok(r401.error && !r401.error.includes(secretKey) && !r401.error.includes(secretToken));

    // HTTP 200 with type=error
    const vErr = new Msg91WidgetVerifier({
      authKey: secretKey,
      fetchFn: async () => ({
        status: 200,
        ok: true,
        text: async () => JSON.stringify({ type: 'error', message: 'Invalid access token' }),
      }),
      warn: (m) => warnings.push(m),
    });
    const rErr = await vErr.verifyAccessToken(secretToken);
    assert.strictEqual(rErr.ok, false);

    // Invalid JSON
    const vBadJson = new Msg91WidgetVerifier({
      authKey: secretKey,
      fetchFn: async () => ({
        status: 502,
        ok: false,
        text: async () => '<html>Bad Gateway</html>',
      }),
      warn: (m) => warnings.push(m),
    });
    const rBadJson = await vBadJson.verifyAccessToken(secretToken);
    assert.strictEqual(rBadJson.ok, false);

    // Timeout
    const vTimeout = new Msg91WidgetVerifier({
      authKey: secretKey,
      timeoutMs: 15,
      fetchFn: async (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal?.addEventListener('abort', () => {
            const err = new Error('The operation was aborted');
            err.name = 'AbortError';
            reject(err);
          });
        }),
      warn: (m) => warnings.push(m),
    });
    const rTimeout = await vTimeout.verifyAccessToken(secretToken);
    assert.strictEqual(rTimeout.ok, false);
    assert.strictEqual(rTimeout.error, 'MSG91_WIDGET_TIMEOUT');

    // Verify no secret or token leaked in warnings
    const joined = warnings.join('\n');
    assert.ok(!joined.includes(secretKey));
    assert.ok(!joined.includes(secretToken));
  });

  it('4. returns NOT_CONFIGURED when MSG91_AUTH_KEY is absent', async () => {
    const prev = process.env.MSG91_AUTH_KEY;
    delete process.env.MSG91_AUTH_KEY;
    try {
      const verifier = new Msg91WidgetVerifier({
        fetchFn: async () => {
          throw new Error('Should not be called');
        },
      });
      const res = await verifier.verifyAccessToken('some.jwt.token');
      assert.strictEqual(res.ok, false);
      assert.strictEqual(res.error, 'NOT_CONFIGURED');
    } finally {
      if (prev !== undefined) process.env.MSG91_AUTH_KEY = prev;
    }
  });
});
