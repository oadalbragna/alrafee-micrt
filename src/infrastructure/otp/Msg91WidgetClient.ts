// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/otp/Msg91WidgetClient.ts
// Description: Server-only MSG91 OTP Widget HTTP client with strict host
//              allowlist (control.msg91.com ONLY — anti-SSRF), 8s timeout,
//              tolerant JSON parsing, fail-closed verification, and zero secret
//              or PII leakage in logs/errors.
//
// Endpoints verified directly from sendotp_flutter_sdk@0.0.2:
//   - POST https://control.msg91.com/api/v5/widget/sendOtpMobile
//   - POST https://control.msg91.com/api/v5/widget/retryOtp
//   - POST https://control.msg91.com/api/v5/widget/verifyOtp
//   - GET  https://control.msg91.com/api/v5/widget/getWidgetProcess
//   - POST https://control.msg91.com/api/v5/widget/verifyAccessToken
// ============================================================================

import { normalizePhone } from '../../domain/utils/phoneNormalizer.js';
import { sanitizeOtpErrorCode, toMsg91Mobiles } from './SmsMsg91Provider.js';

export const ALLOWED_MSG91_HOST = 'control.msg91.com';
export const MSG91_WIDGET_BASE_URL = `https://${ALLOWED_MSG91_HOST}/api/v5/widget`;
export const MSG91_WIDGET_SEND_URL = `${MSG91_WIDGET_BASE_URL}/sendOtpMobile`;
export const MSG91_WIDGET_RETRY_URL = `${MSG91_WIDGET_BASE_URL}/retryOtp`;
export const MSG91_WIDGET_VERIFY_OTP_URL = `${MSG91_WIDGET_BASE_URL}/verifyOtp`;
export const MSG91_WIDGET_PROCESS_URL = `${MSG91_WIDGET_BASE_URL}/getWidgetProcess`;
export const MSG91_WIDGET_VERIFY_TOKEN_URL = `${MSG91_WIDGET_BASE_URL}/verifyAccessToken`;
export const MSG91_WIDGET_TIMEOUT_MS = 8_000;

/** Retry channel codes documented in sendotp_flutter_sdk@0.0.2 README.md */
export const MSG91_WIDGET_RETRY_CHANNELS = {
  EMAIL: 3,
  VOICE: 4,
  SMS: 11,
  WHATSAPP: 12,
} as const;

export type Msg91WidgetFetchLike = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body?: string | undefined;
    signal?: AbortSignal | undefined;
  }
) => Promise<{ status: number; ok?: boolean; text(): Promise<string> }>;

export interface Msg91WidgetCredentials {
  authKey: string;
  widgetId: string;
  tokenAuth: string;
}

export interface Msg91WidgetSendResponse {
  ok: boolean;
  reqId?: string | undefined;
  accessToken?: string | undefined;
  error?: string | undefined;
}

export interface Msg91WidgetVerifyResponse {
  ok: boolean;
  accessToken?: string | undefined;
  identifier?: string | null | undefined;
  normalizedPhoneE164?: string | null | undefined;
  normalizedEmail?: string | null | undefined;
  providerRef?: string | undefined;
  error?: string | undefined;
}

export interface Msg91WidgetProcessResponse {
  ok: boolean;
  statusCode?: number | undefined;
  error?: string | undefined;
}

export interface IMsg91WidgetClient {
  sendOtp(params: {
    credentials: Msg91WidgetCredentials;
    phoneE164: string;
  }): Promise<Msg91WidgetSendResponse>;

  retryOtp(params: {
    credentials: Msg91WidgetCredentials;
    reqId: string;
    retryChannel?: number | undefined;
  }): Promise<Msg91WidgetSendResponse>;

  verifyOtp(params: {
    credentials: Msg91WidgetCredentials;
    reqId: string;
    otp: string;
  }): Promise<Msg91WidgetVerifyResponse>;

  verifyAccessToken(params: {
    authKey: string;
    accessToken: string;
  }): Promise<Msg91WidgetVerifyResponse>;

  verifyOtpStrict(params: {
    credentials: Msg91WidgetCredentials;
    reqId: string;
    otp: string;
    expectedPhoneE164: string;
  }): Promise<Msg91WidgetVerifyResponse>;

  getWidgetProcess(params: {
    credentials: Pick<Msg91WidgetCredentials, 'widgetId' | 'tokenAuth'>;
  }): Promise<Msg91WidgetProcessResponse>;
}

export interface Msg91WidgetClientOptions {
  fetchFn?: Msg91WidgetFetchLike | undefined;
  timeoutMs?: number | undefined;
  warn?: ((message: string) => void) | undefined;
}

/**
 * Enforces strict SSRF protection: ONLY `https://control.msg91.com/api/v5/widget/...`
 * is permitted. Rejects custom hosts, HTTP, credentials in URL, custom ports, or traversal.
 */
export function assertAllowedMsg91Url(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('SSRF_BLOCKED_INVALID_URL');
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname.toLowerCase() !== ALLOWED_MSG91_HOST ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    !parsed.pathname.startsWith('/api/v5/widget/')
  ) {
    throw new Error('SSRF_BLOCKED_HOST');
  }
  return parsed;
}

function isJwtLike(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  const parts = trimmed.split('.');
  return parts.length === 3 && parts.every((p) => p.length > 0 && /^[A-Za-z0-9_-]+$/.test(p));
}

function tryNormalizeIdentifier(raw: unknown): {
  identifier: string | null;
  normalizedPhoneE164: string | null;
  normalizedEmail: string | null;
} {
  if (typeof raw !== 'string') {
    return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
  }
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    const email = trimmed.toLowerCase();
    return { identifier: email, normalizedPhoneE164: null, normalizedEmail: email };
  }
  const digitsOnly = trimmed.replace(/[\s\-()]/g, '');
  if (/^\+?[1-9]\d{6,14}$/.test(digitsOnly)) {
    const withPlus = digitsOnly.startsWith('+') ? digitsOnly : `+${digitsOnly}`;
    const e164 = normalizePhone(withPlus);
    if (e164) {
      return { identifier: e164, normalizedPhoneE164: e164, normalizedEmail: null };
    }
  }
  return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
}

function extractVerifiedJwtIdentifier(jwtToken: string): {
  identifier: string | null;
  normalizedPhoneE164: string | null;
  normalizedEmail: string | null;
} {
  try {
    const parts = jwtToken.split('.');
    if (parts.length !== 3 || !parts[1]) {
      return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
    }
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64 + '='.repeat((4 - (base64.length % 4)) % 4);
    const decoded = JSON.parse(Buffer.from(padded, 'base64').toString('utf8'));
    if (!decoded || typeof decoded !== 'object') {
      return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
    }
    const obj = decoded as Record<string, unknown>;
    for (const key of ['identifier', 'mobile', 'phone', 'phoneNumber', 'email', 'sub']) {
      const parsed = tryNormalizeIdentifier(obj[key]);
      if (parsed.identifier) return parsed;
    }
  } catch {
    // Ignore malformed JWT payloads
  }
  return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
}

function summarizeResponseShape(payload: unknown): string {
  if (payload === null) return 'null';
  if (Array.isArray(payload)) return `array(len=${payload.length})`;
  if (typeof payload !== 'object') return typeof payload;
  const keys = Object.keys(payload as Record<string, unknown>).slice(0, 10);
  return `object(keys=${keys.join(',')})`;
}

function extractErrorCode(parsed: unknown, fallback: string): string {
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const obj = parsed as Record<string, unknown>;
    for (const key of ['code', 'errorCode', 'error_code', 'type']) {
      const val = obj[key];
      if (typeof val === 'string' || typeof val === 'number') {
        const sanitized = sanitizeOtpErrorCode(`MSG91_WIDGET_${String(val)}`);
        if (sanitized && sanitized !== 'MSG91_WIDGET_ERROR') {
          return sanitized;
        }
      }
    }
  }
  return sanitizeOtpErrorCode(fallback) ?? 'MSG91_WIDGET_FAILED';
}

function isSuccessBody(body: Record<string, unknown>): boolean {
  const typeVal = typeof body.type === 'string' ? body.type.trim().toLowerCase() : null;
  if (typeVal === 'success') return true;
  if (typeVal === null && body.success === true) return true;
  return false;
}

export class Msg91WidgetClient implements IMsg91WidgetClient {
  private readonly fetchFn: Msg91WidgetFetchLike;
  private readonly timeoutMs: number;
  private readonly warn: (message: string) => void;

  constructor(options: Msg91WidgetClientOptions = {}) {
    this.fetchFn = options.fetchFn ?? ((url: string, init) => fetch(url, init as any));
    this.timeoutMs = options.timeoutMs ?? MSG91_WIDGET_TIMEOUT_MS;
    this.warn = options.warn ?? ((msg) => console.warn(msg));
  }

  private async requestJson(
    rawUrl: string,
    method: 'GET' | 'POST',
    bodyObj?: Record<string, unknown>
  ): Promise<
    | { ok: true; status: number; body: Record<string, unknown> }
    | { ok: false; status?: number | undefined; error: string }
  > {
    const safeUrl = assertAllowedMsg91Url(rawUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const init: {
        method: string;
        headers: Record<string, string>;
        body?: string;
        signal: AbortSignal;
      } = {
        method,
        headers: {
          'Content-Type': 'application/json; charset=UTF-8',
          Accept: 'application/json',
        },
        signal: controller.signal,
      };
      if (method === 'POST' && bodyObj !== undefined) {
        init.body = JSON.stringify(bodyObj);
      }

      const response = await this.fetchFn(safeUrl.toString(), init);
      const rawText = await response.text().catch(() => '');
      let parsed: unknown = null;
      if (rawText.trim().length > 0) {
        try {
          parsed = JSON.parse(rawText);
        } catch {
          this.warn(
            `[Msg91WidgetClient] Non-JSON response on ${safeUrl.pathname} (status=${response.status})`
          );
          return {
            ok: false,
            status: response.status,
            error:
              sanitizeOtpErrorCode(`MSG91_WIDGET_INVALID_JSON_${response.status}`) ??
              'MSG91_WIDGET_INVALID_JSON',
          };
        }
      }

      if (response.status !== 200) {
        return {
          ok: false,
          status: response.status,
          error: extractErrorCode(parsed, `MSG91_WIDGET_HTTP_${response.status}`),
        };
      }

      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        this.warn(
          `[Msg91WidgetClient] Unexpected 200 shape on ${safeUrl.pathname} (${summarizeResponseShape(parsed)})`
        );
        return { ok: false, status: 200, error: 'MSG91_WIDGET_UNEXPECTED_RESPONSE' };
      }

      return { ok: true, status: 200, body: parsed as Record<string, unknown> };
    } catch (err: unknown) {
      if (err instanceof Error && err.message.startsWith('SSRF_BLOCKED')) {
        return { ok: false, error: err.message };
      }
      const isAbort =
        err instanceof Error &&
        (err.name === 'AbortError' || /abort|timeout/i.test(err.message));
      return {
        ok: false,
        error: isAbort ? 'MSG91_WIDGET_TIMEOUT' : 'MSG91_WIDGET_NETWORK_ERROR',
      };
    } finally {
      clearTimeout(timer);
    }
  }

  async sendOtp(params: {
    credentials: Msg91WidgetCredentials;
    phoneE164: string;
  }): Promise<Msg91WidgetSendResponse> {
    const mobile = toMsg91Mobiles(params.phoneE164);
    if (!mobile) {
      return { ok: false, error: 'INVALID_PHONE' };
    }
    const { widgetId, tokenAuth } = params.credentials;
    if (!widgetId.trim() || !tokenAuth.trim()) {
      return { ok: false, error: 'NOT_CONFIGURED' };
    }

    const res = await this.requestJson(MSG91_WIDGET_SEND_URL, 'POST', {
      widgetId: widgetId.trim(),
      tokenAuth: tokenAuth.trim(),
      identifier: mobile,
    });
    if (!res.ok) return { ok: false, error: res.error };

    if (!isSuccessBody(res.body)) {
      return { ok: false, error: extractErrorCode(res.body, 'MSG91_WIDGET_SEND_FAILED') };
    }

    const dataObj =
      res.body.data && typeof res.body.data === 'object' && !Array.isArray(res.body.data)
        ? (res.body.data as Record<string, unknown>)
        : null;

    const accessToken =
      typeof res.body['access-token'] === 'string' && res.body['access-token'].trim()
        ? res.body['access-token'].trim()
        : typeof dataObj?.['access-token'] === 'string' &&
            String(dataObj['access-token']).trim()
          ? String(dataObj['access-token']).trim()
          : undefined;

    const reqIdCandidate =
      res.body.reqId ?? res.body.request_id ?? dataObj?.reqId ?? dataObj?.request_id ?? res.body.message;
    const reqId =
      typeof reqIdCandidate === 'string' && reqIdCandidate.trim().length > 0
        ? reqIdCandidate.trim()
        : undefined;

    if (!reqId && !accessToken) {
      this.warn(
        `[Msg91WidgetClient] sendOtp 200 success missing reqId (${summarizeResponseShape(res.body)})`
      );
      return { ok: false, error: 'MSG91_WIDGET_MISSING_REQ_ID' };
    }

    return { ok: true, reqId, accessToken };
  }

  async retryOtp(params: {
    credentials: Msg91WidgetCredentials;
    reqId: string;
    retryChannel?: number | undefined;
  }): Promise<Msg91WidgetSendResponse> {
    const { widgetId, tokenAuth } = params.credentials;
    if (!widgetId.trim() || !tokenAuth.trim()) {
      return { ok: false, error: 'NOT_CONFIGURED' };
    }
    if (!params.reqId.trim()) {
      return { ok: false, error: 'MISSING_REQ_ID' };
    }

    const payload: Record<string, unknown> = {
      widgetId: widgetId.trim(),
      tokenAuth: tokenAuth.trim(),
      reqId: params.reqId.trim(),
    };
    if (params.retryChannel !== undefined) {
      payload.retryChannel = params.retryChannel;
    }

    const res = await this.requestJson(MSG91_WIDGET_RETRY_URL, 'POST', payload);
    if (!res.ok) return { ok: false, error: res.error };

    if (!isSuccessBody(res.body)) {
      return { ok: false, error: extractErrorCode(res.body, 'MSG91_WIDGET_RETRY_FAILED') };
    }

    return { ok: true, reqId: params.reqId.trim() };
  }

  async verifyOtp(params: {
    credentials: Msg91WidgetCredentials;
    reqId: string;
    otp: string;
  }): Promise<Msg91WidgetVerifyResponse> {
    const { widgetId, tokenAuth } = params.credentials;
    if (!widgetId.trim() || !tokenAuth.trim()) {
      return { ok: false, error: 'NOT_CONFIGURED' };
    }
    if (!params.reqId.trim() || !params.otp.trim()) {
      return { ok: false, error: 'INVALID_OTP_INPUT' };
    }

    const res = await this.requestJson(MSG91_WIDGET_VERIFY_OTP_URL, 'POST', {
      widgetId: widgetId.trim(),
      tokenAuth: tokenAuth.trim(),
      reqId: params.reqId.trim(),
      otp: params.otp.trim(),
    });
    if (!res.ok) return { ok: false, error: res.error };

    if (!isSuccessBody(res.body)) {
      return { ok: false, error: extractErrorCode(res.body, 'MSG91_WIDGET_VERIFY_FAILED') };
    }

    const dataObj =
      res.body.data && typeof res.body.data === 'object' && !Array.isArray(res.body.data)
        ? (res.body.data as Record<string, unknown>)
        : null;

    const tokenCandidates = [
      res.body['access-token'],
      res.body.accessToken,
      dataObj?.['access-token'],
      dataObj?.accessToken,
      res.body.token,
      isJwtLike(res.body.message) ? res.body.message : undefined,
    ];
    let accessToken: string | undefined;
    for (const c of tokenCandidates) {
      if (typeof c === 'string' && c.trim().length > 0) {
        accessToken = c.trim();
        break;
      }
    }

    const extracted = this.extractIdentifierFromBody(res.body, dataObj, accessToken);

    return {
      ok: true,
      accessToken,
      identifier: extracted.identifier,
      normalizedPhoneE164: extracted.normalizedPhoneE164,
      normalizedEmail: extracted.normalizedEmail,
    };
  }

  async verifyAccessToken(params: {
    authKey: string;
    accessToken: string;
  }): Promise<Msg91WidgetVerifyResponse> {
    const authKey = params.authKey.trim();
    const accessToken = params.accessToken.trim();
    if (!authKey) return { ok: false, error: 'NOT_CONFIGURED' };
    if (!accessToken) return { ok: false, error: 'EMPTY_ACCESS_TOKEN' };

    const res = await this.requestJson(MSG91_WIDGET_VERIFY_TOKEN_URL, 'POST', {
      authkey: authKey,
      'access-token': accessToken,
    });
    if (!res.ok) return { ok: false, error: res.error };

    if (!isSuccessBody(res.body)) {
      return { ok: false, error: extractErrorCode(res.body, 'MSG91_WIDGET_TOKEN_REJECTED') };
    }

    const dataObj =
      res.body.data && typeof res.body.data === 'object' && !Array.isArray(res.body.data)
        ? (res.body.data as Record<string, unknown>)
        : null;

    const extracted = this.extractIdentifierFromBody(res.body, dataObj, accessToken);
    const providerRef =
      typeof res.body.request_id === 'string' && res.body.request_id.trim()
        ? res.body.request_id.trim()
        : typeof dataObj?.request_id === 'string' && dataObj.request_id.trim()
          ? dataObj.request_id.trim()
          : undefined;

    return {
      ok: true,
      accessToken,
      identifier: extracted.identifier,
      normalizedPhoneE164: extracted.normalizedPhoneE164,
      normalizedEmail: extracted.normalizedEmail,
      providerRef,
    };
  }

  /**
   * Fail-closed server-side verification:
   * 1. Calls verifyOtp(reqId, otp).
   * 2. If verifyOtp returns a JWT access-token, chains verifyAccessToken(authKey, accessToken).
   * 3. STRICTLY requires a verified phone identifier matching expectedPhoneE164 (closes F-01).
   */
  async verifyOtpStrict(params: {
    credentials: Msg91WidgetCredentials;
    reqId: string;
    otp: string;
    expectedPhoneE164: string;
  }): Promise<Msg91WidgetVerifyResponse> {
    const expected = normalizePhone(params.expectedPhoneE164);
    if (!expected) {
      return { ok: false, error: 'INVALID_EXPECTED_PHONE' };
    }

    const step1 = await this.verifyOtp({
      credentials: params.credentials,
      reqId: params.reqId,
      otp: params.otp,
    });
    if (!step1.ok) {
      return step1;
    }

    let verifiedPhone = step1.normalizedPhoneE164 ?? null;
    let providerRef = step1.providerRef;

    if (step1.accessToken) {
      const step2 = await this.verifyAccessToken({
        authKey: params.credentials.authKey,
        accessToken: step1.accessToken,
      });
      if (!step2.ok) {
        return step2;
      }
      verifiedPhone = step2.normalizedPhoneE164 ?? verifiedPhone;
      providerRef = step2.providerRef ?? providerRef;
    }

    // F-01 FAIL-CLOSED: Reject if identifier is absent OR does not match stored expected phone
    if (!verifiedPhone) {
      return { ok: false, error: 'MISSING_VERIFIED_IDENTIFIER' };
    }
    if (verifiedPhone !== expected) {
      return { ok: false, error: 'IDENTIFIER_MISMATCH' };
    }

    return {
      ok: true,
      identifier: verifiedPhone,
      normalizedPhoneE164: verifiedPhone,
      normalizedEmail: null,
      providerRef,
    };
  }

  /**
   * Read-only configuration test via getWidgetProcess (NEVER sends any OTP message).
   */
  async getWidgetProcess(params: {
    credentials: Pick<Msg91WidgetCredentials, 'widgetId' | 'tokenAuth'>;
  }): Promise<Msg91WidgetProcessResponse> {
    const widgetId = params.credentials.widgetId.trim();
    const tokenAuth = params.credentials.tokenAuth.trim();
    if (!widgetId || !tokenAuth) {
      return { ok: false, error: 'NOT_CONFIGURED' };
    }

    const url = new URL(MSG91_WIDGET_PROCESS_URL);
    url.searchParams.set('widgetId', widgetId);
    url.searchParams.set('tokenAuth', tokenAuth);

    const res = await this.requestJson(url.toString(), 'GET');
    if (!res.ok) {
      return { ok: false, statusCode: res.status, error: res.error };
    }

    const typeVal =
      typeof res.body.type === 'string' ? res.body.type.trim().toLowerCase() : null;
    if (typeVal === 'error') {
      return {
        ok: false,
        statusCode: 200,
        error: extractErrorCode(res.body, 'MSG91_WIDGET_PROCESS_ERROR'),
      };
    }

    return { ok: true, statusCode: 200 };
  }

  private extractIdentifierFromBody(
    body: Record<string, unknown>,
    dataObj: Record<string, unknown> | null,
    jwtToken?: string
  ): {
    identifier: string | null;
    normalizedPhoneE164: string | null;
    normalizedEmail: string | null;
  } {
    const candidates: unknown[] = [
      dataObj?.identifier,
      dataObj?.mobile,
      dataObj?.phone,
      dataObj?.email,
      body.identifier,
      body.mobile,
      body.phone,
      body.email,
      isJwtLike(body.message) ? undefined : body.message,
    ];
    for (const c of candidates) {
      const res = tryNormalizeIdentifier(c);
      if (res.identifier) return res;
    }
    if (jwtToken && isJwtLike(jwtToken)) {
      return extractVerifiedJwtIdentifier(jwtToken);
    }
    return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
  }
}

export const defaultMsg91WidgetClient = new Msg91WidgetClient();
