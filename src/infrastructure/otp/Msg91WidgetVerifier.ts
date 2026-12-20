// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/otp/Msg91WidgetVerifier.ts
// Description: Server-side verification for MSG91 OTP Widget JWT access-token
//              via POST https://control.msg91.com/api/v5/widget/verifyAccessToken
// ============================================================================

import { normalizePhone } from '../../domain/utils/phoneNormalizer.js';
import { sanitizeOtpErrorCode } from './SmsMsg91Provider.js';

export type WidgetFetchLike = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body: string;
    signal?: AbortSignal;
  }
) => Promise<{ status: number; ok?: boolean; text(): Promise<string> }>;

export const MSG91_WIDGET_VERIFY_URL =
  'https://control.msg91.com/api/v5/widget/verifyAccessToken';
export const MSG91_WIDGET_VERIFY_TIMEOUT_MS = 8_000;

export interface Msg91WidgetPublicConfig {
  enabled: boolean;
  widgetId: string | null;
  tokenAuth: string | null;
}

export interface Msg91WidgetVerifyResult {
  ok: boolean;
  identifier?: string | null | undefined;
  normalizedPhoneE164?: string | null | undefined;
  normalizedEmail?: string | null | undefined;
  providerRef?: string | undefined;
  error?: string | undefined;
}

export interface IMsg91WidgetVerifier {
  verifyAccessToken(accessToken: string): Promise<Msg91WidgetVerifyResult>;
}

export interface Msg91WidgetVerifierOptions {
  authKey?: string | undefined;
  fetchFn?: WidgetFetchLike | undefined;
  timeoutMs?: number | undefined;
  warn?: ((message: string) => void) | undefined;
}

/**
 * Reads the client-side MSG91 OTP Widget initialization credentials from env.
 * Note: MSG91_AUTH_KEY is NEVER included here (it remains strictly server-side).
 */
export function getMsg91WidgetEnvConfig(): {
  widgetId: string | null;
  tokenAuth: string | null;
  configured: boolean;
} {
  const widgetId = process.env.MSG91_WIDGET_ID?.trim() || null;
  const tokenAuth = process.env.MSG91_WIDGET_TOKEN_AUTH?.trim() || null;
  return {
    widgetId,
    tokenAuth,
    configured: Boolean(widgetId && tokenAuth),
  };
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

  // Email check
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    const email = trimmed.toLowerCase();
    return { identifier: email, normalizedPhoneE164: null, normalizedEmail: email };
  }

  // Phone check: MSG91 widget typically returns digits without leading '+' (e.g. 249912345678)
  const digitsOnly = trimmed.replace(/[\s\-()]/g, '');
  if (/^\+?[1-9]\d{6,14}$/.test(digitsOnly)) {
    const withPlus = digitsOnly.startsWith('+') ? digitsOnly : `+${digitsOnly}`;
    const e164 = normalizePhone(withPlus);
    if (e164) {
      return { identifier: e164, normalizedPhoneE164: e164, normalizedEmail: null };
    }
  }

  // Fallback local phone normalization (e.g. 09xxxxxxxx)
  if (/^0[19]\d{8}$/.test(digitsOnly)) {
    const e164 = normalizePhone(digitsOnly);
    if (e164) {
      return { identifier: e164, normalizedPhoneE164: e164, normalizedEmail: null };
    }
  }

  return { identifier: null, normalizedPhoneE164: null, normalizedEmail: null };
}

/**
 * Decodes JWT payload claims ONLY AFTER MSG91 server has confirmed the token is valid.
 * Never trusted on its own without a successful verifyAccessToken response.
 */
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
  const obj = payload as Record<string, unknown>;
  const keys = Object.keys(obj).slice(0, 10);
  return `object(keys=${keys.join(',')})`;
}

export class Msg91WidgetVerifier implements IMsg91WidgetVerifier {
  private readonly authKeyOverride: string | undefined;
  private readonly fetchFn: WidgetFetchLike;
  private readonly timeoutMs: number;
  private readonly warn: (message: string) => void;

  constructor(options: Msg91WidgetVerifierOptions = {}) {
    this.authKeyOverride = options.authKey;
    this.fetchFn =
      options.fetchFn ??
      ((url: string, init) => fetch(url, init));
    this.timeoutMs = options.timeoutMs ?? MSG91_WIDGET_VERIFY_TIMEOUT_MS;
    this.warn = options.warn ?? ((msg) => console.warn(msg));
  }

  private getAuthKey(): string {
    return (this.authKeyOverride ?? process.env.MSG91_AUTH_KEY ?? '').trim();
  }

  async verifyAccessToken(accessToken: string): Promise<Msg91WidgetVerifyResult> {
    const cleanToken = typeof accessToken === 'string' ? accessToken.trim() : '';
    if (!cleanToken) {
      return { ok: false, error: 'EMPTY_ACCESS_TOKEN' };
    }

    const authKey = this.getAuthKey();
    if (!authKey) {
      return { ok: false, error: 'NOT_CONFIGURED' };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchFn(MSG91_WIDGET_VERIFY_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          authkey: authKey,
          'access-token': cleanToken,
        }),
        signal: controller.signal,
      });

      const rawText = await response.text().catch(() => '');
      let parsed: unknown = null;
      if (rawText.trim().length > 0) {
        try {
          parsed = JSON.parse(rawText);
        } catch {
          this.warn(
            `[Msg91WidgetVerifier] Unexpected non-JSON response (status=${response.status})`
          );
          return {
            ok: false,
            error: sanitizeOtpErrorCode(`MSG91_WIDGET_INVALID_JSON_${response.status}`) ?? 'MSG91_WIDGET_INVALID_JSON',
          };
        }
      }

      if (response.status !== 200) {
        const errCode = this.extractErrorCode(parsed, `MSG91_WIDGET_HTTP_${response.status}`);
        return { ok: false, error: errCode };
      }

      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        this.warn(
          `[Msg91WidgetVerifier] Unexpected 200 payload shape (${summarizeResponseShape(parsed)})`
        );
        return { ok: false, error: 'MSG91_WIDGET_UNEXPECTED_RESPONSE' };
      }

      const body = parsed as Record<string, unknown>;
      const typeVal = typeof body.type === 'string' ? body.type.trim().toLowerCase() : null;
      const successBool = body.success === true;
      const isSuccess = typeVal === 'success' || (typeVal === null && successBool);

      if (!isSuccess) {
        if (typeVal !== 'error') {
          this.warn(
            `[Msg91WidgetVerifier] Ambiguous 200 response (${summarizeResponseShape(parsed)})`
          );
        }
        return {
          ok: false,
          error: this.extractErrorCode(parsed, 'MSG91_WIDGET_REJECTED'),
        };
      }

      // Extract verified identifier from response body or verified JWT payload
      const dataObj =
        body.data && typeof body.data === 'object' && !Array.isArray(body.data)
          ? (body.data as Record<string, unknown>)
          : null;

      const candidateFields: unknown[] = [
        dataObj?.identifier,
        dataObj?.mobile,
        dataObj?.phone,
        dataObj?.email,
        body.identifier,
        body.mobile,
        body.phone,
        body.email,
        body.message,
      ];

      let extracted = {
        identifier: null as string | null,
        normalizedPhoneE164: null as string | null,
        normalizedEmail: null as string | null,
      };
      for (const candidate of candidateFields) {
        const res = tryNormalizeIdentifier(candidate);
        if (res.identifier) {
          extracted = res;
          break;
        }
      }
      if (!extracted.identifier) {
        extracted = extractVerifiedJwtIdentifier(cleanToken);
      }

      const providerRef =
        typeof body.request_id === 'string' && body.request_id.trim()
          ? body.request_id.trim()
          : typeof dataObj?.request_id === 'string' && dataObj.request_id.trim()
            ? dataObj.request_id.trim()
            : undefined;

      return {
        ok: true,
        identifier: extracted.identifier,
        normalizedPhoneE164: extracted.normalizedPhoneE164,
        normalizedEmail: extracted.normalizedEmail,
        providerRef,
      };
    } catch (err: unknown) {
      const isAbort =
        err instanceof Error &&
        (err.name === 'AbortError' || /abort|timeout/i.test(err.message));
      if (isAbort) {
        return { ok: false, error: 'MSG91_WIDGET_TIMEOUT' };
      }
      return { ok: false, error: 'MSG91_WIDGET_NETWORK_ERROR' };
    } finally {
      clearTimeout(timer);
    }
  }

  private extractErrorCode(parsed: unknown, fallback: string): string {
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
}

export const defaultMsg91WidgetVerifier = new Msg91WidgetVerifier();
