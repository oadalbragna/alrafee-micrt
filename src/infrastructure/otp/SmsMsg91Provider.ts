// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/otp/SmsMsg91Provider.ts
// Description: SMS OTP provider via MSG91 Flow API v5.
//              Strictly adheres to documented request shape, 8s timeout,
//              strict E.164 -> digits conversion, tolerant response parsing,
//              and zero secret/OTP/full-phone leakage in logs or errors.
// ============================================================================

import {
  OTP_CHANNELS,
  type IOtpProvider,
  type OtpPurpose,
  type OtpSendResult,
} from '../../application/interfaces/IOtpProvider.js';
import { maskPhone } from '../../domain/utils/phoneNormalizer.js';

export const MSG91_FLOW_API_URL = 'https://control.msg91.com/api/v5/flow';
export const DEFAULT_MSG91_TEMPLATE_ID = '6b26b286dff48191ff052a23';
export const DEFAULT_MSG91_TIMEOUT_MS = 8_000;

export interface SmsMsg91Logger {
  warn(message: string): void;
}

export interface SmsMsg91ProviderOptions {
  fetchFn?: typeof fetch | undefined;
  timeoutMs?: number | undefined;
  logger?: SmsMsg91Logger | undefined;
}

/**
 * Converts a strict E.164 phone number (e.g. "+249912345678") into MSG91
 * mobiles format ("249912345678") by removing the leading '+'.
 * Rejects numbers that do not start with '+' followed by a valid country code.
 */
export function toMsg91Mobiles(e164: unknown): string | null {
  if (typeof e164 !== 'string') return null;
  const trimmed = e164.trim();
  if (!trimmed.startsWith('+')) return null;

  // Must start with '+' followed by a valid E.164 country code [1-9] and 8..15 total digits
  if (!/^\+[1-9]\d{7,14}$/.test(trimmed)) {
    return null;
  }

  // Enforce strict Sudanese mobile format for +249 numbers
  if (trimmed.startsWith('+249') && !/^\+249[19]\d{8}$/.test(trimmed)) {
    return null;
  }

  return trimmed.slice(1);
}

/**
 * Sanitizes a raw provider error code for persistence in otp_events.errorCode
 * and logs: strips PII/digits >= 6 chars (OTP/phone), restricts charset, caps length.
 */
export function sanitizeOtpErrorCode(raw: unknown): string | null {
  if (raw === undefined || raw === null) return null;
  const text = String(raw).trim();
  if (!text) return null;
  // Redact any 6+ consecutive digit run (could be an OTP code or phone number)
  const noLongDigits = text.replace(/\d{6,}/g, 'REDACTED');
  const cleaned = noLongDigits.replace(/[^A-Za-z0-9_.:-]/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '');
  if (!cleaned) return null;
  return cleaned.slice(0, 64);
}

function extractSafeShortCode(body: Record<string, unknown>): string | null {
  const candidates = [body.code, body.error_code, body.errorCode, body.type];
  for (const val of candidates) {
    if (typeof val === 'number' && Number.isFinite(val)) {
      const s = String(Math.trunc(val));
      if (s.length <= 5) return s;
    }
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length > 0 && trimmed.length <= 32 && /^[A-Za-z0-9_.-]+$/.test(trimmed) && !/\d{6,}/.test(trimmed)) {
        return trimmed;
      }
    }
  }
  return null;
}

function extractSafeProviderRef(body: Record<string, unknown>): string {
  const candidates = [body.request_id, body.requestId, body.message];
  for (const val of candidates) {
    if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed.length >= 4 && trimmed.length <= 64 && /^[A-Za-z0-9_-]+$/.test(trimmed)) {
        return trimmed;
      }
    }
  }
  return 'msg91-flow';
}

export class SmsMsg91Provider implements IOtpProvider {
  public readonly channel = OTP_CHANNELS.SMS;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  private readonly logger: SmsMsg91Logger;

  constructor(options?: SmsMsg91ProviderOptions) {
    this.fetchFn = options?.fetchFn ?? globalThis.fetch;
    this.timeoutMs = options?.timeoutMs ?? DEFAULT_MSG91_TIMEOUT_MS;
    this.logger = options?.logger ?? { warn: (msg: string) => console.warn(msg) };
  }

  public getConfig(): {
    authKey: string | undefined;
    templateId: string;
  } {
    const authKey = process.env.MSG91_AUTH_KEY?.trim() || undefined;
    const templateId = process.env.MSG91_TEMPLATE_ID?.trim() || DEFAULT_MSG91_TEMPLATE_ID;
    return { authKey, templateId };
  }

  async send(
    _purpose: OtpPurpose,
    to: string,
    code: string,
    _locale = 'ar'
  ): Promise<OtpSendResult> {
    const maskedRecipient = maskPhone(to) ?? '***';
    const { authKey, templateId } = this.getConfig();

    if (!authKey || !templateId) {
      return { ok: false, error: 'MSG91_NOT_CONFIGURED' };
    }

    const mobiles = toMsg91Mobiles(to);
    if (!mobiles) {
      return { ok: false, error: 'INVALID_E164_PHONE' };
    }

    const cleanCode = typeof code === 'string' ? code.trim() : '';
    if (!cleanCode) {
      return { ok: false, error: 'MISSING_OTP_CODE' };
    }

    // Exact MSG91 Flow API v5 payload — no unmentioned fields, no message text composed in code
    const payload = {
      template_id: templateId,
      short_url: '0',
      realTimeResponse: '1',
      recipients: [
        {
          mobiles,
          OTP: cleanCode,
        },
      ],
    };

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const response = await this.fetchFn(MSG91_FLOW_API_URL, {
        method: 'POST',
        headers: {
          accept: 'application/json',
          authkey: authKey,
          'content-type': 'application/json',
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      const rawText = await response.text().catch(() => '');

      if (response.status !== 200) {
        let parsedErr: Record<string, unknown> | null = null;
        try {
          const obj = rawText ? JSON.parse(rawText) : null;
          if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
            parsedErr = obj as Record<string, unknown>;
          }
        } catch {
          parsedErr = null;
        }
        const shortCode = parsedErr ? extractSafeShortCode(parsedErr) : null;
        const errCode = sanitizeOtpErrorCode(
          shortCode ? `HTTP_${response.status}:${shortCode}` : `HTTP_${response.status}`
        ) ?? `HTTP_${response.status}`;

        this.logger.warn(
          `[SmsMsg91Provider] Delivery failed for ${maskedRecipient} (${errCode})`
        );
        return { ok: false, error: errCode };
      }

      // HTTP 200: require valid JSON object
      let parsed: unknown;
      try {
        parsed = rawText ? JSON.parse(rawText) : null;
      } catch {
        this.logger.warn(
          `[SmsMsg91Provider] Unexpected non-JSON HTTP 200 response for ${maskedRecipient}`
        );
        return { ok: false, error: 'INVALID_JSON_RESPONSE' };
      }

      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        this.logger.warn(
          `[SmsMsg91Provider] Unexpected non-object HTTP 200 JSON response for ${maskedRecipient}`
        );
        return { ok: false, error: 'INVALID_JSON_RESPONSE' };
      }

      const body = parsed as Record<string, unknown>;

      // Standard documented signal: type === 'success'
      if (typeof body.type === 'string') {
        if (body.type.trim().toLowerCase() === 'success') {
          return {
            ok: true,
            providerRef: extractSafeProviderRef(body),
          };
        }

        const shortCode = extractSafeShortCode(body);
        const errCode = sanitizeOtpErrorCode(
          shortCode ? `MSG91_${shortCode}` : 'MSG91_ERROR'
        ) ?? 'MSG91_ERROR';

        this.logger.warn(
          `[SmsMsg91Provider] MSG91 rejected SMS for ${maskedRecipient} (${errCode})`
        );
        return { ok: false, error: errCode };
      }

      // Unexpected JSON shape (no `type` field): log top-level keys only (masked, zero PII/values)
      const safeKeys = Object.keys(body)
        .slice(0, 12)
        .map((k) => k.replace(/[^A-Za-z0-9_.-]/g, ''))
        .join(',');
      this.logger.warn(
        `[SmsMsg91Provider] Unexpected MSG91 200 JSON shape (keys=[${safeKeys}]) for ${maskedRecipient}`
      );

      // Tolerant explicit-success fallback if provider explicitly signals success without `type`
      if (
        body.success === true ||
        (typeof body.status === 'string' && body.status.trim().toLowerCase() === 'success')
      ) {
        return {
          ok: true,
          providerRef: extractSafeProviderRef(body),
        };
      }

      return { ok: false, error: 'UNEXPECTED_RESPONSE_SHAPE' };
    } catch (err: any) {
      if (err?.name === 'AbortError' || controller.signal.aborted) {
        this.logger.warn(
          `[SmsMsg91Provider] Request timed out after ${this.timeoutMs}ms for ${maskedRecipient}`
        );
        return { ok: false, error: 'TIMEOUT' };
      }

      this.logger.warn(
        `[SmsMsg91Provider] Network error while sending SMS for ${maskedRecipient}`
      );
      return { ok: false, error: 'NETWORK_ERROR' };
    } finally {
      clearTimeout(timer);
    }
  }
}
