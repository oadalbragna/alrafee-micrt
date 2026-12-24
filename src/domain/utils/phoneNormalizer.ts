// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/domain/utils/phoneNormalizer.ts
// Description: E.164 phone normalization (default +249 for Sudan) and masking.
// ============================================================================

const ARABIC_INDIC_OFFSET = 0x0660;
const EXT_ARABIC_INDIC_OFFSET = 0x06f0;

function toAsciiDigits(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 0x0660 && code <= 0x0669) {
      out += String(code - ARABIC_INDIC_OFFSET);
    } else if (code >= 0x06f0 && code <= 0x06f9) {
      out += String(code - EXT_ARABIC_INDIC_OFFSET);
    } else {
      out += input[i];
    }
  }
  return out;
}

/**
 * Normalizes a raw phone number into strict E.164 format (e.g. +249912345678).
 * Defaults local Sudanese numbers (09xxxxxxxx / 01xxxxxxxx / 9xxxxxxxx / 1xxxxxxxx) to +249.
 * Returns null if the input is invalid or does not conform to E.164 bounds.
 */
export function normalizePhone(raw: unknown, defaultCountryCode = '+249'): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = toAsciiDigits(raw).trim();
  if (!trimmed) return null;

  // Strip invisible bidi/directional marks and common formatting characters (spaces, hyphens, parentheses, dots)
  let cleaned = trimmed.replace(/[\s\-().\u00A0\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '');
  if (!cleaned) return null;

  // Convert international prefix 00 -> +
  if (cleaned.startsWith('00')) {
    cleaned = '+' + cleaned.slice(2);
  }

  // Validate only optional leading + followed strictly by digits
  if (!/^\+?\d+$/.test(cleaned)) {
    return null;
  }

  if (cleaned.startsWith('+')) {
    // Handle Sudanese numbers entered with accidental trunk zero after country code: +24909xxxxxxxx
    if (/^\+2490[19]\d{8}$/.test(cleaned)) {
      return '+249' + cleaned.slice(5);
    }

    // Strict check for +249 Sudanese numbers: 9 national digits starting with 9 or 1
    if (cleaned.startsWith('+249')) {
      return /^\+249[19]\d{8}$/.test(cleaned) ? cleaned : null;
    }

    // General international E.164: +[1-9][0-9]{7,14} (8 to 15 digits total)
    return /^\+[1-9]\d{7,14}$/.test(cleaned) ? cleaned : null;
  }

  // No leading '+'
  if (defaultCountryCode === '+249') {
    // 2490[19]xxxxxxxx -> +249[19]xxxxxxxx
    if (/^2490[19]\d{8}$/.test(cleaned)) {
      return '+249' + cleaned.slice(4);
    }
    // 249[19]xxxxxxxx -> +249[19]xxxxxxxx
    if (/^249[19]\d{8}$/.test(cleaned)) {
      return '+' + cleaned;
    }
    // Reject malformed 249-prefixed strings
    if (cleaned.startsWith('249')) {
      return null;
    }
    // Local Sudanese with trunk zero: 09xxxxxxxx or 01xxxxxxxx (10 digits)
    if (/^0[19]\d{8}$/.test(cleaned)) {
      return '+249' + cleaned.slice(1);
    }
    // Local Sudanese without trunk zero: 9xxxxxxxx or 1xxxxxxxx (9 digits)
    if (/^[19]\d{8}$/.test(cleaned)) {
      return '+249' + cleaned;
    }
    return null;
  }

  const ccDigits = defaultCountryCode.replace(/^\+/, '');
  if (!/^[1-9]\d{0,3}$/.test(ccDigits)) return null;
  const candidate = '+' + ccDigits + cleaned.replace(/^0+/, '');
  return /^\+[1-9]\d{7,14}$/.test(candidate) ? candidate : null;
}

/**
 * Masks a phone number for logs and audit rows, leaving ONLY the last 3 digits visible.
 */
export function maskPhone(phone?: string | null): string | null {
  if (!phone || typeof phone !== 'string') return null;
  const trimmed = phone.trim();
  if (!trimmed) return null;
  if (trimmed.length <= 3) return '***';
  const head = trimmed.slice(0, -3).replace(/\d/g, '*');
  const tail = trimmed.slice(-3);
  return `${head}${tail}`;
}
