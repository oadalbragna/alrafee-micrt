// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/otp/EmailOtpProvider.ts
// ============================================================================

import type { IEmailService } from '../email/EmailService.js';
import type { IOtpProvider, OtpPurpose, OtpSendResult } from '../../application/interfaces/IOtpProvider.js';

export class EmailOtpProvider implements IOtpProvider {
  public readonly channel = 'EMAIL' as const;

  constructor(private readonly emailService: IEmailService) {}

  async send(
    purpose: OtpPurpose,
    to: string,
    code: string,
    _locale = 'ar'
  ): Promise<OtpSendResult> {
    if (!to || !to.trim()) {
      return { ok: false, error: 'MISSING_EMAIL_RECIPIENT' };
    }

    try {
      const sent =
        purpose === 'LOGIN_DEVICE'
          ? await this.emailService.sendDeviceVerificationOtpEmail(to.trim(), code)
          : await this.emailService.sendOtpEmail(to.trim(), code);

      if (!sent) {
        return { ok: false, error: 'EMAIL_SEND_FAILED' };
      }

      return { ok: true, providerRef: 'smtp-email' };
    } catch (err: any) {
      return {
        ok: false,
        error: err?.message ? String(err.message) : 'EMAIL_SEND_EXCEPTION',
      };
    }
  }
}
