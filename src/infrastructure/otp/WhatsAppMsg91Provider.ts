// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/otp/WhatsAppMsg91Provider.ts
// Description: Skeleton for future MSG91 WhatsApp OTP provider.
//              Reads configuration env vars and throws NotConfigured until implemented.
// ============================================================================

import type { IOtpProvider, OtpPurpose, OtpSendResult } from '../../application/interfaces/IOtpProvider.js';

export class Msg91NotConfiguredError extends Error {
  public readonly code = 'NOT_CONFIGURED';

  constructor(message = 'NotConfigured: WhatsApp MSG91 provider integration is not implemented yet') {
    super(message);
    this.name = 'NotConfigured';
  }
}

export class WhatsAppMsg91Provider implements IOtpProvider {
  public readonly channel = 'WHATSAPP' as const;

  public getConfig(): {
    authKey: string | undefined;
    templateName: string | undefined;
    sender: string | undefined;
  } {
    return {
      authKey: process.env.MSG91_AUTH_KEY,
      templateName: process.env.MSG91_TEMPLATE_NAME,
      sender: process.env.MSG91_SENDER,
    };
  }

  async send(
    _purpose: OtpPurpose,
    _to: string,
    _code: string,
    _locale = 'ar'
  ): Promise<OtpSendResult> {
    const config = this.getConfig();
    if (!config.authKey || !config.templateName || !config.sender) {
      throw new Msg91NotConfiguredError(
        'NotConfigured: Missing MSG91_AUTH_KEY, MSG91_TEMPLATE_NAME, or MSG91_SENDER'
      );
    }

    throw new Msg91NotConfiguredError();
  }
}
