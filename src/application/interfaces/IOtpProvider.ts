// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/interfaces/IOtpProvider.ts
// Description: Channel-agnostic OTP delivery contract.
// ============================================================================

export type OtpPurpose = 'REGISTER' | 'PHONE_VERIFY' | 'LOGIN_DEVICE' | 'PASSWORD_RESET';
export type OtpChannel = 'EMAIL' | 'WHATSAPP';

export interface OtpSendResult {
  ok: boolean;
  providerRef?: string;
  error?: string;
}

export interface IOtpProvider {
  readonly channel: OtpChannel;
  send(
    purpose: OtpPurpose,
    to: string,
    code: string,
    locale?: string
  ): Promise<OtpSendResult>;
}
