// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/interfaces/IOtpProvider.ts
// Description: Channel-agnostic OTP delivery contract and centralized channels.
// ============================================================================

export const OTP_CHANNELS = {
  EMAIL: 'EMAIL',
  SMS: 'SMS',
  SYSTEM: 'SYSTEM',
} as const;

export type OtpChannel = typeof OTP_CHANNELS.EMAIL | typeof OTP_CHANNELS.SMS;
export type OtpEventChannel = OtpChannel | typeof OTP_CHANNELS.SYSTEM;
export type OtpPurpose = 'REGISTER' | 'PHONE_VERIFY' | 'LOGIN_DEVICE' | 'PASSWORD_RESET';

export interface OtpSendResult {
  ok: boolean;
  providerRef?: string | undefined;
  error?: string | undefined;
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
