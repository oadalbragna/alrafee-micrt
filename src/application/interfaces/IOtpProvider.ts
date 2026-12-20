// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/interfaces/IOtpProvider.ts
// Description: Channel-agnostic OTP delivery contract and centralized channels.
// ============================================================================

export const OTP_CHANNELS = {
  EMAIL: 'EMAIL',
  SMS: 'SMS',
  WHATSAPP: 'WHATSAPP',
  MSG91_WIDGET: 'MSG91_WIDGET',
  SYSTEM: 'SYSTEM',
} as const;

export const OTP_DELIVERY_MODES = {
  EMAIL: 'EMAIL',
  SMS: 'SMS',
  WHATSAPP: 'WHATSAPP',
  MSG91_WIDGET: 'MSG91_WIDGET',
} as const;

export type OtpChannel = typeof OTP_CHANNELS.EMAIL | typeof OTP_CHANNELS.SMS;
export type OtpDeliveryMode =
  | typeof OTP_DELIVERY_MODES.EMAIL
  | typeof OTP_DELIVERY_MODES.SMS
  | typeof OTP_DELIVERY_MODES.WHATSAPP
  | typeof OTP_DELIVERY_MODES.MSG91_WIDGET;
export type OtpEventChannel =
  | OtpChannel
  | typeof OTP_CHANNELS.WHATSAPP
  | typeof OTP_CHANNELS.MSG91_WIDGET
  | typeof OTP_CHANNELS.SYSTEM;
export type OtpPurpose = 'REGISTER' | 'PHONE_VERIFY' | 'LOGIN_DEVICE' | 'PASSWORD_RESET';

export const VALID_OTP_DELIVERY_MODES: readonly OtpDeliveryMode[] = [
  OTP_DELIVERY_MODES.EMAIL,
  OTP_DELIVERY_MODES.SMS,
  OTP_DELIVERY_MODES.WHATSAPP,
  OTP_DELIVERY_MODES.MSG91_WIDGET,
] as const;

export function isValidOtpDeliveryMode(value: unknown): value is OtpDeliveryMode {
  return (
    typeof value === 'string' &&
    (VALID_OTP_DELIVERY_MODES as readonly string[]).includes(value.trim().toUpperCase())
  );
}

export function normalizeOtpDeliveryMode(value: unknown): OtpDeliveryMode | null {
  if (typeof value !== 'string') return null;
  const upper = value.trim().toUpperCase();
  if ((VALID_OTP_DELIVERY_MODES as readonly string[]).includes(upper)) {
    return upper as OtpDeliveryMode;
  }
  return null;
}

export function isWidgetDeliveryMode(mode: OtpDeliveryMode): boolean {
  return mode === OTP_DELIVERY_MODES.WHATSAPP || mode === OTP_DELIVERY_MODES.MSG91_WIDGET;
}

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
