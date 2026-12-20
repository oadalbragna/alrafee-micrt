// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/otp/MockSmsProvider.ts
// ============================================================================

import { randomUUID } from 'node:crypto';
import {
  OTP_CHANNELS,
  type IOtpProvider,
  type OtpPurpose,
  type OtpSendResult,
} from '../../application/interfaces/IOtpProvider.js';

export interface MockSmsSentMessage {
  purpose: OtpPurpose;
  to: string;
  code: string;
  locale: string;
  providerRef: string;
  sentAt: Date;
}

export class MockSmsProvider implements IOtpProvider {
  public readonly channel = OTP_CHANNELS.SMS;
  public readonly sentMessages: MockSmsSentMessage[] = [];
  private shouldFailNext = false;
  private failAll = false;
  private failError = 'MOCK_SMS_DELIVERY_FAILED';

  setFailAll(fail: boolean, error = 'MOCK_SMS_DELIVERY_FAILED'): void {
    this.failAll = fail;
    this.failError = error;
  }

  failNextSend(error = 'MOCK_SMS_DELIVERY_FAILED'): void {
    this.shouldFailNext = true;
    this.failError = error;
  }

  clear(): void {
    this.sentMessages.length = 0;
    this.shouldFailNext = false;
    this.failAll = false;
  }

  async send(
    purpose: OtpPurpose,
    to: string,
    code: string,
    locale = 'ar'
  ): Promise<OtpSendResult> {
    if (!to || !to.trim()) {
      return { ok: false, error: 'MISSING_PHONE_RECIPIENT' };
    }

    if (this.failAll || this.shouldFailNext) {
      this.shouldFailNext = false;
      return { ok: false, error: this.failError };
    }

    const providerRef = `mock-sms-${randomUUID()}`;
    this.sentMessages.push({
      purpose,
      to: to.trim(),
      code,
      locale,
      providerRef,
      sentAt: new Date(),
    });
    return { ok: true, providerRef };
  }
}
