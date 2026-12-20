// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/otp/MockWhatsAppProvider.ts
// ============================================================================

import { randomUUID } from 'node:crypto';
import type { IOtpProvider, OtpPurpose, OtpSendResult } from '../../application/interfaces/IOtpProvider.js';

export interface MockWhatsAppSentMessage {
  purpose: OtpPurpose;
  to: string;
  code: string;
  locale: string;
  providerRef: string;
  sentAt: Date;
}

export class MockWhatsAppProvider implements IOtpProvider {
  public readonly channel = 'WHATSAPP' as const;
  public readonly sentMessages: MockWhatsAppSentMessage[] = [];
  private shouldFailNext = false;
  private failAll = false;
  private failError = 'MOCK_WHATSAPP_DELIVERY_FAILED';

  setFailAll(fail: boolean, error = 'MOCK_WHATSAPP_DELIVERY_FAILED'): void {
    this.failAll = fail;
    this.failError = error;
  }

  failNextSend(error = 'MOCK_WHATSAPP_DELIVERY_FAILED'): void {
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

    const providerRef = `mock-wa-${randomUUID()}`;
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
