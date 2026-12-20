// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
// File: src/application/use-cases/auth/RequestPasswordResetUseCase.ts
// Use Case: Request Password Reset OTP (Rule 14 - Anti Enumeration, Rule 19 - Rate Limit)
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';
import { IEmailService, defaultEmailService } from '../../../infrastructure/email/EmailService.js';
import { OtpService } from '../../services/OtpService.js';
import { EmailOtpProvider } from '../../../infrastructure/otp/EmailOtpProvider.js';
import {
  OtpLockedException,
  OtpRateLimitedException,
} from '../../../domain/exceptions/OtpExceptions.js';
import { findUserFirstSafe } from '../../../infrastructure/database/otpSchemaFallback.js';
import { resolveEffectiveOtpDeliveryMode } from '../settings/GetPublicSettingsUseCase.js';
import { OTP_DELIVERY_MODES } from '../../interfaces/IOtpProvider.js';

export interface RequestPasswordResetInput {
  email: string;
  ip?: string | undefined;
}

export interface RequestPasswordResetOutput {
  success: boolean;
  message: string;
}

export const GENERIC_PASSWORD_RESET_MESSAGE =
  'إذا كان هذا البريد مسجلاً في النظام، فستصلك رسالة تحتوي على كود التحقق';

export class RequestPasswordResetUseCase {
  private readonly otpService: OtpService;

  constructor(
    private readonly prisma: PrismaClient = defaultPrisma,
    private readonly emailService: IEmailService = defaultEmailService,
    otpService?: OtpService
  ) {
    this.otpService =
      otpService ??
      new OtpService(this.prisma, {
        emailProvider: new EmailOtpProvider(this.emailService),
      });
  }

  async execute(input: RequestPasswordResetInput): Promise<RequestPasswordResetOutput> {
    const normalizedEmail = input.email.trim().toLowerCase();
    const clientIp = input.ip || 'unknown';

    // 1. Enforce per-IP hourly send limit BEFORE user lookup (anti-enumeration)
    await this.otpService.enforceIpSendLimit(clientIp, 'PASSWORD_RESET');

    // 2. Search for user by email (case-insensitive, schema-fallback safe)
    const user = await findUserFirstSafe(this.prisma, {
      where: {
        email: {
          equals: normalizedEmail,
          mode: 'insensitive',
        },
      },
    });

    // 3. Anti-enumeration: If user does not exist, return generic message immediately
    if (!user || !user.email) {
      return {
        success: true,
        message: GENERIC_PASSWORD_RESET_MESSAGE,
      };
    }

    // 4. Issue & send OTP via hardened OtpService (60s cooldown, 5/hr target, 10/hr IP, 5m expiry, HMAC+salt).
    // Fail-closed on delivery failure (OtpSendFailedException propagates).
    // Silently return generic message on per-user cooldown/hourly/lock to avoid leaking account existence.
    try {
      const effectiveMode = await resolveEffectiveOtpDeliveryMode(this.prisma);
      await this.otpService.issueAndSendOtp({
        userId: user.id,
        purpose: 'PASSWORD_RESET',
        email: user.email,
        phoneE164: user.phoneE164 ?? null,
        phoneVerifiedAt: user.phoneVerifiedAt ?? null,
        ip: clientIp,
        preferredMode:
          effectiveMode === OTP_DELIVERY_MODES.EMAIL || effectiveMode === OTP_DELIVERY_MODES.SMS
            ? effectiveMode
            : undefined,
      });
    } catch (err) {
      if (err instanceof OtpRateLimitedException || err instanceof OtpLockedException) {
        return {
          success: true,
          message: GENERIC_PASSWORD_RESET_MESSAGE,
        };
      }
      throw err;
    }

    return {
      success: true,
      message: GENERIC_PASSWORD_RESET_MESSAGE,
    };
  }
}
