// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
// File: src/application/use-cases/auth/ResetPasswordWithOtpUseCase.ts
// Use Case: Verify OTP and Reset User Password (Rule 14 - Security, Rule 26 - Audit)
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';
import { hashPassword } from '../../../infrastructure/security/password.js';
import { IAuditLogger } from '../../interfaces/IAuditLogger.js';
import { defaultAuditLogger } from '../../../infrastructure/logging/AuditLogger.js';
import { OtpService } from '../../services/OtpService.js';
import { findUserFirstSafe } from '../../../infrastructure/database/otpSchemaFallback.js';
import {
  defaultMsg91WidgetVerifier,
  type IMsg91WidgetVerifier,
} from '../../../infrastructure/otp/Msg91WidgetVerifier.js';
import { InvalidOtpException } from '../../../domain/exceptions/OtpExceptions.js';
import { OTP_CHANNELS } from '../../interfaces/IOtpProvider.js';
import { normalizePhone } from '../../../domain/utils/phoneNormalizer.js';

export interface ResetPasswordWithOtpInput {
  email: string;
  otpCode?: string | undefined;
  widgetAccessToken?: string | undefined;
  newPassword: string;
  ip?: string | undefined;
}

export interface ResetPasswordWithOtpOutput {
  success: boolean;
  message: string;
}

export class ResetPasswordWithOtpUseCase {
  private readonly otpService: OtpService;
  private readonly widgetVerifier: IMsg91WidgetVerifier;

  constructor(
    private readonly prisma: PrismaClient = defaultPrisma,
    private readonly auditLogger: IAuditLogger = defaultAuditLogger,
    otpService?: OtpService,
    widgetVerifier?: IMsg91WidgetVerifier
  ) {
    this.otpService = otpService ?? new OtpService(this.prisma);
    this.widgetVerifier = widgetVerifier ?? defaultMsg91WidgetVerifier;
  }

  async execute(input: ResetPasswordWithOtpInput): Promise<ResetPasswordWithOtpOutput> {
    const normalizedEmail = input.email.trim().toLowerCase();
    const cleanOtp = input.otpCode?.trim() || '';
    const cleanWidgetToken = input.widgetAccessToken?.trim() || '';
    const clientIp = input.ip || 'unknown';

    // 1. Locate user by email (schema-fallback safe)
    const user = await findUserFirstSafe(this.prisma, {
      where: {
        email: {
          equals: normalizedEmail,
          mode: 'insensitive',
        },
      },
    });

    // 2. Verify OTP via MSG91 Widget token OR hardened OtpService
    if (cleanWidgetToken) {
      await this.otpService.enforceIpVerifyLimit(
        clientIp,
        'PASSWORD_RESET',
        user ? user.id : null,
        user?.phoneE164 ?? null
      );

      const widgetResult = await this.widgetVerifier.verifyAccessToken(cleanWidgetToken);
      if (!widgetResult.ok || !user) {
        await this.otpService.recordEvent({
          userId: user ? user.id : null,
          phoneE164: user?.phoneE164 ?? null,
          ip: clientIp,
          purpose: 'PASSWORD_RESET',
          channel: OTP_CHANNELS.MSG91_WIDGET,
          outcome: 'BAD_CODE',
          errorCode: widgetResult.error ?? 'MSG91_WIDGET_FAILED',
        });
        throw new InvalidOtpException();
      }

      const userPhones = [user.phoneE164, user.phone]
        .map((p) => (p ? normalizePhone(p) : null))
        .filter((p): p is string => Boolean(p));

      const emailMismatch =
        Boolean(widgetResult.normalizedEmail) &&
        widgetResult.normalizedEmail !== normalizedEmail;
      const phoneMismatch =
        Boolean(widgetResult.normalizedPhoneE164) &&
        (userPhones.length === 0 || !userPhones.includes(widgetResult.normalizedPhoneE164!));

      if (emailMismatch || phoneMismatch) {
        await this.otpService.recordEvent({
          userId: user.id,
          phoneE164: user.phoneE164 ?? null,
          ip: clientIp,
          purpose: 'PASSWORD_RESET',
          channel: OTP_CHANNELS.MSG91_WIDGET,
          outcome: 'BAD_CODE',
          errorCode: 'IDENTIFIER_MISMATCH',
        });
        throw new InvalidOtpException();
      }

      await this.otpService.recordEvent({
        userId: user.id,
        phoneE164: user.phoneE164 ?? null,
        ip: clientIp,
        purpose: 'PASSWORD_RESET',
        channel: OTP_CHANNELS.MSG91_WIDGET,
        outcome: 'VERIFIED',
      });
    } else {
      await this.otpService.verifyOtp({
        userId: user ? user.id : null,
        phoneE164: user?.phoneE164 ?? null,
        purpose: 'PASSWORD_RESET',
        code: cleanOtp,
        ip: clientIp,
      });
    }

    // 3. Hash new password and update user (select: { id: true } for unmigrated schema compatibility)
    const newPasswordHash = await hashPassword(input.newPassword);
    await this.prisma.user.update({
      where: { id: user!.id },
      data: { passwordHash: newPasswordHash },
      select: { id: true },
    });

    // 4. Security Audit Log (Rule 26)
    if (this.auditLogger) {
      await this.auditLogger.log(
        user!.tenantId,
        user!.id,
        'UPDATE',
        'User',
        user!.id,
        'Password reset via OTP',
        'SUCCESS'
      );
    }

    return {
      success: true,
      message: 'تم إعادة تعيين كلمة المرور بنجاح. يمكنك الآن تسجيل الدخول بكلمة المرور الجديدة.',
    };
  }
}
