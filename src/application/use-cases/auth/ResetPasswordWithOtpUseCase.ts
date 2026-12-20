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

export interface ResetPasswordWithOtpInput {
  email: string;
  otpCode: string;
  newPassword: string;
  ip?: string | undefined;
}

export interface ResetPasswordWithOtpOutput {
  success: boolean;
  message: string;
}

export class ResetPasswordWithOtpUseCase {
  private readonly otpService: OtpService;

  constructor(
    private readonly prisma: PrismaClient = defaultPrisma,
    private readonly auditLogger: IAuditLogger = defaultAuditLogger,
    otpService?: OtpService
  ) {
    this.otpService = otpService ?? new OtpService(this.prisma);
  }

  async execute(input: ResetPasswordWithOtpInput): Promise<ResetPasswordWithOtpOutput> {
    const normalizedEmail = input.email.trim().toLowerCase();
    const cleanOtp = input.otpCode.trim();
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

    // 2. Verify OTP via hardened OtpService (10/hr IP limit checked even when user is null,
    //    5 wrong attempts -> 15m lock, 5m expiry, constant-time HMAC+salt & legacy bcrypt,
    //    unified INVALID_OR_EXPIRED_OTP error to avoid account enumeration, single-use invalidation)
    await this.otpService.verifyOtp({
      userId: user ? user.id : null,
      phoneE164: user?.phoneE164 ?? null,
      purpose: 'PASSWORD_RESET',
      code: cleanOtp,
      ip: clientIp,
    });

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
