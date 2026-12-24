// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System (Jalsah)
// File: src/application/use-cases/auth/VerifyDeviceOtpUseCase.ts
// Use Case: Verify Device OTP, Trust Device, and Issue Full JWT Token (Rule 14)
// ============================================================================

import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';
import { signToken, verifyTempToken } from '../../../infrastructure/security/jwt.js';
import { IAuditLogger } from '../../interfaces/IAuditLogger.js';
import { defaultAuditLogger } from '../../../infrastructure/logging/AuditLogger.js';
import {
  InvalidOtpException,
  OtpRateLimitedException,
} from '../../../domain/exceptions/OtpExceptions.js';
import { InactiveUserException } from '../../../domain/exceptions/InactiveUserException.js';
import { OtpService } from '../../services/OtpService.js';
import { findUserUniqueSafe } from '../../../infrastructure/database/otpSchemaFallback.js';

export interface VerifyDeviceOtpInput {
  tempToken: string;
  otpCode: string;
  deviceFingerprint: string;
  deviceLabel?: string | undefined;
  ip?: string | undefined;
  userAgent?: string | undefined;
}

export interface VerifyDeviceOtpOutput {
  token: string;
  user: {
    id: string;
    username: string;
    fullName: string;
    email?: string | null | undefined;
    role: string;
    tenantId: string;
    networkName?: string | undefined;
  };
}

export class VerifyDeviceOtpUseCase {
  private readonly otpService: OtpService;

  constructor(
    private readonly prisma: PrismaClient = defaultPrisma,
    private readonly auditLogger: IAuditLogger = defaultAuditLogger,
    otpService?: OtpService
  ) {
    this.otpService = otpService ?? new OtpService(this.prisma);
  }

  async execute(input: VerifyDeviceOtpInput): Promise<VerifyDeviceOtpOutput> {
    const clientIp = input.ip || 'unknown';

    // 1. Verify temporary token structure and expiration (issued ONLY after password check)
    let decodedPayload: { userId: string; tenantId: string };
    try {
      decodedPayload = verifyTempToken(input.tempToken);
    } catch {
      try {
        await this.otpService.verifyOtp({
          userId: null,
          purpose: 'LOGIN_DEVICE',
          code: input.otpCode || '',
          ip: clientIp,
        });
      } catch (err) {
        if (err instanceof OtpRateLimitedException) {
          throw err;
        }
      }
      throw new InvalidOtpException('رمز التحقق المؤقت منتهي الصلاحية أو غير صالح');
    }

    const cleanOtp = input.otpCode?.trim() || '';
    const cleanFingerprint = input.deviceFingerprint?.trim();

    if (!cleanOtp || !cleanFingerprint) {
      throw new InvalidOtpException('كود التحقق وبصمة الجهاز مطلوبان لإتمام التحقق');
    }

    // 2. Fetch user (schema-fallback safe)
    const user = await findUserUniqueSafe(this.prisma, {
      where: { id: decodedPayload.userId },
      include: { tenant: true },
    });

    if (!user || user.status !== 'ACTIVE') {
      throw new InactiveUserException('المستخدم غير موجود أو غير نشط في النظام');
    }

    if (user.tenant?.isDeleted || user.tenant?.subscriptionStatus === 'SUSPENDED') {
      throw new InactiveUserException('حساب الشبكة موقوف أو محذوف');
    }

    // 3. Verify OTP via hardened OtpService (client widgetAccessToken is NEVER accepted)
    await this.otpService.verifyOtp({
      userId: user.id,
      phoneE164: user.phoneE164 ?? null,
      purpose: 'LOGIN_DEVICE',
      code: cleanOtp,
      ip: clientIp,
    });

    return this.completeTrustedDeviceLogin({
      user,
      deviceFingerprint: cleanFingerprint,
      deviceLabel: input.deviceLabel,
      ip: input.ip,
    });
  }

  async completeTrustedDeviceLogin(params: {
    user: any;
    deviceFingerprint: string;
    deviceLabel?: string | undefined;
    ip?: string | undefined;
  }): Promise<VerifyDeviceOtpOutput> {
    const { user, deviceFingerprint, deviceLabel, ip } = params;

    await this.prisma.$transaction([
      this.prisma.trustedDevice.upsert({
        where: {
          userId_deviceFingerprint: {
            userId: user.id,
            deviceFingerprint,
          },
        },
        create: {
          userId: user.id,
          deviceFingerprint,
          deviceLabel: deviceLabel ?? null,
          lastUsedAt: new Date(),
        },
        update: {
          ...(deviceLabel ? { deviceLabel } : {}),
          lastUsedAt: new Date(),
        },
      }),
      this.prisma.user.update({
        where: { id: user.id },
        data: {
          lastLoginAt: new Date(),
          ...(ip ? { lastLoginIp: ip } : {}),
        },
        select: { id: true },
      }),
    ]);

    if (this.auditLogger) {
      await this.auditLogger.log(
        user.tenantId,
        user.id,
        'LOGIN',
        'User',
        user.id,
        'دخول من جهاز جديد تم التحقق منه',
        'SUCCESS'
      );
    }

    const token = signToken({
      userId: user.id,
      tenantId: user.tenantId,
      role: user.role,
    });

    return {
      token,
      user: {
        id: user.id,
        username: user.username,
        fullName: user.fullName,
        email: user.email,
        role: user.role,
        tenantId: user.tenantId,
        networkName: user.tenant?.name ?? user.tenantId,
      },
    };
  }
}
