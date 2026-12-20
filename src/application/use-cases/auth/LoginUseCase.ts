// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/use-cases/auth/LoginUseCase.ts
// Application Use Case: User Authentication & JWT Issuance (Rule 14, Rule 19)
// ============================================================================

import { IUserRepository } from '../../interfaces/IUserRepository.js';
import { IAuditLogger } from '../../interfaces/IAuditLogger.js';
import { verifyPassword } from '../../../infrastructure/security/password.js';
import { signToken, signTempToken } from '../../../infrastructure/security/jwt.js';
import { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';
import { IEmailService, defaultEmailService } from '../../../infrastructure/email/EmailService.js';
import { InvalidCredentialsException } from '../../../domain/exceptions/InvalidCredentialsException.js';
import { InactiveUserException } from '../../../domain/exceptions/InactiveUserException.js';
import { PendingApprovalException } from '../../../domain/exceptions/PendingApprovalException.js';
import { MaintenanceException } from '../../../domain/exceptions/MaintenanceException.js';
import { getMaintenanceConfig } from '../../../presentation/http/middlewares/maintenanceMiddleware.js';
import { OtpService } from '../../services/OtpService.js';
import { EmailOtpProvider } from '../../../infrastructure/otp/EmailOtpProvider.js';
import { maskPhone } from '../../../domain/utils/phoneNormalizer.js';
import {
  OTP_CHANNELS,
  OTP_DELIVERY_MODES,
  type OtpChannel,
  type OtpDeliveryMode,
} from '../../interfaces/IOtpProvider.js';
import { OtpConfigService } from '../../services/OtpConfigService.js';
import {
  maskEmailAddress,
  OrchestratedOtpService,
} from '../../services/OrchestratedOtpService.js';

export interface LoginInput {
  identifier?: string | undefined;
  username?: string | undefined;
  password: string;
  ip?: string | undefined;
  deviceFingerprint?: string | undefined;
  deviceLabel?: string | undefined;
}

export interface LoginOutput {
  token?: string | undefined;
  user?: {
    id: string;
    username: string;
    fullName: string;
    email?: string | null | undefined;
    role: string;
    tenantId: string;
    networkName?: string | undefined;
  } | undefined;
  requiresDeviceVerification?: boolean | undefined;
  tempToken?: string | undefined;
  requestId?: string | undefined;
  channel?: OtpChannel | 'WHATSAPP' | undefined;
  otpChannelMode?: OtpDeliveryMode | undefined;
  availableChannels?: Array<'EMAIL' | 'WHATSAPP'> | undefined;
  emailMasked?: string | undefined;
  phoneMasked?: string | null | undefined;
  retryAfterSeconds?: number | undefined;
  expiresIn?: number | undefined;
  message?: string | undefined;
}

// Precomputed cost-10 bcrypt hash used when user is not found to mitigate timing enumeration attacks
const DUMMY_PASSWORD_HASH = '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';

export class LoginUseCase {
  private readonly otpService: OtpService;
  private readonly otpConfigService: OtpConfigService;
  private readonly orchestratedOtpService: OrchestratedOtpService;

  constructor(
    private readonly userRepository: IUserRepository,
    private readonly auditLogger?: IAuditLogger,
    private readonly prisma: PrismaClient = defaultPrisma,
    private readonly emailService: IEmailService = defaultEmailService,
    otpService?: OtpService,
    orchestratedOtpService?: OrchestratedOtpService
  ) {
    this.otpService =
      otpService ??
      new OtpService(this.prisma, {
        emailProvider: new EmailOtpProvider(this.emailService),
      });
    this.otpConfigService = new OtpConfigService(this.prisma);
    this.orchestratedOtpService =
      orchestratedOtpService ??
      new OrchestratedOtpService(this.prisma, {
        otpService: this.otpService,
        configService: this.otpConfigService,
      });
  }

  async execute(input: LoginInput): Promise<LoginOutput> {
    const rawIdentifier = input.identifier || input.username;
    const trimmedIdentifier = rawIdentifier?.trim();
    if (!trimmedIdentifier || !input.password) {
      throw new InvalidCredentialsException('بيانات الدخول غير صحيحة');
    }

    const user = typeof this.userRepository.findByIdentifier === 'function'
      ? await this.userRepository.findByIdentifier(trimmedIdentifier)
      : await this.userRepository.findByUsername(trimmedIdentifier);

    if (!user) {
      await verifyPassword(input.password, DUMMY_PASSWORD_HASH);
      throw new InvalidCredentialsException('بيانات الدخول غير صحيحة');
    }

    // 1. Verify password FIRST before checking account or tenant status to prevent enumeration
    const isMatch = await verifyPassword(input.password, user.passwordHash);
    if (!isMatch) {
      if (this.auditLogger) {
        await this.auditLogger.log(
          user.tenantId,
          user.id,
          'LOGIN',
          'User',
          user.id,
          `Failed login attempt for user "${user.username}"`,
          'FAILURE'
        );
      }
      throw new InvalidCredentialsException('بيانات الدخول غير صحيحة');
    }

    // 2. Platform Maintenance Mode Guard (Checked ONLY after successful password verification)
    // Non-super-admin users are rejected with HTTP 503 MAINTENANCE.
    // SUPER_ADMIN users bypass maintenance mode to administer the system.
    const maintenance = await getMaintenanceConfig(this.prisma);
    if (maintenance.enabled && user.role !== 'SUPER_ADMIN') {
      throw new MaintenanceException(maintenance);
    }

    // 3. Tenant-level archive, approval, and suspension lookup
    const tenant = await this.prisma.tenant.findUnique({
      where: { id: user.tenantId },
    });

    if (tenant && tenant.isDeleted) {
      if (this.auditLogger) {
        await this.auditLogger.log(
          user.tenantId,
          user.id,
          'LOGIN',
          'User',
          user.id,
          `Login attempt for archived tenant "${tenant.name}" by user "${user.username}"`,
          'FAILURE'
        );
      }
      throw new InactiveUserException(
        'هذا الحساب غير نشط حالياً. للاستفسار أو طلب استعادة الحساب، يرجى التواصل مع فريق الدعم الفني.'
      );
    }

    // 3. User-level status enforcement
    if (user.status === 'INACTIVE' || user.status !== 'ACTIVE') {
      if (this.auditLogger) {
        await this.auditLogger.log(
          user.tenantId,
          user.id,
          'LOGIN',
          'User',
          user.id,
          `Login attempt for inactive user "${user.username}"`,
          'FAILURE'
        );
      }
      throw new InactiveUserException('هذا الحساب معطل، يرجى التواصل مع مسؤول النظام');
    }

    // 4. Tenant-level approval and suspension enforcement
    if (tenant) {
      if (tenant.approvalStatus === 'PENDING') {
        throw new PendingApprovalException('حسابك قيد المراجعة من الإدارة');
      }
      if (tenant.approvalStatus === 'REJECTED') {
        throw new InactiveUserException('تم رفض طلب تسجيل هذا الحساب من الإدارة');
      }
      if (tenant.subscriptionStatus === 'SUSPENDED') {
        throw new InactiveUserException('تم إيقاف هذا الحساب مؤقتاً، يرجى التواصل مع إدارة المنصة');
      }
    }

    // ------------------------------------------------------------------------
    // Device Fingerprint & Trust Verification (Security Rule 14 - Fail Closed)
    // ------------------------------------------------------------------------
    if (input.deviceFingerprint && input.deviceFingerprint.trim().length > 0) {
      const cleanFingerprint = input.deviceFingerprint.trim();
      const trustedDevice = await this.prisma.trustedDevice.findUnique({
        where: {
          userId_deviceFingerprint: {
            userId: user.id,
            deviceFingerprint: cleanFingerprint,
          },
        },
      });

      if (trustedDevice) {
        // Known trusted device: update lastUsedAt and proceed with normal login
        await this.prisma.trustedDevice.update({
          where: { id: trustedDevice.id },
          data: {
            lastUsedAt: new Date(),
            deviceLabel: input.deviceLabel ?? trustedDevice.deviceLabel,
          },
        });
      } else {
        const channelStatus = await this.otpConfigService.getEffectiveChannelStatus();
        const hasVerifiedPhone = Boolean(user.phoneE164 && user.phoneVerifiedAt);
        const maskedEmail = maskEmailAddress(user.email);
        const maskedPhone = hasVerifiedPhone ? maskPhone(user.phoneE164) : null;

        // USER_CHOICE with verified phone + WhatsApp enabled: let user select channel via /auth/otp/request
        if (
          channelStatus.otpChannelMode === OTP_DELIVERY_MODES.USER_CHOICE &&
          channelStatus.whatsappEnabled &&
          hasVerifiedPhone
        ) {
          const tempToken = signTempToken({
            userId: user.id,
            tenantId: user.tenantId,
          });
          return {
            requiresDeviceVerification: true,
            tempToken,
            otpChannelMode: OTP_DELIVERY_MODES.USER_CHOICE,
            availableChannels: ['EMAIL', 'WHATSAPP'],
            emailMasked: maskedEmail,
            phoneMasked: maskedPhone,
            message: 'اختر وسيلة استلام رمز التحقق (واتساب أو البريد الإلكتروني) لتأكيد هذا الجهاز الجديد',
          };
        }

        // WHATSAPP mode with verified phone + WhatsApp enabled: server orchestrates MSG91 send (NO silent fallback)
        if (
          channelStatus.otpChannelMode === OTP_DELIVERY_MODES.WHATSAPP &&
          channelStatus.whatsappEnabled &&
          hasVerifiedPhone
        ) {
          const waResult = await this.orchestratedOtpService.requestOtp({
            purpose: 'LOGIN_DEVICE',
            channel: OTP_CHANNELS.WHATSAPP,
            userId: user.id,
            email: user.email ?? null,
            phoneE164: user.phoneE164 ?? null,
            phoneVerifiedAt: user.phoneVerifiedAt ?? null,
            ip: input.ip || 'unknown',
          });

          const tempToken = signTempToken({
            userId: user.id,
            tenantId: user.tenantId,
          });

          return {
            requiresDeviceVerification: true,
            tempToken,
            requestId: waResult.requestId,
            channel: OTP_CHANNELS.WHATSAPP,
            otpChannelMode: OTP_DELIVERY_MODES.WHATSAPP,
            availableChannels: ['WHATSAPP'],
            emailMasked: maskedEmail,
            phoneMasked: maskedPhone,
            retryAfterSeconds: waResult.retryAfterSeconds,
            expiresIn: waResult.expiresIn,
            message: 'تم إرسال كود تحقق عبر واتساب لأن هذا جهاز جديد',
          };
        }

        // Default / EMAIL / legacy SMS path via hardened OtpService (STRICT FAIL-CLOSED)
        const otpResult = await this.otpService.issueAndSendOtp({
          userId: user.id,
          purpose: 'LOGIN_DEVICE',
          email: user.email ?? null,
          phoneE164: user.phoneE164 ?? null,
          phoneVerifiedAt: user.phoneVerifiedAt ?? null,
          ip: input.ip || 'unknown',
          preferredMode:
            channelStatus.otpChannelMode === OTP_DELIVERY_MODES.EMAIL
              ? OTP_DELIVERY_MODES.EMAIL
              : undefined,
        });

        const tempToken = signTempToken({
          userId: user.id,
          tenantId: user.tenantId,
        });

        return {
          requiresDeviceVerification: true,
          tempToken,
          channel: otpResult.channel,
          otpChannelMode: channelStatus.otpChannelMode,
          availableChannels: ['EMAIL'],
          emailMasked: maskedEmail,
          ...(otpResult.channel === OTP_CHANNELS.SMS ? { phoneMasked: maskPhone(user.phoneE164) } : {}),
          message:
            otpResult.channel === OTP_CHANNELS.SMS
              ? 'تم إرسال كود تحقق عبر رسالة نصية (SMS) لأن هذا جهاز جديد'
              : 'تم إرسال كود تحقق لبريدك لأن هذا جهاز جديد',
        };
      }
    }

    // Update last login details
    await this.userRepository.updateLastLogin(user.id, input.ip);

    // Generate 24h JWT token containing authenticated context
    const token = signToken({
      userId: user.id,
      tenantId: user.tenantId,
      role: user.role,
    });

    if (this.auditLogger) {
      await this.auditLogger.log(
        user.tenantId,
        user.id,
        'LOGIN',
        'User',
        user.id,
        `User "${user.username}" (${user.role}) logged in successfully`,
        'SUCCESS'
      );
    }

    return {
      token,
      user: {
        id: user.id,
        username: user.username,
        fullName: user.fullName,
        email: user.email,
        role: user.role,
        tenantId: user.tenantId,
        networkName: tenant?.name ?? user.tenantId,
      },
    };
  }
}
