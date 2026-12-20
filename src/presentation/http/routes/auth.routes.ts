// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/presentation/http/routes/auth.routes.ts
// Presentation Route: Authentication Endpoints (Rule 14, Rule 19)
// ============================================================================

import fs from 'node:fs';
import path from 'node:path';
import { FastifyInstance, FastifyPluginAsync, FastifyReply } from 'fastify';
import {
  loginSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  verifyDeviceOtpSchema,
  deleteAccountSchema,
  sendPhoneOtpSchema,
  verifyPhoneOtpSchema,
  orchestratedOtpRequestSchema,
  orchestratedOtpVerifySchema,
} from '../../validators/auth.validator.js';
import { registerSchema } from '../../validators/register.validator.js';
import { LoginUseCase } from '../../../application/use-cases/auth/LoginUseCase.js';
import { VerifyDeviceOtpUseCase } from '../../../application/use-cases/auth/VerifyDeviceOtpUseCase.js';
import { RegisterTenantUseCase } from '../../../application/use-cases/auth/RegisterTenantUseCase.js';
import { RequestPasswordResetUseCase } from '../../../application/use-cases/auth/RequestPasswordResetUseCase.js';
import { ResetPasswordWithOtpUseCase } from '../../../application/use-cases/auth/ResetPasswordWithOtpUseCase.js';
import { DeleteOwnAccountUseCase, ForbiddenAccountDeletionException } from '../../../application/use-cases/auth/DeleteOwnAccountUseCase.js';
import { OTP_CHANNELS, OTP_DELIVERY_MODES } from '../../../application/interfaces/IOtpProvider.js';
import { OtpService } from '../../../application/services/OtpService.js';
import {
  maskEmailAddress,
  OrchestratedOtpService,
} from '../../../application/services/OrchestratedOtpService.js';
import { OtpConfigService } from '../../../application/services/OtpConfigService.js';
import {
  defaultMsg91WidgetClient,
  type IMsg91WidgetClient,
} from '../../../infrastructure/otp/Msg91WidgetClient.js';
import { resolveEffectiveOtpDeliveryMode } from '../../../application/use-cases/settings/GetPublicSettingsUseCase.js';
import { PrismaUserRepository } from '../../../infrastructure/database/repositories/PrismaUserRepository.js';
import { AuditLogger } from '../../../infrastructure/logging/AuditLogger.js';
import { InvalidCredentialsException } from '../../../domain/exceptions/InvalidCredentialsException.js';
import { InactiveUserException } from '../../../domain/exceptions/InactiveUserException.js';
import { PendingApprovalException } from '../../../domain/exceptions/PendingApprovalException.js';
import { ConflictException } from '../../../domain/exceptions/ConflictException.js';
import {
  InvalidOtpException,
  InvalidPhoneException,
  OtpChannelUnavailableException,
  OtpLockedException,
  OtpRateLimitedException,
  OtpSendFailedException,
  OtpWhatsappBlockedException,
  OtpWhatsappLockedException,
} from '../../../domain/exceptions/OtpExceptions.js';
import { MaintenanceException } from '../../../domain/exceptions/MaintenanceException.js';
import { maskPhone, normalizePhone } from '../../../domain/utils/phoneNormalizer.js';
import { authMiddleware } from '../middlewares/authMiddleware.js';
import { prisma } from '../../../infrastructure/database/prisma.js';
import {
  findUserFirstSafe,
  findUserUniqueSafe,
  hasOrchestratedOtpTables,
  updateUserPhoneWithFallback,
  updateUserSafe,
} from '../../../infrastructure/database/otpSchemaFallback.js';
import { verifyTempToken, verifyToken } from '../../../infrastructure/security/jwt.js';
import { hashPassword } from '../../../infrastructure/security/password.js';
import { prismaErrorHandler } from '../errors/prismaErrorHandler.js';

export interface AuthRoutesOptions {
  otpService?: OtpService | undefined;
  msg91WidgetClient?: IMsg91WidgetClient | undefined;
}

function trySendOtpError(err: any, reply: FastifyReply): boolean {
  if (err instanceof OtpWhatsappLockedException || err?.code === 'OTP_WHATSAPP_LOCKED') {
    reply.status(423).send({
      success: false,
      errorCode: 'OTP_WHATSAPP_LOCKED',
      errorMessage: err.message,
    });
    return true;
  }

  if (err instanceof OtpWhatsappBlockedException || err?.code === 'OTP_WHATSAPP_BLOCKED') {
    const retryAfterSeconds = Number(err.retryAfterSeconds) || 300;
    reply
      .header('Retry-After', String(retryAfterSeconds))
      .status(429)
      .send({
        success: false,
        errorCode: 'OTP_WHATSAPP_BLOCKED',
        errorMessage: err.message,
        retryAfterSeconds,
      });
    return true;
  }

  if (err instanceof OtpChannelUnavailableException || err?.code === 'OTP_CHANNEL_UNAVAILABLE') {
    reply.status(503).send({
      success: false,
      errorCode: 'OTP_CHANNEL_UNAVAILABLE',
      errorMessage: err.message,
      ...(err.suggestedChannel ? { suggestedChannel: err.suggestedChannel } : {}),
    });
    return true;
  }

  if (err instanceof OtpLockedException || err?.code === 'OTP_LOCKED') {
    const retryAfterSeconds = Number(err.retryAfterSeconds) || 900;
    reply
      .header('Retry-After', String(retryAfterSeconds))
      .status(429)
      .send({
        success: false,
        errorCode: 'OTP_LOCKED',
        errorMessage: err.message,
        retryAfterSeconds,
      });
    return true;
  }

  if (err instanceof OtpRateLimitedException || err?.code === 'OTP_RATE_LIMITED') {
    const retryAfterSeconds = Number(err.retryAfterSeconds) || 60;
    reply
      .header('Retry-After', String(retryAfterSeconds))
      .status(429)
      .send({
        success: false,
        errorCode: 'OTP_RATE_LIMITED',
        errorMessage: err.message,
        retryAfterSeconds,
      });
    return true;
  }

  if (err instanceof OtpSendFailedException || err?.code === 'OTP_SEND_FAILED') {
    reply.status(503).send({
      success: false,
      errorCode: 'OTP_SEND_FAILED',
      errorMessage: err.message,
    });
    return true;
  }

  if (err instanceof InvalidPhoneException || err?.code === 'INVALID_PHONE') {
    reply.status(400).send({
      success: false,
      errorCode: 'INVALID_PHONE',
      errorMessage: err.message,
    });
    return true;
  }

  if (err instanceof InvalidOtpException || err?.code === 'INVALID_OR_EXPIRED_OTP') {
    reply.status(400).send({
      success: false,
      errorCode: 'INVALID_OR_EXPIRED_OTP',
      errorMessage: err.message,
    });
    return true;
  }

  return false;
}

export const authRoutes: FastifyPluginAsync<AuthRoutesOptions> = async (
  fastify: FastifyInstance,
  options: AuthRoutesOptions
): Promise<void> => {
  const userRepository = new PrismaUserRepository();
  const auditLogger = new AuditLogger();
  const otpService = options.otpService ?? new OtpService(prisma);
  const otpConfigService = new OtpConfigService(prisma);
  const msg91WidgetClient = options.msg91WidgetClient ?? defaultMsg91WidgetClient;
  const orchestratedOtpService = new OrchestratedOtpService(prisma, {
    otpService,
    configService: otpConfigService,
    widgetClient: msg91WidgetClient,
  });
  const loginUseCase = new LoginUseCase(
    userRepository,
    auditLogger,
    prisma,
    undefined,
    otpService,
    orchestratedOtpService
  );
  const verifyDeviceOtpUseCase = new VerifyDeviceOtpUseCase(
    prisma,
    auditLogger,
    otpService
  );
  const registerTenantUseCase = new RegisterTenantUseCase(prisma, auditLogger);
  const requestPasswordResetUseCase = new RequestPasswordResetUseCase(prisma, undefined, otpService);
  const resetPasswordWithOtpUseCase = new ResetPasswordWithOtpUseCase(
    prisma,
    auditLogger,
    otpService
  );
  const deleteOwnAccountUseCase = new DeleteOwnAccountUseCase(prisma, auditLogger);

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/login
  // --------------------------------------------------------------------------
  fastify.post('/login', async (request, reply) => {
    const parseResult = loginSchema.safeParse(request.body);

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات تسجيل الدخول غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const identifier = parseResult.data.identifier || parseResult.data.username || '';
      const result = await loginUseCase.execute({
        identifier,
        username: identifier,
        password: parseResult.data.password,
        deviceFingerprint: parseResult.data.deviceFingerprint,
        deviceLabel: parseResult.data.deviceLabel,
        ip: request.ip,
      });

      return reply.status(200).send({
        success: true,
        data: result,
      });
    } catch (err: any) {
      if (
        err instanceof MaintenanceException ||
        err?.name === 'MaintenanceException' ||
        err?.errorCode === 'MAINTENANCE' ||
        err?.code === 'MAINTENANCE'
      ) {
        return reply.status(503).send({
          success: false,
          errorCode: 'MAINTENANCE',
          message:
            err.message ||
            err.messageAr ||
            'النظام تحت الصيانة حالياً، يرجى المحاولة لاحقاً',
          errorMessage:
            err.message ||
            err.messageAr ||
            'النظام تحت الصيانة حالياً، يرجى المحاولة لاحقاً',
          messageAr: err.messageAr,
          messageEn: err.messageEn,
          expectedEndAt: err.expectedEndAt ?? null,
        });
      }

      if (
        err instanceof PendingApprovalException ||
        err.name === 'PendingApprovalException' ||
        err.code === 'ACCOUNT_PENDING_APPROVAL' ||
        err.errorCode === 'ACCOUNT_PENDING_APPROVAL'
      ) {
        return reply.status(403).send({
          success: false,
          errorCode: 'ACCOUNT_PENDING_APPROVAL',
          errorMessage: err.message,
        });
      }

      if (err instanceof InactiveUserException || err.name === 'InactiveUserException') {
        return reply.status(403).send({
          success: false,
          errorCode: 'ACCOUNT_INACTIVE',
          errorMessage: err.message,
        });
      }

      if (err instanceof InvalidCredentialsException) {
        return reply.status(401).send({
          success: false,
          errorCode: 'INVALID_CREDENTIALS',
          errorMessage: err.message,
        });
      }

      if (trySendOtpError(err, reply)) {
        return;
      }

      fastify.log.error(err, 'Unexpected login error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ داخلي أثناء تسجيل الدخول',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/register
  // Public self-registration for new network/tenant & initial TENANT_ADMIN user
  // --------------------------------------------------------------------------
  fastify.post('/register', async (request, reply) => {
    const parseResult = registerSchema.safeParse(request.body);

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات التسجيل غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const result = await registerTenantUseCase.execute({
        networkName: parseResult.data.networkName,
        adminFullName: parseResult.data.adminFullName,
        username: parseResult.data.username,
        email: parseResult.data.email,
        password: parseResult.data.password,
        phone: parseResult.data.phone,
        ip: request.ip,
      });

      return reply.status(201).send({
        success: true,
        data: result,
      });
    } catch (err: any) {
      if (err instanceof ConflictException || err.name === 'ConflictException') {
        return reply.status(409).send({
          success: false,
          errorCode: err.errorCode || 'CONFLICT',
          errorMessage: err.message,
        });
      }

      if (trySendOtpError(err, reply)) {
        return;
      }

      fastify.log.error(err, 'Unexpected registration error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ داخلي أثناء تسجيل الحساب',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/forgot-password
  // Request Password Reset OTP via Email
  // --------------------------------------------------------------------------
  fastify.post('/forgot-password', async (request, reply) => {
    const parseResult = forgotPasswordSchema.safeParse(request.body);

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'البريد الإلكتروني غير صالح',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const result = await requestPasswordResetUseCase.execute({
        email: parseResult.data.email,
        ip: request.ip,
      });

      return reply.status(200).send({
        success: true,
        data: result,
      });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }

      fastify.log.error(err, 'Unexpected forgot-password error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء معالجة طلب استعادة كلمة المرور',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/reset-password
  // Verify OTP and reset password
  // --------------------------------------------------------------------------
  fastify.post('/reset-password', async (request, reply) => {
    const parseResult = resetPasswordSchema.safeParse(request.body);

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات إعادة تعيين كلمة المرور غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const result = await resetPasswordWithOtpUseCase.execute({
        email: parseResult.data.email,
        otpCode: parseResult.data.otpCode,
        newPassword: parseResult.data.newPassword,
        ip: request.ip,
      });

      return reply.status(200).send({
        success: true,
        data: result,
      });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }

      fastify.log.error(err, 'Unexpected reset-password error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء إعادة تعيين كلمة المرور',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/verify-device-otp
  // Verify OTP for new device login, register TrustedDevice, and issue JWT
  // --------------------------------------------------------------------------
  fastify.post('/verify-device-otp', async (request, reply) => {
    const parseResult = verifyDeviceOtpSchema.safeParse(request.body);

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات تأكيد الجهاز غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const result = await verifyDeviceOtpUseCase.execute({
        tempToken: parseResult.data.tempToken,
        otpCode: parseResult.data.otpCode,
        deviceFingerprint: parseResult.data.deviceFingerprint,
        deviceLabel: parseResult.data.deviceLabel,
        ip: request.ip,
        userAgent: (request.headers['user-agent'] as string) || undefined,
      });

      return reply.status(200).send({
        success: true,
        data: result,
      });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }

      if (err instanceof InactiveUserException || err.name === 'InactiveUserException') {
        return reply.status(403).send({
          success: false,
          errorCode: 'ACCOUNT_INACTIVE',
          errorMessage: err.message,
        });
      }

      fastify.log.error(err, 'Unexpected verify-device-otp error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء تأكيد الجهاز',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/resend-device-otp
  // Resend OTP for new device login via hardened OtpService (60s cooldown,
  // 5/hr user, 10/hr IP, daily cap, HMAC-SHA256+salt, fail-closed)
  // --------------------------------------------------------------------------
  fastify.post('/resend-device-otp', async (request, reply) => {
    const body = (request.body as any) || {};
    const { tempToken } = body;

    if (!tempToken || typeof tempToken !== 'string') {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'رمز الجلسة المؤقت مطلوب',
      });
    }

    let payload: any;
    try {
      payload = verifyTempToken(tempToken);
    } catch {
      return reply.status(401).send({
        success: false,
        errorCode: 'INVALID_TEMP_TOKEN',
        errorMessage: 'انتهت صلاحية الجلسة، يرجى إعادة تسجيل الدخول',
      });
    }

    try {
      const user = await findUserUniqueSafe(prisma, {
        where: { id: payload.userId },
      });

      if (!user || user.status !== 'ACTIVE' || (!user.email && !user.phoneE164)) {
        return reply.status(404).send({
          success: false,
          errorCode: 'USER_NOT_FOUND',
          errorMessage: 'تعذر العثور على المستخدم أو لا يوجد بريد إلكتروني مسجل',
        });
      }

      const effectiveMode = await resolveEffectiveOtpDeliveryMode(prisma);
      const otpResult = await otpService.issueAndSendOtp({
        userId: user.id,
        purpose: 'LOGIN_DEVICE',
        email: user.email ?? null,
        phoneE164: user.phoneE164 ?? null,
        phoneVerifiedAt: user.phoneVerifiedAt ?? null,
        ip: request.ip || 'unknown',
        preferredMode:
          effectiveMode === OTP_DELIVERY_MODES.EMAIL
            ? OTP_DELIVERY_MODES.EMAIL
            : undefined,
      });

      return reply.status(200).send({
        success: true,
        channel: otpResult.channel,
        message:
          otpResult.channel === OTP_CHANNELS.SMS
            ? 'تم إرسال رمز تحقق جديد عبر رسالة نصية (SMS) بنجاح'
            : 'تم إرسال رمز تحقق جديد إلى بريدك الإلكتروني بنجاح',
      });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }

      fastify.log.error(err, 'Unexpected resend-device-otp error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء إعادة إرسال رمز التحقق',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/phone/send-otp
  // Authenticated profile phone verification: send OTP via OtpService
  // --------------------------------------------------------------------------
  fastify.post('/phone/send-otp', { preHandler: authMiddleware }, async (request, reply) => {
    const parseResult = sendPhoneOtpSchema.safeParse(request.body ?? {});

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات طلب التحقق من الهاتف غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const { userId } = request.user!;
      const user = await findUserUniqueSafe(prisma, {
        where: { id: userId },
      });

      if (!user || user.status !== 'ACTIVE') {
        return reply.status(404).send({
          success: false,
          errorCode: 'USER_NOT_FOUND',
          errorMessage: 'المستخدم غير موجود',
        });
      }

      const rawPhone = parseResult.data.phone ?? user.phoneE164 ?? user.phone ?? '';
      const normalizedPhone = normalizePhone(rawPhone);
      if (!normalizedPhone) {
        throw new InvalidPhoneException();
      }

      const effectiveMode = await resolveEffectiveOtpDeliveryMode(prisma);
      const otpResult = await otpService.issueAndSendOtp({
        userId: user.id,
        purpose: 'PHONE_VERIFY',
        email: user.email ?? null,
        phoneE164: normalizedPhone,
        phoneVerifiedAt: null,
        ip: request.ip || 'unknown',
        locale: parseResult.data.locale,
        preferredMode:
          effectiveMode === OTP_DELIVERY_MODES.EMAIL
            ? OTP_DELIVERY_MODES.EMAIL
            : undefined,
      });

      return reply.status(200).send({
        success: true,
        data: {
          channel: otpResult.channel,
          fallbackUsed: otpResult.fallbackUsed,
          phoneMasked: maskPhone(normalizedPhone),
          expiresAt: otpResult.expiresAt.toISOString(),
        },
        message:
          otpResult.channel === OTP_CHANNELS.SMS
            ? 'تم إرسال رمز توثيق الهاتف عبر رسالة نصية (SMS) بنجاح'
            : 'تم إرسال رمز توثيق الهاتف إلى بريدك الإلكتروني بنجاح',
      });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }

      fastify.log.error(err, 'Unexpected phone/send-otp error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء إرسال رمز توثيق الهاتف',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/phone/verify
  // Authenticated profile phone verification: verify OTP & mark phone verified
  // --------------------------------------------------------------------------
  fastify.post('/phone/verify', { preHandler: authMiddleware }, async (request, reply) => {
    const parseResult = verifyPhoneOtpSchema.safeParse(request.body ?? {});

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات توثيق الهاتف غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const { userId, tenantId } = request.user!;
      let normalizedPhone: string | null = null;
      if (parseResult.data.phone !== undefined && parseResult.data.phone.trim() !== '') {
        normalizedPhone = normalizePhone(parseResult.data.phone);
        if (!normalizedPhone) {
          throw new InvalidPhoneException();
        }
      }

      const verifyResult = await otpService.verifyOtp({
        userId,
        phoneE164: normalizedPhone,
        purpose: 'PHONE_VERIFY',
        code: parseResult.data.otpCode,
        ip: request.ip || 'unknown',
      });
      const verifiedPhone = verifyResult.phoneE164 || normalizedPhone;

      const phoneVerifiedAt = new Date();

      await updateUserPhoneWithFallback(prisma, userId, {
        ...(verifiedPhone ? { phone: verifiedPhone, phoneE164: verifiedPhone } : {}),
        phoneVerifiedAt,
      });

      await auditLogger.log(
        tenantId,
        userId,
        'UPDATE',
        'User',
        userId,
        `Phone number verified (${maskPhone(verifiedPhone) ?? 'unknown'})`,
        'SUCCESS'
      );

      return reply.status(200).send({
        success: true,
        data: {
          phone: verifiedPhone,
          phoneE164: verifiedPhone,
          phoneVerifiedAt: phoneVerifiedAt.toISOString(),
        },
        message: 'تم توثيق رقم الهاتف بنجاح',
      });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }

      fastify.log.error(err, 'Unexpected phone/verify error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء توثيق رقم الهاتف',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/otp/request
  // Server-orchestrated OTP request (EMAIL | WHATSAPP) for:
  //   - LOGIN_DEVICE (requires valid tempToken from password-verified /login)
  //   - PHONE_VERIFY (requires Authorization Bearer JWT)
  //   - PASSWORD_RESET (requires email; anti-enumeration + phoneVerifiedAt on WA)
  // --------------------------------------------------------------------------
  fastify.post('/otp/request', async (request, reply) => {
    const parseResult = orchestratedOtpRequestSchema.safeParse(request.body ?? {});
    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات طلب رمز التحقق غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    const { purpose, channel, tempToken, email, phone, locale, retryRequestId } = parseResult.data;
    const clientIp = request.ip || 'unknown';

    try {
      if (purpose === 'LOGIN_DEVICE') {
        if (!tempToken) {
          return reply.status(400).send({
            success: false,
            errorCode: 'VALIDATION_ERROR',
            errorMessage: 'رمز الجلسة المؤقت مطلوب بعد التحقق من كلمة المرور',
          });
        }
        let payload: { userId: string; tenantId: string };
        try {
          payload = verifyTempToken(tempToken);
        } catch {
          return reply.status(401).send({
            success: false,
            errorCode: 'INVALID_TEMP_TOKEN',
            errorMessage: 'انتهت صلاحية الجلسة المؤقتة، يرجى إعادة تسجيل الدخول',
          });
        }

        const user = await findUserUniqueSafe(prisma, { where: { id: payload.userId } });
        if (!user || user.status !== 'ACTIVE') {
          return reply.status(403).send({
            success: false,
            errorCode: 'ACCOUNT_INACTIVE',
            errorMessage: 'الحساب غير نشط',
          });
        }

        // F-03: Phone comes strictly from stored user record, never client body
        const result = await orchestratedOtpService.requestOtp({
          purpose: 'LOGIN_DEVICE',
          channel,
          userId: user.id,
          email: user.email ?? null,
          phoneE164: user.phoneE164 ?? null,
          phoneVerifiedAt: user.phoneVerifiedAt ?? null,
          ip: clientIp,
          locale,
          retryRequestId,
        });

        return reply.status(200).send({ success: true, data: result });
      }

      if (purpose === 'PHONE_VERIFY') {
        const authHeader = request.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
          return reply.status(401).send({
            success: false,
            errorCode: 'UNAUTHORIZED',
            errorMessage: 'المصادقة مطلوبة لتوثيق رقم الهاتف',
          });
        }
        let jwtUser: { userId: string; tenantId: string; role: string };
        try {
          jwtUser = verifyToken(authHeader.slice(7).trim());
        } catch {
          return reply.status(401).send({
            success: false,
            errorCode: 'UNAUTHORIZED',
            errorMessage: 'رمز الجلسة غير صالح أو منتهي الصلاحية',
          });
        }

        const user = await findUserUniqueSafe(prisma, { where: { id: jwtUser.userId } });
        if (!user || user.status !== 'ACTIVE') {
          return reply.status(404).send({
            success: false,
            errorCode: 'USER_NOT_FOUND',
            errorMessage: 'المستخدم غير موجود',
          });
        }

        const rawPhone = phone ?? user.phoneE164 ?? user.phone ?? '';
        const normalizedPhone = normalizePhone(rawPhone);
        if (!normalizedPhone) {
          throw new InvalidPhoneException();
        }

        const result = await orchestratedOtpService.requestOtp({
          purpose: 'PHONE_VERIFY',
          channel,
          userId: user.id,
          email: user.email ?? null,
          phoneE164: normalizedPhone,
          phoneVerifiedAt: null,
          ip: clientIp,
          locale,
          retryRequestId,
        });

        return reply.status(200).send({ success: true, data: result });
      }

      // PASSWORD_RESET
      if (!email) {
        return reply.status(400).send({
          success: false,
          errorCode: 'VALIDATION_ERROR',
          errorMessage: 'البريد الإلكتروني مطلوب لاستعادة كلمة المرور',
        });
      }

      // F-04: Reject WHATSAPP BEFORE user lookup when mode=EMAIL or WhatsApp disabled
      if (channel === OTP_CHANNELS.WHATSAPP) {
        const chStatus = await otpConfigService.getEffectiveChannelStatus();
        if (chStatus.otpChannelMode === OTP_DELIVERY_MODES.EMAIL || !chStatus.whatsappEnabled) {
          throw new OtpChannelUnavailableException(
            'التحقق عبر واتساب غير متاح حالياً. يمكنك استخدام البريد الإلكتروني',
            OTP_CHANNELS.EMAIL
          );
        }
      }

      // Enforce per-IP hourly send limit BEFORE user lookup (anti-enumeration)
      await otpService.enforceIpSendLimit(clientIp, 'PASSWORD_RESET');

      const normalizedEmail = email.trim().toLowerCase();
      const user = await findUserFirstSafe(prisma, {
        where: { email: { equals: normalizedEmail, mode: 'insensitive' } },
      });

      if (channel === OTP_CHANNELS.WHATSAPP) {
        // F-03 + Anti-enumeration: unified error if user missing OR phone unverified
        if (!user || user.status !== 'ACTIVE' || !user.phoneE164 || !user.phoneVerifiedAt) {
          throw new OtpChannelUnavailableException(
            'استعادة كلمة المرور عبر واتساب متاحة فقط للحسابات ذات رقم هاتف موثّق. يرجى استخدام البريد الإلكتروني',
            OTP_CHANNELS.EMAIL
          );
        }
      } else if (!user || user.status !== 'ACTIVE' || !user.email) {
        // Anti-enumeration on EMAIL password reset
        return reply.status(200).send({
          success: true,
          data: {
            requestId: null,
            channel: OTP_CHANNELS.EMAIL,
            retryAfterSeconds: 60,
            expiresIn: 300,
            maskedDestination: maskEmailAddress(normalizedEmail),
          },
        });
      }

      const result = await orchestratedOtpService.requestOtp({
        purpose: 'PASSWORD_RESET',
        channel,
        userId: user.id,
        email: user.email ?? normalizedEmail,
        phoneE164: user.phoneE164 ?? null,
        phoneVerifiedAt: user.phoneVerifiedAt ?? null,
        ip: clientIp,
        locale,
        retryRequestId,
      });

      return reply.status(200).send({ success: true, data: result });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }
      fastify.log.error(err, 'Unexpected /auth/otp/request error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء إرسال رمز التحقق',
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/otp/verify
  // Server-orchestrated single-use OTP verification -> completes purpose flow.
  // NEVER accepts client widgetAccessToken.
  // --------------------------------------------------------------------------
  fastify.post('/otp/verify', async (request, reply) => {
    const parseResult = orchestratedOtpVerifySchema.safeParse(request.body ?? {});
    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'بيانات التحقق من الرمز غير صالحة',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    const { requestId, code, purpose: declaredPurpose, tempToken, deviceFingerprint, deviceLabel, newPassword } =
      parseResult.data;
    const clientIp = request.ip || 'unknown';

    try {
      const schemaReady = await hasOrchestratedOtpTables(prisma);
      if (!schemaReady) {
        throw new InvalidOtpException();
      }

      // Inspect stored request purpose to enforce caller credentials BEFORE consuming
      const storedReq = await (prisma as any).otpRequest.findUnique({
        where: { id: requestId },
        select: { id: true, purpose: true, userId: true },
      });

      const effectivePurpose = (declaredPurpose ?? storedReq?.purpose) as
        | 'LOGIN_DEVICE'
        | 'PHONE_VERIFY'
        | 'PASSWORD_RESET'
        | undefined;

      if (!effectivePurpose) {
        // Still apply IP verify limit & unified error when requestId doesn't exist
        await orchestratedOtpService.verifyOtp({
          requestId,
          code,
          ip: clientIp,
        });
        throw new InvalidOtpException();
      }

      if (effectivePurpose === 'LOGIN_DEVICE') {
        if (!tempToken || !deviceFingerprint) {
          return reply.status(400).send({
            success: false,
            errorCode: 'VALIDATION_ERROR',
            errorMessage: 'رمز الجلسة المؤقت وبصمة الجهاز مطلوبان لتأكيد الجهاز',
          });
        }
        let tempPayload: { userId: string; tenantId: string };
        try {
          tempPayload = verifyTempToken(tempToken);
        } catch {
          await otpService.enforceIpVerifyLimit(clientIp, 'LOGIN_DEVICE');
          throw new InvalidOtpException('رمز التحقق المؤقت منتهي الصلاحية أو غير صالح');
        }

        const user = await findUserUniqueSafe(prisma, {
          where: { id: tempPayload.userId },
          include: { tenant: true },
        });
        if (!user || user.status !== 'ACTIVE') {
          throw new InactiveUserException('المستخدم غير موجود أو غير نشط في النظام');
        }
        if (user.tenant?.isDeleted || user.tenant?.subscriptionStatus === 'SUSPENDED') {
          throw new InactiveUserException('حساب الشبكة موقوف أو محذوف');
        }

        await orchestratedOtpService.verifyOtp({
          requestId,
          code,
          expectedPurpose: 'LOGIN_DEVICE',
          expectedUserId: user.id,
          ip: clientIp,
        });

        const loginOutput = await verifyDeviceOtpUseCase.completeTrustedDeviceLogin({
          user,
          deviceFingerprint,
          deviceLabel,
          ip: clientIp,
        });

        return reply.status(200).send({ success: true, data: loginOutput });
      }

      if (effectivePurpose === 'PHONE_VERIFY') {
        const authHeader = request.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
          return reply.status(401).send({
            success: false,
            errorCode: 'UNAUTHORIZED',
            errorMessage: 'المصادقة مطلوبة لتوثيق رقم الهاتف',
          });
        }
        let jwtUser: { userId: string; tenantId: string; role: string };
        try {
          jwtUser = verifyToken(authHeader.slice(7).trim());
        } catch {
          return reply.status(401).send({
            success: false,
            errorCode: 'UNAUTHORIZED',
            errorMessage: 'رمز الجلسة غير صالح أو منتهي الصلاحية',
          });
        }

        const verified = await orchestratedOtpService.verifyOtp({
          requestId,
          code,
          expectedPurpose: 'PHONE_VERIFY',
          expectedUserId: jwtUser.userId,
          ip: clientIp,
        });

        const verifiedPhone = verified.phoneE164;
        if (!verifiedPhone) {
          throw new InvalidPhoneException();
        }
        const phoneVerifiedAt = new Date();

        await updateUserPhoneWithFallback(prisma, jwtUser.userId, {
          phone: verifiedPhone,
          phoneE164: verifiedPhone,
          phoneVerifiedAt,
        });

        await auditLogger.log(
          jwtUser.tenantId,
          jwtUser.userId,
          'UPDATE',
          'User',
          jwtUser.userId,
          `Phone number verified via ${verified.channel} (${maskPhone(verifiedPhone) ?? '****'})`,
          'SUCCESS'
        );

        return reply.status(200).send({
          success: true,
          data: {
            phone: verifiedPhone,
            phoneE164: verifiedPhone,
            phoneMasked: maskPhone(verifiedPhone),
            phoneVerifiedAt: phoneVerifiedAt.toISOString(),
            channel: verified.channel,
          },
          message: 'تم توثيق رقم الهاتف بنجاح',
        });
      }

      // PASSWORD_RESET
      if (!newPassword || newPassword.length < 8) {
        return reply.status(400).send({
          success: false,
          errorCode: 'VALIDATION_ERROR',
          errorMessage: 'كلمة المرور الجديدة مطلوبة ويجب ألا تقل عن 8 أحرف',
        });
      }

      const verified = await orchestratedOtpService.verifyOtp({
        requestId,
        code,
        expectedPurpose: 'PASSWORD_RESET',
        ip: clientIp,
      });

      if (!verified.userId) {
        throw new InvalidOtpException();
      }

      const user = await findUserUniqueSafe(prisma, { where: { id: verified.userId } });
      if (!user || user.status !== 'ACTIVE') {
        throw new InvalidOtpException();
      }

      const newPasswordHash = await hashPassword(newPassword);
      await prisma.user.update({
        where: { id: user.id },
        data: { passwordHash: newPasswordHash },
        select: { id: true },
      });

      await auditLogger.log(
        user.tenantId,
        user.id,
        'UPDATE',
        'User',
        user.id,
        `Password reset via orchestrated OTP (${verified.channel})`,
        'SUCCESS'
      );

      return reply.status(200).send({
        success: true,
        data: {
          success: true,
          message: 'تم إعادة تعيين كلمة المرور بنجاح. يمكنك الآن تسجيل الدخول بكلمة المرور الجديدة.',
        },
      });
    } catch (err: any) {
      if (trySendOtpError(err, reply)) {
        return;
      }
      if (err instanceof InactiveUserException || err?.name === 'InactiveUserException') {
        return reply.status(403).send({
          success: false,
          errorCode: 'ACCOUNT_INACTIVE',
          errorMessage: err.message,
        });
      }
      fastify.log.error(err, 'Unexpected /auth/otp/verify error');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'حدث خطأ أثناء التحقق من الرمز',
      });
    }
  });

  // --------------------------------------------------------------------------
  // GET /api/v1/auth/me
  // Get current authenticated user profile
  // --------------------------------------------------------------------------
  fastify.get('/me', { preHandler: authMiddleware }, async (request, reply) => {
    try {
      const { userId } = request.user!;
      const user = await findUserUniqueSafe(prisma, {
        where: { id: userId },
        include: { tenant: { select: { name: true, slug: true } } },
      });

      if (!user) {
        return reply.status(404).send({
          success: false,
          errorCode: 'USER_NOT_FOUND',
          errorMessage: 'المستخدم غير موجود',
        });
      }

      return reply.status(200).send({
        success: true,
        data: {
          id: user.id,
          username: user.username,
          fullName: user.fullName,
          email: user.email,
          phone: user.phone,
          phoneE164: user.phoneE164 ?? null,
          phoneVerifiedAt: user.phoneVerifiedAt ?? null,
          avatarUrl: user.avatarUrl,
          role: user.role,
          status: user.status,
          tenantId: user.tenantId,
          networkName: user.tenant?.name ?? 'الشبكة الافتراضية',
          tenantSlug: user.tenant?.slug ?? '',
        },
      });
    } catch (err: any) {
      fastify.log.error(err, 'Failed to fetch current user profile');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: 'فشل جلب بيانات الملف الشخصي',
      });
    }
  });

  // --------------------------------------------------------------------------
  // AVATAR STORAGE UTILITIES
  // --------------------------------------------------------------------------
  const AVATAR_UPLOAD_DIR = path.resolve(process.cwd(), 'uploads/avatars');
  try {
    if (!fs.existsSync(AVATAR_UPLOAD_DIR)) {
      fs.mkdirSync(AVATAR_UPLOAD_DIR, { recursive: true });
    }
  } catch (_) {}

  const saveBase64Avatar = (userId: string, base64Input: string): { relativeUrl: string } => {
    let rawBase64 = base64Input.trim();
    let ext = 'jpg';
    const dataUriMatch = rawBase64.match(/^data:image\/([a-zA-Z0-9+.-]+);base64,(.+)$/s);
    if (dataUriMatch && dataUriMatch[1] && dataUriMatch[2]) {
      const rawType = dataUriMatch[1].toLowerCase();
      if (rawType.includes('png')) ext = 'png';
      else if (rawType.includes('webp')) ext = 'webp';
      else ext = 'jpg';
      rawBase64 = dataUriMatch[2].trim();
    }

    const buffer = Buffer.from(rawBase64, 'base64');
    if (buffer.length === 0) {
      throw new Error('بيانات الصورة فارغة أو تالفة');
    }
    if (buffer.length > 5 * 1024 * 1024) {
      throw new Error('حجم الصورة يتجاوز الحد المسموح به (5 ميجابايت)');
    }

    try {
      // Clean up previous avatars of this user to preserve disk space
      try {
        const existing = fs.readdirSync(AVATAR_UPLOAD_DIR);
        for (const file of existing) {
          if (file.startsWith(`avatar_${userId}_`)) {
            fs.unlinkSync(path.join(AVATAR_UPLOAD_DIR, file));
          }
        }
      } catch (_) {}

      const filename = `avatar_${userId}_${Date.now()}.${ext}`;
      const filePath = path.join(AVATAR_UPLOAD_DIR, filename);
      fs.writeFileSync(filePath, buffer);

      return { relativeUrl: `/api/v1/auth/avatar/${filename}` };
    } catch (_) {
      // Serverless / read-only filesystem fallback: return sanitized data URI directly
      return { relativeUrl: `data:image/${ext};base64,${rawBase64}` };
    }
  };

  // --------------------------------------------------------------------------
  // GET /api/v1/auth/avatar/:filename (Public static avatar streaming)
  // --------------------------------------------------------------------------
  fastify.get('/avatar/:filename', async (request: any, reply) => {
    const { filename } = request.params;
    const safeName = path.basename(filename);
    if (safeName !== filename || safeName.includes('..')) {
      return reply.status(400).send({
        success: false,
        errorCode: 'INVALID_FILENAME',
        errorMessage: 'اسم الملف غير صالح',
      });
    }

    const filePath = path.join(AVATAR_UPLOAD_DIR, safeName);
    if (!fs.existsSync(filePath)) {
      return reply.status(404).send({
        success: false,
        errorCode: 'AVATAR_NOT_FOUND',
        errorMessage: 'الصورة غير موجودة',
      });
    }

    const ext = path.extname(safeName).toLowerCase();
    let contentType = 'image/jpeg';
    if (ext === '.png') contentType = 'image/png';
    else if (ext === '.webp') contentType = 'image/webp';

    reply.type(contentType).header('Cache-Control', 'public, max-age=86400');
    return reply.send(fs.createReadStream(filePath));
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/profile/avatar
  // Upload authenticated user avatar (base64 image or direct URL)
  // --------------------------------------------------------------------------
  fastify.post('/profile/avatar', { preHandler: authMiddleware }, async (request, reply) => {
    try {
      const { userId } = request.user!;
      const body = (request.body as any) || {};
      const { imageBase64, avatarUrl } = body;

      let savedUrl: string | null = null;
      if (imageBase64 && typeof imageBase64 === 'string' && imageBase64.trim().length > 0) {
        const res = saveBase64Avatar(userId, imageBase64);
        savedUrl = res.relativeUrl;
      } else if (avatarUrl && typeof avatarUrl === 'string') {
        const trimmed = avatarUrl.trim();
        if (trimmed.length > 500) {
          return reply.status(400).send({
            success: false,
            errorCode: 'VALIDATION_ERROR',
            errorMessage: 'رابط الصورة طويل جداً',
          });
        }
        savedUrl = trimmed.length > 0 ? trimmed : null;
      } else {
        return reply.status(400).send({
          success: false,
          errorCode: 'VALIDATION_ERROR',
          errorMessage: 'يرجى تقديم بيانات الصورة بصيغة Base64 أو رابط صالح',
        });
      }

      const updated = await updateUserSafe(prisma, {
        where: { id: userId },
        data: { avatarUrl: savedUrl },
        include: { tenant: { select: { name: true, slug: true } } },
      });

      return reply.status(200).send({
        success: true,
        data: {
          id: updated.id,
          username: updated.username,
          fullName: updated.fullName,
          email: updated.email,
          phone: updated.phone,
          avatarUrl: updated.avatarUrl,
          role: updated.role,
          status: updated.status,
          tenantId: updated.tenantId,
          networkName: updated.tenant?.name ?? 'الشبكة الافتراضية',
          tenantSlug: updated.tenant?.slug ?? '',
        },
        message: 'تم تحديث الصورة الشخصية بنجاح',
      });
    } catch (err: any) {
      fastify.log.error(err, 'Failed to upload user avatar');
      return reply.status(400).send({
        success: false,
        errorCode: 'AVATAR_UPLOAD_FAILED',
        errorMessage: prismaErrorHandler(err, 'فشل رفع الصورة الشخصية'),
      });
    }
  });

  // --------------------------------------------------------------------------
  // PUT /api/v1/auth/profile
  // Update authenticated user profile details (fullName, phone, avatarUrl)
  // --------------------------------------------------------------------------
  fastify.put('/profile', { preHandler: authMiddleware }, async (request, reply) => {
    try {
      const { userId } = request.user!;
      const body = (request.body as any) || {};
      const { fullName, phone, avatarUrl } = body;

      const dataToUpdate: Record<string, any> = {};
      if (fullName !== undefined) {
        const trimmed = String(fullName).trim();
        if (trimmed.length < 2 || trimmed.length > 100) {
          return reply.status(400).send({
            success: false,
            errorCode: 'VALIDATION_ERROR',
            errorMessage: 'الاسم الكامل يجب أن يكون بين حرفين و 100 حرف',
          });
        }
        dataToUpdate.fullName = trimmed;
      }

      if (phone !== undefined) {
        dataToUpdate.phone = phone ? String(phone).trim() : null;
      }

      if (avatarUrl !== undefined) {
        const trimmedAvatar = avatarUrl ? String(avatarUrl).trim() : null;
        if (trimmedAvatar) {
          // If a base64 payload is provided directly to PUT /profile, persist it gracefully
          if (trimmedAvatar.startsWith('data:image/') || trimmedAvatar.length > 500) {
            try {
              const res = saveBase64Avatar(userId, trimmedAvatar);
              dataToUpdate.avatarUrl = res.relativeUrl;
            } catch (saveErr: any) {
              return reply.status(400).send({
                success: false,
                errorCode: 'VALIDATION_ERROR',
                errorMessage: saveErr.message || 'بيانات الصورة غير صالحة',
              });
            }
          } else {
            dataToUpdate.avatarUrl = trimmedAvatar;
          }
        } else {
          dataToUpdate.avatarUrl = null;
        }
      }

      const updated = await updateUserSafe(prisma, {
        where: { id: userId },
        data: dataToUpdate,
        include: { tenant: { select: { name: true, slug: true } } },
      });

      return reply.status(200).send({
        success: true,
        data: {
          id: updated.id,
          username: updated.username,
          fullName: updated.fullName,
          email: updated.email,
          phone: updated.phone,
          avatarUrl: updated.avatarUrl,
          role: updated.role,
          status: updated.status,
          tenantId: updated.tenantId,
          networkName: updated.tenant?.name ?? 'الشبكة الافتراضية',
          tenantSlug: updated.tenant?.slug ?? '',
        },
        message: 'تم تحديث بيانات الملف الشخصي بنجاح',
      });
    } catch (err: any) {
      fastify.log.error(err, 'Failed to update user profile');
      return reply.status(500).send({
        success: false,
        errorCode: 'INTERNAL_ERROR',
        errorMessage: prismaErrorHandler(err, 'فشل تحديث بيانات الملف الشخصي'),
      });
    }
  });

  // --------------------------------------------------------------------------
  // POST /api/v1/auth/delete-account
  // Self-service account deletion/archiving (requires password confirmation)
  // --------------------------------------------------------------------------
  fastify.post('/delete-account', { preHandler: authMiddleware }, async (request, reply) => {
    const parseResult = deleteAccountSchema.safeParse(request.body);

    if (!parseResult.success) {
      return reply.status(400).send({
        success: false,
        errorCode: 'VALIDATION_ERROR',
        errorMessage: 'يرجى إدخال كلمة المرور لتأكيد حذف الحساب',
        details: parseResult.error.flatten().fieldErrors,
      });
    }

    try {
      const { userId, tenantId, role } = request.user!;
      const result = await deleteOwnAccountUseCase.execute({
        userId,
        tenantId,
        role,
        password: parseResult.data.password,
      });

      return reply.status(200).send({
        success: true,
        data: result,
        message: result.message,
      });
    } catch (err: any) {
      if (err instanceof InvalidCredentialsException || err.name === 'InvalidCredentialsException') {
        return reply.status(401).send({
          success: false,
          errorCode: 'INVALID_CREDENTIALS',
          errorMessage: err.message,
        });
      }

      if (err instanceof ForbiddenAccountDeletionException || err.name === 'ForbiddenAccountDeletionException') {
        return reply.status(403).send({
          success: false,
          errorCode: err.errorCode || 'FORBIDDEN',
          errorMessage: err.message,
        });
      }

      fastify.log.error(err, 'Failed to process self-service account deletion');
      return reply.status(400).send({
        success: false,
        errorCode: 'OPERATION_FAILED',
        errorMessage: prismaErrorHandler(err, 'فشل تنفيذ طلب حذف الحساب'),
      });
    }
  });
};

