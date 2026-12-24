// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/services/OrchestratedOtpService.ts
// Description: Server-orchestrated OTP delivery & verification for EMAIL and
//              WHATSAPP (via server-only Msg91WidgetClient). Enforces T11 rate
//              limits, WhatsApp window/block/strikes/lock/daily-cap policy,
//              single-use CONSUMED requests, purpose/user/phone binding, and
//              fail-closed verification (closes audit findings F-01..F-07).
// ============================================================================

import type { PrismaClient } from '@prisma/client/wasm.js';
import { prisma as defaultPrisma } from '../../infrastructure/database/prisma.js';
import {
  defaultMsg91WidgetClient,
  type IMsg91WidgetClient,
} from '../../infrastructure/otp/Msg91WidgetClient.js';
import {
  InvalidOtpException,
  InvalidPhoneException,
  OtpChannelUnavailableException,
  OtpLockedException,
  OtpRateLimitedException,
  OtpSendFailedException,
  OtpWhatsappBlockedException,
  OtpWhatsappLockedException,
} from '../../domain/exceptions/OtpExceptions.js';
import { maskPhone, normalizePhone } from '../../domain/utils/phoneNormalizer.js';
import {
  OTP_CHANNELS,
  OTP_DELIVERY_MODES,
  type OrchestratedOtpChannel,
  type OtpPurpose,
} from '../interfaces/IOtpProvider.js';
import {
  OTP_EXPIRY_MS,
  OTP_HOURLY_TARGET_LIMIT,
  OTP_LOCK_DURATION_MS,
  OTP_MAX_WRONG_ATTEMPTS,
  OTP_SEND_COOLDOWN_MS,
  OtpService,
} from './OtpService.js';
import { OtpConfigService, type OtpPolicy } from './OtpConfigService.js';
import {
  hasOrchestratedOtpTables,
  withOtpSchemaFallback,
} from '../../infrastructure/database/otpSchemaFallback.js';

export const OTP_REQUEST_STATUS = {
  SENT: 'SENT',
  VERIFIED: 'VERIFIED',
  EXPIRED: 'EXPIRED',
  FAILED: 'FAILED',
  CONSUMED: 'CONSUMED',
} as const;

export interface RequestOrchestratedOtpInput {
  purpose: OtpPurpose;
  channel: OrchestratedOtpChannel;
  userId?: string | null | undefined;
  email?: string | null | undefined;
  phoneE164?: string | null | undefined;
  phoneVerifiedAt?: Date | null | undefined;
  ip: string;
  locale?: string | undefined;
  retryRequestId?: string | undefined;
  retryChannel?: number | undefined;
}

export interface RequestOrchestratedOtpResult {
  requestId: string;
  channel: OrchestratedOtpChannel;
  retryAfterSeconds: number;
  expiresIn: number;
  maskedDestination: string;
}

export interface VerifyOrchestratedOtpInput {
  requestId: string;
  code: string;
  expectedPurpose?: OtpPurpose | undefined;
  expectedUserId?: string | null | undefined;
  ip: string;
}

export interface VerifyOrchestratedOtpResult {
  requestId: string;
  purpose: OtpPurpose;
  channel: OrchestratedOtpChannel;
  userId: string | null;
  phoneE164: string | null;
  email: string | null;
}

export function maskEmailAddress(email?: string | null): string {
  if (!email || !email.includes('@')) return 'بريدك الإلكتروني المسجل';
  const [local = '', domain = ''] = email.split('@');
  const maskedLocal =
    local.length <= 2 ? `${local}***` : `${local[0]}***${local[local.length - 1]}`;
  return `${maskedLocal}@${domain}`;
}

function getTodayUtcDay(now: Date): string {
  return now.toISOString().slice(0, 10);
}

export class OrchestratedOtpService {
  private readonly otpService: OtpService;
  private readonly configService: OtpConfigService;
  private readonly widgetClient: IMsg91WidgetClient;

  constructor(
    private readonly prisma: PrismaClient = defaultPrisma,
    options?: {
      otpService?: OtpService | undefined;
      configService?: OtpConfigService | undefined;
      widgetClient?: IMsg91WidgetClient | undefined;
    }
  ) {
    this.otpService = options?.otpService ?? new OtpService(this.prisma);
    this.configService = options?.configService ?? new OtpConfigService(this.prisma);
    this.widgetClient = options?.widgetClient ?? defaultMsg91WidgetClient;
  }

  /**
   * Requests an OTP through the backend (never exposes MSG91 secrets to client).
   * - Enforces mode/channel availability (F-04: rejects WHATSAPP when mode=EMAIL).
   * - Enforces phoneVerifiedAt for LOGIN_DEVICE / PASSWORD_RESET on WHATSAPP (F-03).
   * - Enforces T11 rate limits + WhatsApp window/block/strikes/lock/daily-cap policy.
   * - NO silent fallback from WhatsApp to Email; user explicitly chooses.
   */
  async requestOtp(input: RequestOrchestratedOtpInput): Promise<RequestOrchestratedOtpResult> {
    const now = new Date();
    const clientIp = input.ip || 'unknown';
    const userId = input.userId ?? null;
    const channel = input.channel;

    const status = await this.configService.getEffectiveChannelStatus();
    const policy = await this.configService.getOtpPolicy();

    // F-04 + Kill Switch + Schema fail-closed check (Email stays 100% untouched!)
    if (channel === OTP_CHANNELS.WHATSAPP) {
      if (policy.whatsappKillSwitch) {
        throw new OtpChannelUnavailableException(
          'تم إيقاف التحقق عبر واتساب مؤقتاً من الإدارة. يرجى استخدام البريد الإلكتروني',
          OTP_CHANNELS.EMAIL
        );
      }
      if (status.otpChannelMode === OTP_DELIVERY_MODES.EMAIL || !status.whatsappEnabled) {
        throw new OtpChannelUnavailableException(
          'التحقق عبر واتساب غير متاح حالياً. يمكنك استخدام البريد الإلكتروني',
          OTP_CHANNELS.EMAIL
        );
      }
    }

    // Validate phone & phoneVerifiedAt for WhatsApp (F-03)
    let normalizedPhone: string | null = null;
    if (input.phoneE164) {
      normalizedPhone = normalizePhone(input.phoneE164);
    }

    if (channel === OTP_CHANNELS.WHATSAPP) {
      if (!normalizedPhone) {
        if (input.purpose === 'PHONE_VERIFY' || input.purpose === 'REGISTER') {
          throw new InvalidPhoneException();
        }
        throw new OtpChannelUnavailableException(
          'لا يوجد رقم هاتف موثّق لهذا الحساب. يرجى استخدام البريد الإلكتروني',
          OTP_CHANNELS.EMAIL
        );
      }

      if (
        (input.purpose === 'LOGIN_DEVICE' || input.purpose === 'PASSWORD_RESET') &&
        !input.phoneVerifiedAt
      ) {
        throw new OtpChannelUnavailableException(
          'التحقق عبر واتساب متاح فقط للحسابات ذات رقم هاتف موثّق. يرجى استخدام البريد الإلكتروني',
          OTP_CHANNELS.EMAIL
        );
      }
    }

    // If EMAIL requested and policy.lockBoth=true, check whether user's phone is locked
    if (channel === OTP_CHANNELS.EMAIL && policy.lockBoth && normalizedPhone && status.schemaReady) {
      const waState = await this.findWhatsappStateSafe(normalizedPhone);
      if (waState?.lockedAt) {
        throw new OtpWhatsappLockedException();
      }
    }

    // Per-IP hourly send limit (10/hr)
    await this.otpService.enforceIpSendLimit(clientIp, input.purpose, userId, normalizedPhone, now);

    // Per-target cooldown (60s) & hourly limit (5/hr) across otp_requests
    if (status.schemaReady) {
      await this.ensureRequestSendLimits(userId, normalizedPhone, input.purpose, clientIp, now);
    }

    if (channel === OTP_CHANNELS.WHATSAPP) {
      return this.requestWhatsappOtp({
        input,
        phoneE164: normalizedPhone!,
        policy,
        now,
        clientIp,
      });
    }

    // EMAIL channel: delegate OTP hashing & delivery to hardened OtpService (forcing EMAIL),
    // and track unified otp_requests row when table exists.
    if (!input.email || !input.email.trim()) {
      throw new OtpSendFailedException('لا يوجد بريد إلكتروني مسجل لهذا الحساب');
    }

    const emailResult = await this.otpService.issueAndSendOtp({
      userId,
      purpose: input.purpose,
      email: input.email.trim().toLowerCase(),
      phoneE164: normalizedPhone,
      phoneVerifiedAt: input.phoneVerifiedAt ?? null,
      ip: clientIp,
      locale: input.locale,
      preferredMode: OTP_DELIVERY_MODES.EMAIL,
    });

    const expiresAt = emailResult.expiresAt;
    let requestId: string;

    if (status.schemaReady) {
      // Mark previous active EMAIL requests for same user+purpose as EXPIRED
      if (userId) {
        await (this.prisma as any).otpRequest.updateMany({
          where: {
            userId,
            purpose: input.purpose,
            channel: OTP_CHANNELS.EMAIL,
            status: OTP_REQUEST_STATUS.SENT,
          },
          data: { status: OTP_REQUEST_STATUS.EXPIRED },
        });
      }

      const created = await (this.prisma as any).otpRequest.create({
        data: {
          purpose: input.purpose,
          channel: OTP_CHANNELS.EMAIL,
          userId,
          phoneE164: normalizedPhone,
          email: input.email.trim().toLowerCase(),
          providerReqId: emailResult.providerRef ?? null,
          status: OTP_REQUEST_STATUS.SENT,
          attempts: 0,
          expiresAt,
        },
      });
      requestId = created.id;
    } else {
      throw new OtpSendFailedException('جداول إدارة طلبات OTP غير مهيأة في قاعدة البيانات');
    }

    return {
      requestId,
      channel: OTP_CHANNELS.EMAIL,
      retryAfterSeconds: Math.ceil(OTP_SEND_COOLDOWN_MS / 1000),
      expiresIn: Math.ceil(OTP_EXPIRY_MS / 1000),
      maskedDestination: maskEmailAddress(input.email),
    };
  }

  /**
   * Verifies an OTP request server-side:
   * - Enforces IP verify limit (10/hr) and 5-attempt 15-min lockout (OTP_LOCKED).
   * - Rejects non-SENT requests (single-use: prevents replay — closes F-02).
   * - Enforces strict binding to expectedPurpose and expectedUserId.
   * - For WHATSAPP: rejects if mode=EMAIL (F-04), calls Msg91WidgetClient.verifyOtpStrict
   *   (F-01 fail-closed on missing or mismatched phone identifier), resets strikes on success.
   * - Atomically marks otp_requests.status = CONSUMED.
   */
  async verifyOtp(input: VerifyOrchestratedOtpInput): Promise<VerifyOrchestratedOtpResult> {
    const now = new Date();
    const clientIp = input.ip || 'unknown';
    const requestId = input.requestId.trim();
    const code = input.code.trim();

    if (!requestId || !code) {
      throw new InvalidOtpException();
    }

    // 1. Per-IP verify rate limit (10/hr) BEFORE DB lookup
    await this.otpService.enforceIpVerifyLimit(
      clientIp,
      input.expectedPurpose ?? 'LOGIN_DEVICE',
      input.expectedUserId ?? null,
      null,
      now
    );

    const schemaReady = await hasOrchestratedOtpTables(this.prisma);
    if (!schemaReady) {
      throw new InvalidOtpException();
    }

    const req = await (this.prisma as any).otpRequest.findUnique({
      where: { id: requestId },
    });

    if (!req) {
      await this.otpService.recordEvent({
        userId: input.expectedUserId ?? null,
        ip: clientIp,
        purpose: input.expectedPurpose ?? 'LOGIN_DEVICE',
        channel: OTP_CHANNELS.SYSTEM,
        outcome: 'BAD_CODE',
      });
      throw new InvalidOtpException();
    }

    const purpose = req.purpose as OtpPurpose;
    const channel = req.channel as OrchestratedOtpChannel;

    // 2. Strict binding to purpose & userId (prevents cross-purpose / cross-user reuse!)
    if (input.expectedPurpose && purpose !== input.expectedPurpose) {
      await this.otpService.recordEvent({
        userId: req.userId ?? null,
        phoneE164: req.phoneE164 ?? null,
        ip: clientIp,
        purpose,
        channel,
        outcome: 'BAD_CODE',
        errorCode: 'PURPOSE_MISMATCH',
      });
      throw new InvalidOtpException();
    }

    if (
      input.expectedUserId !== undefined &&
      input.expectedUserId !== null &&
      req.userId !== input.expectedUserId
    ) {
      await this.otpService.recordEvent({
        userId: input.expectedUserId,
        phoneE164: req.phoneE164 ?? null,
        ip: clientIp,
        purpose,
        channel,
        outcome: 'BAD_CODE',
        errorCode: 'USER_MISMATCH',
      });
      throw new InvalidOtpException();
    }

    // 3. F-04: Reject WhatsApp verification if admin disabled WhatsApp (mode=EMAIL)
    if (channel === OTP_CHANNELS.WHATSAPP) {
      const channelStatus = await this.configService.getEffectiveChannelStatus();
      if (
        channelStatus.otpChannelMode === OTP_DELIVERY_MODES.EMAIL ||
        !channelStatus.whatsappEnabled
      ) {
        throw new OtpChannelUnavailableException(
          'التحقق عبر واتساب معطّل حالياً. يرجى استخدام البريد الإلكتروني',
          OTP_CHANNELS.EMAIL
        );
      }
    }

    // 4. Single-use enforcement (F-02): ONLY status === 'SENT' may be verified
    if (req.status !== OTP_REQUEST_STATUS.SENT) {
      await this.otpService.recordEvent({
        userId: req.userId ?? null,
        phoneE164: req.phoneE164 ?? null,
        ip: clientIp,
        purpose,
        channel,
        outcome: 'BAD_CODE',
        errorCode: `REQUEST_STATUS_${String(req.status)}`,
      });
      throw new InvalidOtpException();
    }

    // 5. Check active 15-minute lockout on this request
    if (req.lockedUntil && new Date(req.lockedUntil).getTime() > now.getTime()) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((new Date(req.lockedUntil).getTime() - now.getTime()) / 1000)
      );
      await this.otpService.recordEvent({
        userId: req.userId ?? null,
        phoneE164: req.phoneE164 ?? null,
        ip: clientIp,
        purpose,
        channel,
        outcome: 'LOCKED',
      });
      throw new OtpLockedException(retryAfterSeconds);
    }

    // 6. Check expiration: if expired, mark EXPIRED & add WhatsApp strike
    if (new Date(req.expiresAt).getTime() <= now.getTime()) {
      await (this.prisma as any).otpRequest.updateMany({
        where: { id: req.id, status: OTP_REQUEST_STATUS.SENT },
        data: { status: OTP_REQUEST_STATUS.EXPIRED },
      });
      if (channel === OTP_CHANNELS.WHATSAPP && req.phoneE164) {
        const policy = await this.configService.getOtpPolicy();
        await this.recordWhatsappStrike(req.phoneE164, 'EXPIRED_WITHOUT_VERIFY', policy, now);
      }
      await this.otpService.recordEvent({
        userId: req.userId ?? null,
        phoneE164: req.phoneE164 ?? null,
        ip: clientIp,
        purpose,
        channel,
        outcome: 'BAD_CODE',
        errorCode: 'OTP_EXPIRED',
      });
      throw new InvalidOtpException();
    }

    // 7. Verify code by channel
    if (channel === OTP_CHANNELS.WHATSAPP) {
      const { credentials } = await this.configService.resolveCredentials();
      if (!credentials || !req.providerReqId || !req.phoneE164) {
        throw new OtpChannelUnavailableException();
      }

      const verifyRes = await this.widgetClient.verifyOtpStrict({
        credentials,
        reqId: req.providerReqId,
        otp: code,
        expectedPhoneE164: req.phoneE164,
      });

      if (!verifyRes.ok) {
        await this.handleWrongAttempt(req, purpose, channel, clientIp, verifyRes.error, now);
      }
    } else {
      // EMAIL channel verified through hardened OtpService (HMAC-SHA256+salt, constant-time, 5 attempts)
      try {
        await this.otpService.verifyOtp({
          userId: req.userId ?? null,
          phoneE164: req.phoneE164 ?? null,
          purpose,
          code,
          ip: clientIp,
        });
      } catch (err) {
        if (err instanceof OtpLockedException) {
          await (this.prisma as any).otpRequest.update({
            where: { id: req.id },
            data: {
              attempts: OTP_MAX_WRONG_ATTEMPTS,
              lockedUntil: new Date(now.getTime() + err.retryAfterSeconds * 1000),
            },
          });
        } else if (err instanceof InvalidOtpException) {
          await (this.prisma as any).otpRequest.update({
            where: { id: req.id },
            data: { attempts: (req.attempts ?? 0) + 1 },
          });
        }
        throw err;
      }
    }

    // 8. Atomic single-use transition SENT -> CONSUMED (race-safe anti-replay)
    const consumed = await (this.prisma as any).otpRequest.updateMany({
      where: { id: req.id, status: OTP_REQUEST_STATUS.SENT },
      data: { status: OTP_REQUEST_STATUS.CONSUMED },
    });

    if (consumed.count !== 1) {
      throw new InvalidOtpException();
    }

    // 9. On WhatsApp success: reset strikes & window counters
    if (channel === OTP_CHANNELS.WHATSAPP && req.phoneE164) {
      await this.resetWhatsappStrikesOnSuccess(req.phoneE164);
      await this.otpService.recordEvent({
        userId: req.userId ?? null,
        phoneE164: req.phoneE164,
        ip: clientIp,
        purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        outcome: 'VERIFIED',
      });
    }

    return {
      requestId: req.id,
      purpose,
      channel,
      userId: req.userId ?? null,
      phoneE164: req.phoneE164 ?? null,
      email: req.email ?? null,
    };
  }

  /**
   * Reconciles any expired unverified WhatsApp requests for a phone number into strikes,
   * then enforces lock, temporary block, daily cap, and send-window policy.
   */
  private async requestWhatsappOtp(params: {
    input: RequestOrchestratedOtpInput;
    phoneE164: string;
    policy: OtpPolicy;
    now: Date;
    clientIp: string;
  }): Promise<RequestOrchestratedOtpResult> {
    const { input, phoneE164, policy, now, clientIp } = params;
    const userId = input.userId ?? null;

    // 1. Reconcile expired unverified WhatsApp requests -> 1 strike each
    await this.reconcileExpiredWhatsappRequests(phoneE164, policy, now);

    // 2. Load WhatsApp state & check permanent lock / temporary block
    let state = await this.findWhatsappStateSafe(phoneE164);
    if (state?.lockedAt) {
      await this.otpService.recordEvent({
        userId,
        phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        outcome: 'LOCKED',
        errorCode: 'OTP_WHATSAPP_LOCKED',
      });
      throw new OtpWhatsappLockedException();
    }

    if (state?.blockedUntil && new Date(state.blockedUntil).getTime() > now.getTime()) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((new Date(state.blockedUntil).getTime() - now.getTime()) / 1000)
      );
      await this.otpService.recordEvent({
        userId,
        phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        outcome: 'RATE_LIMITED',
        errorCode: 'OTP_WHATSAPP_BLOCKED',
      });
      throw new OtpWhatsappBlockedException(retryAfterSeconds);
    }

    // 3. Check BOTH WhatsApp daily cap (default 30) AND monthly cap (default 300)
    //    -> OTP_CHANNEL_UNAVAILABLE + suggest EMAIL (NO silent fallback!)
    const [todayWaCount, monthWaCount] = await Promise.all([
      this.getDailyQuotaCount(now, OTP_CHANNELS.WHATSAPP),
      this.getMonthlyQuotaCount(now, OTP_CHANNELS.WHATSAPP),
    ]);

    if (todayWaCount >= policy.waDailyCap) {
      await this.otpService.recordEvent({
        userId,
        phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        outcome: 'RATE_LIMITED',
        errorCode: 'WA_DAILY_CAP_REACHED',
      });
      throw new OtpChannelUnavailableException(
        'تم بلوغ الحد اليومي لرسائل واتساب. يرجى استخدام البريد الإلكتروني',
        OTP_CHANNELS.EMAIL
      );
    }

    if (monthWaCount >= policy.waMonthlyCap) {
      await this.otpService.recordEvent({
        userId,
        phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        outcome: 'RATE_LIMITED',
        errorCode: 'WA_MONTHLY_CAP_REACHED',
      });
      throw new OtpChannelUnavailableException(
        'تم بلوغ الحد الشهري لرسائل واتساب. يرجى استخدام البريد الإلكتروني',
        OTP_CHANNELS.EMAIL
      );
    }

    // 4. Enforce send window: waSendsPerWindow (2) every waWindowMinutes (10) (includes retries!)
    const windowMs = policy.waWindowMinutes * 60 * 1000;
    const windowExpired =
      !state?.windowStartedAt ||
      now.getTime() - new Date(state.windowStartedAt).getTime() >= windowMs;
    const currentSends = windowExpired ? 0 : (state?.sendsInWindow ?? 0);

    if (currentSends >= policy.waSendsPerWindow) {
      const blockMs = policy.waBlockMinutes * 60 * 1000;
      const blockedUntil = new Date(now.getTime() + blockMs);
      const locked = await this.recordWhatsappStrike(
        phoneE164,
        'SEND_WINDOW_EXCEEDED',
        policy,
        now,
        blockedUntil
      );

      await this.otpService.recordEvent({
        userId,
        phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        outcome: locked ? 'LOCKED' : 'RATE_LIMITED',
        errorCode: locked ? 'OTP_WHATSAPP_LOCKED' : 'OTP_WHATSAPP_BLOCKED',
      });

      if (locked) {
        throw new OtpWhatsappLockedException();
      }
      throw new OtpWhatsappBlockedException(Math.ceil(blockMs / 1000));
    }

    // 5. Resolve encrypted/env MSG91 credentials (F-06: all 3 required)
    const { credentials } = await this.configService.resolveCredentials();
    if (!credentials) {
      throw new OtpChannelUnavailableException(
        'إعدادات واتساب (MSG91) غير مكتملة. يرجى استخدام البريد الإلكتروني',
        OTP_CHANNELS.EMAIL
      );
    }

    // 6. Send via server-side Msg91WidgetClient (NO silent fallback to Email!)
    let providerRes: { ok: boolean; reqId?: string | undefined; error?: string | undefined };
    if (input.retryRequestId) {
      const prevReq = await (this.prisma as any).otpRequest.findUnique({
        where: { id: input.retryRequestId },
      });
      if (
        prevReq &&
        prevReq.providerReqId &&
        prevReq.phoneE164 === phoneE164 &&
        prevReq.purpose === input.purpose &&
        prevReq.status === OTP_REQUEST_STATUS.SENT
      ) {
        providerRes = await this.widgetClient.retryOtp({
          credentials,
          reqId: prevReq.providerReqId,
          retryChannel: input.retryChannel,
        });
      } else {
        providerRes = await this.widgetClient.sendOtp({ credentials, phoneE164 });
      }
    } else {
      providerRes = await this.widgetClient.sendOtp({ credentials, phoneE164 });
    }

    if (!providerRes.ok || !providerRes.reqId) {
      await this.otpService.recordEvent({
        userId,
        phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        outcome: 'FAILED',
        errorCode: providerRes.error ?? 'MSG91_WIDGET_SEND_FAILED',
      });
      throw new OtpSendFailedException(
        'تعذر إرسال رمز التحقق عبر واتساب حالياً. يرجى المحاولة لاحقاً أو اختيار البريد الإلكتروني'
      );
    }

    // 7. Mark any earlier active SENT WhatsApp request for this phone+purpose as SUPERSEDED/FAILED
    //    (do not count superseded requests as expired strikes)
    await (this.prisma as any).otpRequest.updateMany({
      where: {
        phoneE164,
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        status: OTP_REQUEST_STATUS.SENT,
      },
      data: { status: OTP_REQUEST_STATUS.FAILED },
    });

    // 8. Persist new otp_requests record (5 min validity)
    const expiresAt = new Date(now.getTime() + OTP_EXPIRY_MS);
    const created = await (this.prisma as any).otpRequest.create({
      data: {
        purpose: input.purpose,
        channel: OTP_CHANNELS.WHATSAPP,
        userId,
        phoneE164,
        email: input.email ? input.email.trim().toLowerCase() : null,
        providerReqId: providerRes.reqId,
        status: OTP_REQUEST_STATUS.SENT,
        attempts: 0,
        expiresAt,
      },
    });

    // 9. Update WhatsApp window state (increment sendsInWindow)
    const nextWindowStart = windowExpired ? now : new Date(state!.windowStartedAt);
    await (this.prisma as any).otpWhatsappState.upsert({
      where: { phoneE164 },
      create: {
        phoneE164,
        sendsInWindow: 1,
        windowStartedAt: now,
        blockedUntil: null,
        strikes: 0,
      },
      update: {
        sendsInWindow: currentSends + 1,
        windowStartedAt: nextWindowStart,
        blockedUntil: null,
      },
    });

    // 10. Increment daily quota & record SENT event (ensures 10/hr IP send limit works!)
    await this.incrementDailyQuota(now, OTP_CHANNELS.WHATSAPP);
    await this.otpService.recordEvent({
      userId,
      phoneE164,
      ip: clientIp,
      purpose: input.purpose,
      channel: OTP_CHANNELS.WHATSAPP,
      outcome: 'SENT',
    });

    return {
      requestId: created.id,
      channel: OTP_CHANNELS.WHATSAPP,
      retryAfterSeconds: Math.ceil(OTP_SEND_COOLDOWN_MS / 1000),
      expiresIn: Math.ceil(OTP_EXPIRY_MS / 1000),
      maskedDestination: maskPhone(phoneE164) ?? '****',
    };
  }

  private async handleWrongAttempt(
    req: any,
    purpose: OtpPurpose,
    channel: OrchestratedOtpChannel,
    clientIp: string,
    errorCode: string | undefined,
    now: Date
  ): Promise<never> {
    const nextAttempts = (req.attempts ?? 0) + 1;
    const shouldLock = nextAttempts >= OTP_MAX_WRONG_ATTEMPTS;
    const lockedUntil = shouldLock ? new Date(now.getTime() + OTP_LOCK_DURATION_MS) : null;

    await (this.prisma as any).otpRequest.update({
      where: { id: req.id },
      data: {
        attempts: nextAttempts,
        lockedUntil,
      },
    });

    await this.otpService.recordEvent({
      userId: req.userId ?? null,
      phoneE164: req.phoneE164 ?? null,
      ip: clientIp,
      purpose,
      channel,
      outcome: shouldLock ? 'LOCKED' : 'BAD_CODE',
      errorCode: errorCode ?? 'BAD_CODE',
    });

    if (shouldLock) {
      throw new OtpLockedException(Math.ceil(OTP_LOCK_DURATION_MS / 1000));
    }
    throw new InvalidOtpException();
  }

  private async ensureRequestSendLimits(
    userId: string | null,
    phoneE164: string | null,
    purpose: OtpPurpose,
    ip: string,
    now: Date
  ): Promise<void> {
    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const orClauses: any[] = [];
    if (userId) orClauses.push({ userId });
    if (phoneE164) orClauses.push({ phoneE164 });
    if (orClauses.length === 0) return;

    const recent = await (this.prisma as any).otpRequest.findMany({
      where: {
        purpose,
        OR: orClauses,
        createdAt: { gte: oneHourAgo },
      },
      orderBy: { createdAt: 'desc' },
      select: { createdAt: true },
    });

    if (recent.length > 0) {
      const latestMs = new Date(recent[0].createdAt).getTime();
      const elapsedMs = now.getTime() - latestMs;
      if (elapsedMs < OTP_SEND_COOLDOWN_MS) {
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil((OTP_SEND_COOLDOWN_MS - elapsedMs) / 1000)
        );
        await this.otpService.recordEvent({
          userId,
          phoneE164,
          ip,
          purpose,
          channel: OTP_CHANNELS.SYSTEM,
          outcome: 'RATE_LIMITED',
        });
        throw new OtpRateLimitedException(retryAfterSeconds);
      }

      if (recent.length >= OTP_HOURLY_TARGET_LIMIT) {
        const oldestInWindow = new Date(recent[OTP_HOURLY_TARGET_LIMIT - 1].createdAt).getTime();
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil((oldestInWindow + 60 * 60 * 1000 - now.getTime()) / 1000)
        );
        await this.otpService.recordEvent({
          userId,
          phoneE164,
          ip,
          purpose,
          channel: OTP_CHANNELS.SYSTEM,
          outcome: 'RATE_LIMITED',
        });
        throw new OtpRateLimitedException(
          retryAfterSeconds,
          'تم تجاوز الحد الأقصى لإرسال رموز التحقق خلال الساعة. يرجى المحاولة لاحقاً'
        );
      }
    }
  }

  async reconcileExpiredWhatsappRequests(
    phoneE164: string,
    policy: OtpPolicy,
    now: Date = new Date()
  ): Promise<number> {
    const expired = await (this.prisma as any).otpRequest.findMany({
      where: {
        phoneE164,
        channel: OTP_CHANNELS.WHATSAPP,
        status: OTP_REQUEST_STATUS.SENT,
        expiresAt: { lte: now },
      },
      select: { id: true },
    });

    if (expired.length === 0) return 0;

    const ids = expired.map((r: any) => r.id);
    const updated = await (this.prisma as any).otpRequest.updateMany({
      where: { id: { in: ids }, status: OTP_REQUEST_STATUS.SENT },
      data: { status: OTP_REQUEST_STATUS.EXPIRED },
    });

    for (let i = 0; i < updated.count; i++) {
      await this.recordWhatsappStrike(phoneE164, 'EXPIRED_WITHOUT_VERIFY', policy, now);
    }

    return updated.count;
  }

  private async recordWhatsappStrike(
    phoneE164: string,
    reason: string,
    policy: OtpPolicy,
    now: Date,
    blockedUntil?: Date
  ): Promise<boolean> {
    const existing = await this.findWhatsappStateSafe(phoneE164);
    const strikeWindowMs = policy.waStrikeWindowHours * 60 * 60 * 1000;
    const strikesExpired =
      !existing?.strikesWindowStartedAt ||
      now.getTime() - new Date(existing.strikesWindowStartedAt).getTime() >= strikeWindowMs;

    const prevStrikes = strikesExpired ? 0 : (existing?.strikes ?? 0);
    const nextStrikes = prevStrikes + 1;
    const shouldLock = nextStrikes >= policy.waStrikesToLock;
    const strikesWindowStartedAt = strikesExpired
      ? now
      : new Date(existing!.strikesWindowStartedAt);

    await (this.prisma as any).otpWhatsappState.upsert({
      where: { phoneE164 },
      create: {
        phoneE164,
        sendsInWindow: 0,
        blockedUntil: blockedUntil ?? null,
        strikes: nextStrikes,
        strikesWindowStartedAt: now,
        lockedAt: shouldLock ? now : null,
        lockedReason: shouldLock ? reason : null,
        unlockedBy: null,
      },
      update: {
        ...(blockedUntil !== undefined ? { blockedUntil } : {}),
        strikes: nextStrikes,
        strikesWindowStartedAt,
        ...(shouldLock
          ? {
              lockedAt: now,
              lockedReason: reason,
              unlockedBy: null,
            }
          : {}),
      },
    });

    return shouldLock;
  }

  private async resetWhatsappStrikesOnSuccess(phoneE164: string): Promise<void> {
    await withOtpSchemaFallback(
      async () => {
        await (this.prisma as any).otpWhatsappState.updateMany({
          where: { phoneE164 },
          data: {
            strikes: 0,
            strikesWindowStartedAt: null,
            sendsInWindow: 0,
            windowStartedAt: null,
            blockedUntil: null,
          },
        });
      },
      async () => {}
    );
  }

  private async findWhatsappStateSafe(phoneE164: string): Promise<any | null> {
    return withOtpSchemaFallback(
      async () =>
        (this.prisma as any).otpWhatsappState.findUnique({
          where: { phoneE164 },
        }),
      async () => null
    );
  }

  private async getDailyQuotaCount(now: Date, channel: string): Promise<number> {
    const day = getTodayUtcDay(now);
    return withOtpSchemaFallback(
      async () => {
        const row = await this.prisma.otpDailyQuota.findUnique({
          where: { day_channel: { day, channel } },
          select: { count: true },
        });
        return row?.count ?? 0;
      },
      async () => 0
    );
  }

  private async getMonthlyQuotaCount(now: Date, channel: string): Promise<number> {
    const monthPrefix = getTodayUtcDay(now).slice(0, 7); // YYYY-MM
    return withOtpSchemaFallback(
      async () => {
        const rows = await this.prisma.otpDailyQuota.findMany({
          where: {
            day: { startsWith: monthPrefix },
            channel,
          },
          select: { count: true },
        });
        return rows.reduce((sum, r) => sum + r.count, 0);
      },
      async () => 0
    );
  }

  private async incrementDailyQuota(now: Date, channel: string): Promise<void> {
    const day = getTodayUtcDay(now);
    await withOtpSchemaFallback(
      async () => {
        await this.prisma.otpDailyQuota.upsert({
          where: { day_channel: { day, channel } },
          create: { day, channel, count: 1 },
          update: { count: { increment: 1 } },
        });
      },
      async () => {}
    );
  }

  // --------------------------------------------------------------------------
  // Super Admin Monitoring & Lock Management Helpers
  // --------------------------------------------------------------------------

  async getUsageStats(now: Date = new Date()): Promise<{
    today: {
      day: string;
      whatsapp: number;
      email: number;
      sms: number;
      total: number;
      waCap: number;
      waRemaining: number;
      waPercent: number;
    };
    month: {
      month: string;
      whatsapp: number;
      email: number;
      sms: number;
      total: number;
      waCap: number;
      waRemaining: number;
      waPercent: number;
    };
    waDailyCap: number;
    waMonthlyCap: number;
    waRemainingToday: number;
    waRemainingMonth: number;
    whatsappKillSwitch: boolean;
    byChannel: {
      today: { EMAIL: number; WHATSAPP: number; SMS: number };
      month: { EMAIL: number; WHATSAPP: number; SMS: number };
    };
    byPurpose: {
      today: Record<string, number>;
      month: Record<string, number>;
    };
    alerts: {
      thresholdPercent: number;
      dailyWarning80: boolean;
      monthlyWarning80: boolean;
      anyWarning80: boolean;
      dailyReached: boolean;
      monthlyReached: boolean;
    };
    recentSends: Array<{
      id: string;
      maskedDestination: string;
      purpose: string;
      channel: string;
      outcome: string;
      errorCode: string | null;
      createdAt: string;
    }>;
  }> {
    const day = getTodayUtcDay(now);
    const monthPrefix = day.slice(0, 7); // YYYY-MM
    const dayStart = new Date(`${day}T00:00:00.000Z`);
    const monthStart = new Date(`${monthPrefix}-01T00:00:00.000Z`);
    const policy = await this.configService.getOtpPolicy();

    const [quotaRows, monthSentEvents, recentEventRows] = await Promise.all([
      withOtpSchemaFallback(
        async () =>
          this.prisma.otpDailyQuota.findMany({
            where: { day: { startsWith: monthPrefix } },
          }),
        async () => [] as Array<{ day: string; channel: string; count: number }>
      ),
      withOtpSchemaFallback(
        async () =>
          this.prisma.otpEvent.findMany({
            where: {
              outcome: 'SENT',
              createdAt: { gte: monthStart },
            },
            select: { purpose: true, createdAt: true },
          }),
        async () => [] as Array<{ purpose: string; createdAt: Date }>
      ),
      withOtpSchemaFallback(
        async () =>
          this.prisma.otpEvent.findMany({
            where: {
              outcome: { in: ['SENT', 'FAILED'] },
            },
            orderBy: { createdAt: 'desc' },
            take: 20,
            select: {
              id: true,
              phoneE164: true,
              purpose: true,
              channel: true,
              outcome: true,
              errorCode: true,
              createdAt: true,
            },
          }),
        async () => [] as Array<any>
      ),
    ]);

    const todayCounts = { whatsapp: 0, email: 0, sms: 0, total: 0 };
    const monthCounts = { whatsapp: 0, email: 0, sms: 0, total: 0 };

    for (const r of quotaRows) {
      const ch = r.channel.toUpperCase();
      monthCounts.total += r.count;
      if (ch === OTP_CHANNELS.WHATSAPP) monthCounts.whatsapp += r.count;
      else if (ch === OTP_CHANNELS.EMAIL) monthCounts.email += r.count;
      else if (ch === OTP_CHANNELS.SMS) monthCounts.sms += r.count;

      if (r.day === day) {
        todayCounts.total += r.count;
        if (ch === OTP_CHANNELS.WHATSAPP) todayCounts.whatsapp += r.count;
        else if (ch === OTP_CHANNELS.EMAIL) todayCounts.email += r.count;
        else if (ch === OTP_CHANNELS.SMS) todayCounts.sms += r.count;
      }
    }

    const byPurposeToday: Record<string, number> = {
      LOGIN_DEVICE: 0,
      PHONE_VERIFY: 0,
      PASSWORD_RESET: 0,
      REGISTER: 0,
    };
    const byPurposeMonth: Record<string, number> = {
      LOGIN_DEVICE: 0,
      PHONE_VERIFY: 0,
      PASSWORD_RESET: 0,
      REGISTER: 0,
    };

    for (const ev of monthSentEvents) {
      const p = ev.purpose || 'UNKNOWN';
      byPurposeMonth[p] = (byPurposeMonth[p] ?? 0) + 1;
      if (new Date(ev.createdAt).getTime() >= dayStart.getTime()) {
        byPurposeToday[p] = (byPurposeToday[p] ?? 0) + 1;
      }
    }

    const computePercent = (used: number, cap: number): number => {
      if (cap <= 0) return used > 0 ? 100 : 100;
      return Math.min(100, Math.round((used / cap) * 10000) / 100);
    };

    const dailyPercent = computePercent(todayCounts.whatsapp, policy.waDailyCap);
    const monthlyPercent = computePercent(monthCounts.whatsapp, policy.waMonthlyCap);
    const dailyReached = todayCounts.whatsapp >= policy.waDailyCap;
    const monthlyReached = monthCounts.whatsapp >= policy.waMonthlyCap;
    const dailyWarning80 = policy.waDailyCap === 0 || dailyPercent >= 80;
    const monthlyWarning80 = policy.waMonthlyCap === 0 || monthlyPercent >= 80;

    const waRemainingToday = Math.max(0, policy.waDailyCap - todayCounts.whatsapp);
    const waRemainingMonth = Math.max(0, policy.waMonthlyCap - monthCounts.whatsapp);

    const recentSends = recentEventRows.map((ev: any) => ({
      id: ev.id,
      maskedDestination: ev.phoneE164
        ? (ev.phoneE164.includes('*') ? ev.phoneE164 : (maskPhone(ev.phoneE164) ?? '****'))
        : ev.channel === OTP_CHANNELS.EMAIL
          ? '***@***'
          : '****',
      purpose: ev.purpose,
      channel: ev.channel,
      outcome: ev.outcome,
      errorCode: ev.errorCode ?? null,
      createdAt: new Date(ev.createdAt).toISOString(),
    }));

    return {
      today: {
        day,
        whatsapp: todayCounts.whatsapp,
        email: todayCounts.email,
        sms: todayCounts.sms,
        total: todayCounts.total,
        waCap: policy.waDailyCap,
        waRemaining: waRemainingToday,
        waPercent: dailyPercent,
      },
      month: {
        month: monthPrefix,
        whatsapp: monthCounts.whatsapp,
        email: monthCounts.email,
        sms: monthCounts.sms,
        total: monthCounts.total,
        waCap: policy.waMonthlyCap,
        waRemaining: waRemainingMonth,
        waPercent: monthlyPercent,
      },
      waDailyCap: policy.waDailyCap,
      waMonthlyCap: policy.waMonthlyCap,
      waRemainingToday,
      waRemainingMonth,
      whatsappKillSwitch: policy.whatsappKillSwitch,
      byChannel: {
        today: {
          EMAIL: todayCounts.email,
          WHATSAPP: todayCounts.whatsapp,
          SMS: todayCounts.sms,
        },
        month: {
          EMAIL: monthCounts.email,
          WHATSAPP: monthCounts.whatsapp,
          SMS: monthCounts.sms,
        },
      },
      byPurpose: {
        today: byPurposeToday,
        month: byPurposeMonth,
      },
      alerts: {
        thresholdPercent: 80,
        dailyWarning80,
        monthlyWarning80,
        anyWarning80: dailyWarning80 || monthlyWarning80,
        dailyReached,
        monthlyReached,
      },
      recentSends,
    };
  }

  async listWhatsappLocks(): Promise<
    Array<{
      id: string;
      phoneMasked: string;
      strikes: number;
      lockedAt: string;
      lockedReason: string | null;
      updatedAt: string;
    }>
  > {
    const rows = await withOtpSchemaFallback(
      async () =>
        (this.prisma as any).otpWhatsappState.findMany({
          where: { lockedAt: { not: null } },
          orderBy: { lockedAt: 'desc' },
        }),
      async () => [] as any[]
    );

    return rows.map((r: any) => ({
      id: r.id,
      phoneMasked: maskPhone(r.phoneE164) ?? '****',
      strikes: r.strikes,
      lockedAt: new Date(r.lockedAt).toISOString(),
      lockedReason: r.lockedReason ?? null,
      updatedAt: new Date(r.updatedAt).toISOString(),
    }));
  }

  async unlockWhatsappState(
    lockId: string,
    adminUserId: string
  ): Promise<{ id: string; phoneMasked: string; unlocked: boolean }> {
    const existing = await (this.prisma as any).otpWhatsappState.findUnique({
      where: { id: lockId },
    });
    if (!existing) {
      throw new Error('سجل القفل غير موجود');
    }

    await (this.prisma as any).otpWhatsappState.update({
      where: { id: lockId },
      data: {
        lockedAt: null,
        lockedReason: null,
        strikes: 0,
        strikesWindowStartedAt: null,
        sendsInWindow: 0,
        windowStartedAt: null,
        blockedUntil: null,
        unlockedBy: adminUserId,
      },
    });

    return {
      id: existing.id,
      phoneMasked: maskPhone(existing.phoneE164) ?? '****',
      unlocked: true,
    };
  }
}
