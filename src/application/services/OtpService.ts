// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/application/services/OtpService.ts
// Description: Hardened OTP generation, HMAC-SHA256+salt hashing (with legacy
//              bcrypt verification), attempt locking, IP/target/daily rate
//              limits, channel selection (SMS -> Email fallback), & audit.
// ============================================================================

import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import bcrypt from 'bcryptjs';
import type { PrismaClient } from '@prisma/client/wasm.js';
import {
  OTP_CHANNELS,
  OTP_DELIVERY_MODES,
  type IOtpProvider,
  type OtpChannel,
  type OtpDeliveryMode,
  type OtpEventChannel,
  type OtpPurpose,
} from '../interfaces/IOtpProvider.js';
import {
  InvalidOtpException,
  OtpLockedException,
  OtpRateLimitedException,
  OtpSendFailedException,
} from '../../domain/exceptions/OtpExceptions.js';
import { maskPhone } from '../../domain/utils/phoneNormalizer.js';
import { withOtpSchemaFallback } from '../../infrastructure/database/otpSchemaFallback.js';
import { EmailOtpProvider } from '../../infrastructure/otp/EmailOtpProvider.js';
import {
  SmsMsg91Provider,
  sanitizeOtpErrorCode,
  toMsg91Mobiles,
} from '../../infrastructure/otp/SmsMsg91Provider.js';
import { defaultEmailService } from '../../infrastructure/email/EmailService.js';

export const OTP_LENGTH = 6;
export const OTP_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes
export const OTP_MAX_WRONG_ATTEMPTS = 5;
export const OTP_LOCK_DURATION_MS = 15 * 60 * 1000; // 15 minutes
export const OTP_SEND_COOLDOWN_MS = 60 * 1000; // 60 seconds
export const OTP_HOURLY_TARGET_LIMIT = 5;
export const OTP_HOURLY_IP_LIMIT = 10;
export const OTP_DEFAULT_DAILY_LIMIT = 500;
export const OTP_DEFAULT_SMS_DAILY_LIMIT = 200;

export type OtpEventOutcome =
  | 'SENT'
  | 'FAILED'
  | 'VERIFIED'
  | 'BAD_CODE'
  | 'LOCKED'
  | 'RATE_LIMITED';

export interface IssueOtpInput {
  userId?: string | null | undefined;
  purpose: OtpPurpose;
  email?: string | null | undefined;
  phoneE164?: string | null | undefined;
  phoneVerifiedAt?: Date | null | undefined;
  ip: string;
  locale?: string | undefined;
  preferredMode?: OtpDeliveryMode | undefined;
}

export interface IssueOtpResult {
  channel: OtpChannel;
  fallbackUsed: boolean;
  expiresAt: Date;
  providerRef?: string | undefined;
}

export interface VerifyOtpInput {
  userId?: string | null | undefined;
  phoneE164?: string | null | undefined;
  purpose: OtpPurpose;
  code: string;
  ip: string;
}

export interface VerifyOtpResult {
  otpId: string;
  channel: string;
  phoneE164: string | null;
}

interface StoredOtpRecord {
  id: string;
  userId: string;
  otpHash: string;
  salt: string | null;
  channel: string | null;
  attempts: number | null;
  lockedUntil: Date | null;
  expiresAt: Date;
  used: boolean;
  createdAt: Date;
  phoneE164?: string | null;
}

function getOtpPepper(): string {
  return (
    process.env.OTP_PEPPER ||
    process.env.JWT_SECRET ||
    'mikrotik-dev-otp-pepper-do-not-use-in-prod'
  );
}

export function getOtpDailyLimit(): number {
  const raw = process.env.OTP_DAILY_LIMIT;
  if (raw === undefined || raw === '') return OTP_DEFAULT_DAILY_LIMIT;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) return OTP_DEFAULT_DAILY_LIMIT;
  return parsed;
}

export function getOtpSmsDailyLimit(): number {
  const raw = process.env.OTP_SMS_DAILY_LIMIT;
  if (raw === undefined || raw === '') return OTP_DEFAULT_SMS_DAILY_LIMIT;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) return OTP_DEFAULT_SMS_DAILY_LIMIT;
  return parsed;
}

export function isSmsOtpEnabled(): boolean {
  return process.env.OTP_SMS_ENABLED === 'true';
}

export function generateOtpCode(): string {
  return randomInt(100000, 1000000).toString();
}

export function generateOtpSalt(): string {
  return randomBytes(16).toString('hex');
}

export function hashOtpWithSalt(code: string, salt: string): string {
  return createHmac('sha256', getOtpPepper()).update(`${salt}:${code}`).digest('hex');
}

export async function verifyOtpHash(
  code: string,
  storedHash: string,
  salt?: string | null
): Promise<boolean> {
  if (!code || typeof code !== 'string' || !storedHash || typeof storedHash !== 'string') {
    return false;
  }

  // Legacy bcrypt compatibility until old OTPs expire
  if (
    storedHash.startsWith('$2a$') ||
    storedHash.startsWith('$2b$') ||
    storedHash.startsWith('$2y$')
  ) {
    return bcrypt.compare(code, storedHash);
  }

  // Self-contained HMAC fallback format when optional `salt` column is absent in DB
  if (storedHash.startsWith('hmac-sha256:')) {
    const parts = storedHash.split(':');
    if (parts.length !== 3 || !parts[1] || !parts[2]) return false;
    return constantTimeHexEqual(hashOtpWithSalt(code, parts[1]), parts[2]);
  }

  if (salt && typeof salt === 'string') {
    return constantTimeHexEqual(hashOtpWithSalt(code, salt), storedHash);
  }

  return false;
}

function constantTimeHexEqual(hexA: string, hexB: string): boolean {
  if (!/^[0-9a-f]+$/i.test(hexA) || !/^[0-9a-f]+$/i.test(hexB)) {
    return false;
  }
  if (hexA.length !== hexB.length) {
    return false;
  }
  const bufA = Buffer.from(hexA.toLowerCase(), 'hex');
  const bufB = Buffer.from(hexB.toLowerCase(), 'hex');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function getTodayUtcDay(now: Date): string {
  return now.toISOString().slice(0, 10);
}

export class OtpService {
  private readonly emailProvider: IOtpProvider;
  private readonly smsProvider: IOtpProvider;

  constructor(
    private readonly prisma: PrismaClient,
    options?: {
      emailProvider?: IOtpProvider;
      smsProvider?: IOtpProvider;
    }
  ) {
    this.emailProvider = options?.emailProvider ?? new EmailOtpProvider(defaultEmailService);
    this.smsProvider = options?.smsProvider ?? new SmsMsg91Provider();
  }

  async issueAndSendOtp(input: IssueOtpInput): Promise<IssueOtpResult> {
    const now = new Date();
    const clientIp = input.ip || 'unknown';
    const userId = input.userId ?? null;

    // 1. Check active lock on latest unused OTP for this user/purpose
    if (userId) {
      await this.ensureNotLocked(userId, input.purpose, clientIp, input.phoneE164, now);
    }

    // 2. Cooldown (60s) & per-target hourly limit (5/hour)
    await this.ensureSendTargetLimits(userId, input.phoneE164 ?? null, input.purpose, clientIp, now);

    // 3. Per-IP hourly send limit (10/hour)
    await this.ensureIpSendLimit(clientIp, input.purpose, userId, input.phoneE164 ?? null, now);

    // 4. Channel selection & independent SMS daily cap check (never caps EMAIL)
    const useSmsCandidate = this.canAttemptSms(input);
    let primaryChannel: OtpChannel = useSmsCandidate ? OTP_CHANNELS.SMS : OTP_CHANNELS.EMAIL;
    let dailyCapFallback = false;

    if (primaryChannel === OTP_CHANNELS.SMS) {
      const smsDailyLimit = getOtpSmsDailyLimit();
      const todaySmsCount = await this.getDailyQuotaCount(now, OTP_CHANNELS.SMS);
      if (todaySmsCount >= smsDailyLimit) {
        // SMS daily cap exceeded -> fall back to free EMAIL channel only
        primaryChannel = OTP_CHANNELS.EMAIL;
        dailyCapFallback = true;
      }
    }

    // 5. Generate code + salted HMAC (5-minute validity)
    const code = generateOtpCode();
    const salt = generateOtpSalt();
    const hmacHex = hashOtpWithSalt(code, salt);
    const expiresAt = new Date(now.getTime() + OTP_EXPIRY_MS);

    let chosenChannel: OtpChannel = primaryChannel;
    let fallbackUsed = dailyCapFallback;
    let providerRef: string | undefined;

    if (primaryChannel === OTP_CHANNELS.SMS && input.phoneE164) {
      const smsResult = await this.safeProviderSend(
        this.smsProvider,
        input.purpose,
        input.phoneE164,
        code,
        input.locale
      );

      if (smsResult.ok) {
        providerRef = smsResult.providerRef;
      } else {
        await this.recordEvent({
          userId,
          phoneE164: input.phoneE164,
          ip: clientIp,
          purpose: input.purpose,
          channel: OTP_CHANNELS.SMS,
          outcome: 'FAILED',
          errorCode: smsResult.error ?? 'SMS_SEND_FAILED',
        });

        // Fall back ONCE to Email if user has an email address
        if (!input.email) {
          throw new OtpSendFailedException();
        }

        const emailResult = await this.safeProviderSend(
          this.emailProvider,
          input.purpose,
          input.email,
          code,
          input.locale
        );

        if (!emailResult.ok) {
          await this.recordEvent({
            userId,
            phoneE164: input.phoneE164,
            ip: clientIp,
            purpose: input.purpose,
            channel: OTP_CHANNELS.EMAIL,
            outcome: 'FAILED',
            errorCode: emailResult.error ?? 'EMAIL_SEND_FAILED',
          });
          throw new OtpSendFailedException();
        }

        chosenChannel = OTP_CHANNELS.EMAIL;
        fallbackUsed = true;
        providerRef = emailResult.providerRef;
      }
    } else {
      if (!input.email) {
        await this.recordEvent({
          userId,
          phoneE164: input.phoneE164,
          ip: clientIp,
          purpose: input.purpose,
          channel: OTP_CHANNELS.EMAIL,
          outcome: 'FAILED',
          errorCode: 'MISSING_EMAIL_RECIPIENT',
        });
        throw new OtpSendFailedException();
      }

      const emailResult = await this.safeProviderSend(
        this.emailProvider,
        input.purpose,
        input.email,
        code,
        input.locale
      );

      if (!emailResult.ok) {
        await this.recordEvent({
          userId,
          phoneE164: input.phoneE164,
          ip: clientIp,
          purpose: input.purpose,
          channel: OTP_CHANNELS.EMAIL,
          outcome: 'FAILED',
          errorCode: emailResult.error ?? 'EMAIL_SEND_FAILED',
        });
        throw new OtpSendFailedException();
      }

      chosenChannel = OTP_CHANNELS.EMAIL;
      providerRef = emailResult.providerRef;
    }

    // 6. Persist challenge (invalidate earlier active ones of same user+purpose)
    if (userId) {
      await this.invalidateActiveChallenges(userId, input.purpose);
      await this.persistChallenge({
        userId,
        purpose: input.purpose,
        phoneE164: input.phoneE164 ?? null,
        otpHash: hmacHex,
        salt,
        channel: chosenChannel,
        expiresAt,
      });
    }

    // 7. Update daily quota & audit event
    await this.incrementDailyQuota(now, chosenChannel);
    await this.recordEvent({
      userId,
      phoneE164: input.phoneE164,
      ip: clientIp,
      purpose: input.purpose,
      channel: chosenChannel,
      outcome: 'SENT',
    });

    return {
      channel: chosenChannel,
      fallbackUsed,
      expiresAt,
      providerRef,
    };
  }

  async verifyOtp(input: VerifyOtpInput): Promise<VerifyOtpResult> {
    const now = new Date();
    const clientIp = input.ip || 'unknown';
    const userId = input.userId ?? null;

    // 1. Per-IP verify rate limit (10 attempts/hour) BEFORE user checks (anti-enumeration)
    await this.ensureIpVerifyLimit(clientIp, input.purpose, userId, input.phoneE164 ?? null, now);

    if (!userId) {
      await this.recordEvent({
        userId: null,
        phoneE164: input.phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.SYSTEM,
        outcome: 'BAD_CODE',
      });
      throw new InvalidOtpException();
    }

    const candidates = await this.findUnusedChallenges(userId, input.purpose);
    if (candidates.length === 0) {
      await this.recordEvent({
        userId,
        phoneE164: input.phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: OTP_CHANNELS.SYSTEM,
        outcome: 'BAD_CODE',
      });
      throw new InvalidOtpException();
    }

    // 2. Enforce 15-minute lock even if challenge 5-min expiry already elapsed
    const lockedRecord = candidates.find(
      (c) => c.lockedUntil && c.lockedUntil.getTime() > now.getTime()
    );
    if (lockedRecord && lockedRecord.lockedUntil) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((lockedRecord.lockedUntil.getTime() - now.getTime()) / 1000)
      );
      await this.recordEvent({
        userId,
        phoneE164: input.phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: lockedRecord.channel ?? OTP_CHANNELS.EMAIL,
        outcome: 'LOCKED',
      });
      throw new OtpLockedException(retryAfterSeconds);
    }

    // Reset expired locks so unlocked challenges get a fresh attempt counter
    for (const candidate of candidates) {
      if (
        (candidate.attempts ?? 0) >= OTP_MAX_WRONG_ATTEMPTS &&
        candidate.lockedUntil &&
        candidate.lockedUntil.getTime() <= now.getTime()
      ) {
        await this.updateChallengeAttempts(candidate.id, input.purpose, 0, null);
        candidate.attempts = 0;
        candidate.lockedUntil = null;
      }
    }

    const activeCandidates = candidates.filter((c) => {
      if (c.used || c.expiresAt.getTime() <= now.getTime()) return false;
      if (
        (input.purpose === 'PHONE_VERIFY' || input.purpose === 'REGISTER') &&
        input.phoneE164 &&
        c.phoneE164 &&
        c.phoneE164 !== input.phoneE164
      ) {
        return false;
      }
      return true;
    });

    if (activeCandidates.length === 0) {
      await this.recordEvent({
        userId,
        phoneE164: input.phoneE164,
        ip: clientIp,
        purpose: input.purpose,
        channel: candidates[0]?.channel ?? OTP_CHANNELS.EMAIL,
        outcome: 'BAD_CODE',
      });
      throw new InvalidOtpException();
    }

    // 3. Constant-time / legacy-bcrypt check across active unused OTPs (newest first)
    let matched: StoredOtpRecord | null = null;
    for (const candidate of activeCandidates) {
      const isMatch = await verifyOtpHash(input.code, candidate.otpHash, candidate.salt);
      if (isMatch) {
        matched = candidate;
        break;
      }
    }

    if (!matched) {
      const latest = activeCandidates[0]!;
      const nextAttempts = (latest.attempts ?? 0) + 1;
      const shouldLock = nextAttempts >= OTP_MAX_WRONG_ATTEMPTS;
      const lockedUntil = shouldLock ? new Date(now.getTime() + OTP_LOCK_DURATION_MS) : null;

      await this.updateChallengeAttempts(latest.id, input.purpose, nextAttempts, lockedUntil);
      await this.recordEvent({
        userId,
        phoneE164: input.phoneE164 ?? latest.phoneE164 ?? null,
        ip: clientIp,
        purpose: input.purpose,
        channel: latest.channel ?? OTP_CHANNELS.EMAIL,
        outcome: shouldLock ? 'LOCKED' : 'BAD_CODE',
      });

      if (shouldLock) {
        throw new OtpLockedException(Math.ceil(OTP_LOCK_DURATION_MS / 1000));
      }

      throw new InvalidOtpException();
    }

    // 4. Success: invalidate matched and any sibling unused OTPs immediately
    await this.markChallengeUsed(matched.id, userId, input.purpose);
    await this.recordEvent({
      userId,
      phoneE164: input.phoneE164 ?? matched.phoneE164 ?? null,
      ip: clientIp,
      purpose: input.purpose,
      channel: matched.channel ?? OTP_CHANNELS.EMAIL,
      outcome: 'VERIFIED',
    });

    return {
      otpId: matched.id,
      channel: matched.channel ?? OTP_CHANNELS.EMAIL,
      phoneE164: matched.phoneE164 ?? null,
    };
  }

  async enforceIpSendLimit(
    ip: string,
    purpose: OtpPurpose,
    userId: string | null = null,
    phoneE164: string | null = null,
    now: Date = new Date()
  ): Promise<void> {
    await this.ensureIpSendLimit(ip || 'unknown', purpose, userId, phoneE164, now);
  }

  async enforceIpVerifyLimit(
    ip: string,
    purpose: OtpPurpose,
    userId: string | null = null,
    phoneE164: string | null = null,
    now: Date = new Date()
  ): Promise<void> {
    await this.ensureIpVerifyLimit(ip || 'unknown', purpose, userId, phoneE164, now);
  }

  async recordEvent(event: {
    userId?: string | null | undefined;
    phoneE164?: string | null | undefined;
    ip: string;
    purpose: OtpPurpose;
    channel: OtpEventChannel | string;
    outcome: OtpEventOutcome;
    errorCode?: string | null | undefined;
  }): Promise<void> {
    const baseData = {
      userId: event.userId ?? null,
      phoneE164: maskPhone(event.phoneE164),
      ip: event.ip || 'unknown',
      purpose: event.purpose,
      channel: event.channel,
      outcome: event.outcome,
    };
    const safeErrorCode = sanitizeOtpErrorCode(event.errorCode);

    await withOtpSchemaFallback(
      async () => {
        await (this.prisma.otpEvent as any).create({
          data: {
            ...baseData,
            errorCode: safeErrorCode,
          },
        });
      },
      async () => {
        // Fallback when otp_events.errorCode column is not yet migrated,
        // or silently degrade when otp_events table itself does not exist.
        await withOtpSchemaFallback(
          async () => {
            await (this.prisma.otpEvent as any).create({
              data: baseData,
              select: { id: true },
            });
          },
          async () => {}
        );
      }
    );
  }

  private canAttemptSms(input: IssueOtpInput): boolean {
    if (input.preferredMode === OTP_DELIVERY_MODES.EMAIL) return false;
    const smsAllowed =
      input.preferredMode === OTP_DELIVERY_MODES.SMS || isSmsOtpEnabled();
    if (!smsAllowed) return false;
    if (!input.phoneE164 || !toMsg91Mobiles(input.phoneE164)) return false;
    if (input.purpose === 'REGISTER' || input.purpose === 'PHONE_VERIFY') {
      return true;
    }
    return Boolean(input.phoneVerifiedAt);
  }

  private async safeProviderSend(
    provider: IOtpProvider,
    purpose: OtpPurpose,
    to: string,
    code: string,
    locale?: string
  ) {
    try {
      return await provider.send(purpose, to, code, locale);
    } catch {
      return {
        ok: false,
        error: 'PROVIDER_EXCEPTION',
      };
    }
  }

  private async ensureNotLocked(
    userId: string,
    purpose: OtpPurpose,
    ip: string,
    phoneE164: string | null | undefined,
    now: Date
  ): Promise<void> {
    const records = await this.findUnusedChallenges(userId, purpose);
    const locked = records.find((r) => r.lockedUntil && r.lockedUntil.getTime() > now.getTime());
    if (locked?.lockedUntil) {
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((locked.lockedUntil.getTime() - now.getTime()) / 1000)
      );
      await this.recordEvent({
        userId,
        phoneE164,
        ip,
        purpose,
        channel: locked.channel ?? OTP_CHANNELS.EMAIL,
        outcome: 'LOCKED',
      });
      throw new OtpLockedException(retryAfterSeconds);
    }
  }

  private async ensureSendTargetLimits(
    userId: string | null,
    phoneE164: string | null,
    purpose: OtpPurpose,
    ip: string,
    now: Date
  ): Promise<void> {
    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const recentDates = await this.findRecentChallengeTimestamps(
      userId,
      phoneE164,
      purpose,
      oneHourAgo
    );

    if (recentDates.length > 0) {
      const latestMs = recentDates[0]!.getTime();
      const elapsedMs = now.getTime() - latestMs;
      if (elapsedMs < OTP_SEND_COOLDOWN_MS) {
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil((OTP_SEND_COOLDOWN_MS - elapsedMs) / 1000)
        );
        await this.recordEvent({
          userId,
          phoneE164,
          ip,
          purpose,
          channel: OTP_CHANNELS.SYSTEM,
          outcome: 'RATE_LIMITED',
        });
        throw new OtpRateLimitedException(retryAfterSeconds);
      }

      if (recentDates.length >= OTP_HOURLY_TARGET_LIMIT) {
        const oldestInWindow = recentDates[OTP_HOURLY_TARGET_LIMIT - 1]!;
        const retryAfterSeconds = Math.max(
          1,
          Math.ceil((oldestInWindow.getTime() + 60 * 60 * 1000 - now.getTime()) / 1000)
        );
        await this.recordEvent({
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

  private async ensureIpSendLimit(
    ip: string,
    purpose: OtpPurpose,
    userId: string | null,
    phoneE164: string | null,
    now: Date
  ): Promise<void> {
    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const events = await withOtpSchemaFallback(
      async () =>
        this.prisma.otpEvent.findMany({
          where: {
            ip,
            outcome: 'SENT',
            createdAt: { gte: oneHourAgo },
          },
          orderBy: { createdAt: 'desc' },
          take: OTP_HOURLY_IP_LIMIT,
          select: { createdAt: true },
        }),
      async () => [] as { createdAt: Date }[]
    );

    if (events.length >= OTP_HOURLY_IP_LIMIT) {
      const oldest = events[events.length - 1]!;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((oldest.createdAt.getTime() + 60 * 60 * 1000 - now.getTime()) / 1000)
      );
      await this.recordEvent({
        userId,
        phoneE164,
        ip,
        purpose,
        channel: OTP_CHANNELS.SYSTEM,
        outcome: 'RATE_LIMITED',
      });
      throw new OtpRateLimitedException(
        retryAfterSeconds,
        'تم تجاوز عدد طلبات التحقق المسموح به لهذا العنوان. يرجى المحاولة لاحقاً'
      );
    }
  }

  private async ensureIpVerifyLimit(
    ip: string,
    purpose: OtpPurpose,
    userId: string | null,
    phoneE164: string | null,
    now: Date
  ): Promise<void> {
    const oneHourAgo = new Date(now.getTime() - 60 * 60 * 1000);
    const events = await withOtpSchemaFallback(
      async () =>
        this.prisma.otpEvent.findMany({
          where: {
            ip,
            outcome: { in: ['BAD_CODE', 'LOCKED', 'VERIFIED'] },
            createdAt: { gte: oneHourAgo },
          },
          orderBy: { createdAt: 'desc' },
          take: OTP_HOURLY_IP_LIMIT,
          select: { createdAt: true },
        }),
      async () => [] as { createdAt: Date }[]
    );

    if (events.length >= OTP_HOURLY_IP_LIMIT) {
      const oldest = events[events.length - 1]!;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil((oldest.createdAt.getTime() + 60 * 60 * 1000 - now.getTime()) / 1000)
      );
      await this.recordEvent({
        userId,
        phoneE164,
        ip,
        purpose,
        channel: OTP_CHANNELS.SYSTEM,
        outcome: 'RATE_LIMITED',
      });
      throw new OtpRateLimitedException(
        retryAfterSeconds,
        'تم تجاوز عدد محاولات التحقق المسموح به. يرجى المحاولة لاحقاً'
      );
    }
  }

  private async getDailyQuotaCount(now: Date, channel?: OtpChannel): Promise<number> {
    const day = getTodayUtcDay(now);
    return withOtpSchemaFallback(
      async () => {
        if (channel) {
          const row = await this.prisma.otpDailyQuota.findUnique({
            where: { day_channel: { day, channel } },
            select: { count: true },
          });
          return row?.count ?? 0;
        }
        const rows = await this.prisma.otpDailyQuota.findMany({
          where: { day },
          select: { count: true },
        });
        return rows.reduce((sum, row) => sum + row.count, 0);
      },
      async () => 0
    );
  }

  private async incrementDailyQuota(now: Date, channel: OtpChannel): Promise<void> {
    const day = getTodayUtcDay(now);
    await withOtpSchemaFallback(
      async () => {
        await this.prisma.otpDailyQuota.upsert({
          where: { day_channel: { day, channel } },
          create: { day, channel, count: 1 },
          update: { count: { increment: 1 } },
        });
      },
      async () => {
        // Older database without otp_daily_quotas table: degrade silently
      }
    );
  }

  private async findRecentChallengeTimestamps(
    userId: string | null,
    phoneE164: string | null,
    purpose: OtpPurpose,
    since: Date
  ): Promise<Date[]> {
    if (purpose === 'LOGIN_DEVICE' && userId) {
      const rows = await this.prisma.loginOtp.findMany({
        where: { userId, createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: OTP_HOURLY_TARGET_LIMIT,
        select: { createdAt: true },
      });
      return rows.map((r) => r.createdAt);
    }

    if (purpose === 'PASSWORD_RESET' && userId) {
      const rows = await this.prisma.passwordResetOtp.findMany({
        where: { userId, createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: OTP_HOURLY_TARGET_LIMIT,
        select: { createdAt: true },
      });
      return rows.map((r) => r.createdAt);
    }

    return withOtpSchemaFallback(
      async () => {
        const orConditions: Record<string, any>[] = [];
        if (phoneE164) orConditions.push({ phoneE164 });
        if (userId) orConditions.push({ userId });
        if (orConditions.length === 0) return [];

        const rows = await this.prisma.phoneVerificationOtp.findMany({
          where: {
            createdAt: { gte: since },
            OR: orConditions,
          },
          orderBy: { createdAt: 'desc' },
          take: OTP_HOURLY_TARGET_LIMIT,
          select: { createdAt: true },
        });
        return rows.map((r) => r.createdAt);
      },
      async () => [] as Date[]
    );
  }

  private async findUnusedChallenges(
    userId: string,
    purpose: OtpPurpose
  ): Promise<StoredOtpRecord[]> {
    if (purpose === 'LOGIN_DEVICE') {
      return withOtpSchemaFallback(
        async () =>
          this.prisma.loginOtp.findMany({
            where: { userId, used: false },
            orderBy: { createdAt: 'desc' },
            take: 10,
            select: {
              id: true,
              userId: true,
              otpHash: true,
              salt: true,
              channel: true,
              attempts: true,
              lockedUntil: true,
              expiresAt: true,
              used: true,
              createdAt: true,
            },
          }),
        async () => {
          const legacy = await this.prisma.loginOtp.findMany({
            where: { userId, used: false },
            orderBy: { createdAt: 'desc' },
            take: 10,
            select: {
              id: true,
              userId: true,
              otpHash: true,
              expiresAt: true,
              used: true,
              createdAt: true,
            },
          });
          return legacy.map((r) => ({
            ...r,
            salt: null,
            channel: null,
            attempts: 0,
            lockedUntil: null,
          }));
        }
      );
    }

    if (purpose === 'PASSWORD_RESET') {
      return withOtpSchemaFallback(
        async () =>
          this.prisma.passwordResetOtp.findMany({
            where: { userId, used: false },
            orderBy: { createdAt: 'desc' },
            take: 10,
            select: {
              id: true,
              userId: true,
              otpHash: true,
              salt: true,
              channel: true,
              attempts: true,
              lockedUntil: true,
              expiresAt: true,
              used: true,
              createdAt: true,
            },
          }),
        async () => {
          const legacy = await this.prisma.passwordResetOtp.findMany({
            where: { userId, used: false },
            orderBy: { createdAt: 'desc' },
            take: 10,
            select: {
              id: true,
              userId: true,
              otpHash: true,
              expiresAt: true,
              used: true,
              createdAt: true,
            },
          });
          return legacy.map((r) => ({
            ...r,
            salt: null,
            channel: null,
            attempts: 0,
            lockedUntil: null,
          }));
        }
      );
    }

    return withOtpSchemaFallback(
      async () =>
        this.prisma.phoneVerificationOtp.findMany({
          where: { userId, used: false },
          orderBy: { createdAt: 'desc' },
          take: 10,
          select: {
            id: true,
            userId: true,
            phoneE164: true,
            otpHash: true,
            salt: true,
            channel: true,
            attempts: true,
            lockedUntil: true,
            expiresAt: true,
            used: true,
            createdAt: true,
          },
        }),
      async () => [] as StoredOtpRecord[]
    );
  }

  private async invalidateActiveChallenges(userId: string, purpose: OtpPurpose): Promise<void> {
    if (purpose === 'LOGIN_DEVICE') {
      await this.prisma.loginOtp.updateMany({
        where: { userId, used: false },
        data: { used: true },
      });
      return;
    }

    if (purpose === 'PASSWORD_RESET') {
      await this.prisma.passwordResetOtp.updateMany({
        where: { userId, used: false },
        data: { used: true },
      });
      return;
    }

    await withOtpSchemaFallback(
      async () => {
        await this.prisma.phoneVerificationOtp.updateMany({
          where: { userId, used: false },
          data: { used: true },
        });
      },
      async () => {}
    );
  }

  private async persistChallenge(data: {
    userId: string;
    purpose: OtpPurpose;
    phoneE164: string | null;
    otpHash: string;
    salt: string;
    channel: OtpChannel;
    expiresAt: Date;
  }): Promise<void> {
    if (data.purpose === 'LOGIN_DEVICE') {
      await withOtpSchemaFallback(
        async () => {
          await this.prisma.loginOtp.create({
            data: {
              userId: data.userId,
              otpHash: data.otpHash,
              salt: data.salt,
              channel: data.channel,
              attempts: 0,
              expiresAt: data.expiresAt,
            },
          });
        },
        async () => {
          await this.prisma.loginOtp.create({
            data: {
              userId: data.userId,
              otpHash: `hmac-sha256:${data.salt}:${data.otpHash}`,
              expiresAt: data.expiresAt,
            },
          });
        }
      );
      return;
    }

    if (data.purpose === 'PASSWORD_RESET') {
      await withOtpSchemaFallback(
        async () => {
          await this.prisma.passwordResetOtp.create({
            data: {
              userId: data.userId,
              otpHash: data.otpHash,
              salt: data.salt,
              channel: data.channel,
              attempts: 0,
              expiresAt: data.expiresAt,
            },
          });
        },
        async () => {
          await this.prisma.passwordResetOtp.create({
            data: {
              userId: data.userId,
              otpHash: `hmac-sha256:${data.salt}:${data.otpHash}`,
              expiresAt: data.expiresAt,
            },
          });
        }
      );
      return;
    }

    await withOtpSchemaFallback(
      async () => {
        await this.prisma.phoneVerificationOtp.create({
          data: {
            userId: data.userId,
            phoneE164: data.phoneE164 || '',
            otpHash: data.otpHash,
            salt: data.salt,
            channel: data.channel,
            attempts: 0,
            expiresAt: data.expiresAt,
          },
        });
      },
      async () => {
        throw new OtpSendFailedException('تعذر حفظ رمز التحقق من الهاتف لأن جدول التحقق غير متاح');
      }
    );
  }

  private async updateChallengeAttempts(
    id: string,
    purpose: OtpPurpose,
    attempts: number,
    lockedUntil: Date | null
  ): Promise<void> {
    await withOtpSchemaFallback(
      async () => {
        const data = { attempts, lockedUntil };
        if (purpose === 'LOGIN_DEVICE') {
          await this.prisma.loginOtp.update({ where: { id }, data });
        } else if (purpose === 'PASSWORD_RESET') {
          await this.prisma.passwordResetOtp.update({ where: { id }, data });
        } else {
          await this.prisma.phoneVerificationOtp.update({ where: { id }, data });
        }
      },
      async () => {
        // Older database without attempts/lockedUntil columns: degrade silently
      }
    );
  }

  private async markChallengeUsed(
    id: string,
    userId: string,
    purpose: OtpPurpose
  ): Promise<void> {
    if (purpose === 'LOGIN_DEVICE') {
      await this.prisma.loginOtp.updateMany({
        where: { userId, used: false },
        data: { used: true },
      });
      await this.prisma.loginOtp.update({
        where: { id },
        data: { used: true },
      }).catch(() => {});
      return;
    }

    if (purpose === 'PASSWORD_RESET') {
      await this.prisma.passwordResetOtp.updateMany({
        where: { userId, used: false },
        data: { used: true },
      });
      return;
    }

    await withOtpSchemaFallback(
      async () => {
        await this.prisma.phoneVerificationOtp.updateMany({
          where: { userId, used: false },
          data: { used: true },
        });
      },
      async () => {}
    );
  }
}
