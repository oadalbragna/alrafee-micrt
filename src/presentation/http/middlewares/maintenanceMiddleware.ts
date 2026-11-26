// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/presentation/http/middlewares/maintenanceMiddleware.ts
// Middleware: Platform Maintenance Mode Interceptor (HTTP 503)
// ============================================================================

import { FastifyRequest, FastifyReply } from 'fastify';
import jwt from 'jsonwebtoken';
import { prisma as defaultPrisma } from '../../../infrastructure/database/prisma.js';
import {
  DEFAULT_MAINTENANCE_CONFIG,
  PublicMaintenanceConfig,
} from '../../../application/use-cases/settings/GetPublicSettingsUseCase.js';

interface CachedMaintenance {
  config: PublicMaintenanceConfig;
  timestamp: number;
}

let cached: CachedMaintenance | null = null;
const CACHE_TTL_MS = 5000; // 5-second in-memory cache to protect DB load

/**
 * Invalidate cached maintenance settings so changes via PATCH /admin/settings apply immediately.
 */
export function clearMaintenanceCache(): void {
  cached = null;
}

/**
 * Retrieve current maintenance configuration with caching and graceful DB fallbacks.
 */
export async function getMaintenanceConfig(prisma = defaultPrisma): Promise<PublicMaintenanceConfig> {
  const now = Date.now();
  if (cached && now - cached.timestamp < CACHE_TTL_MS) {
    return cached.config;
  }

  try {
    const settings = await (prisma.platformSettings as any).findFirst();
    const rawMaintenance = settings?.maintenance;

    const config: PublicMaintenanceConfig = {
      enabled: typeof rawMaintenance?.enabled === 'boolean' ? rawMaintenance.enabled : DEFAULT_MAINTENANCE_CONFIG.enabled,
      messageAr: typeof rawMaintenance?.messageAr === 'string' ? rawMaintenance.messageAr : DEFAULT_MAINTENANCE_CONFIG.messageAr,
      messageEn: typeof rawMaintenance?.messageEn === 'string' ? rawMaintenance.messageEn : DEFAULT_MAINTENANCE_CONFIG.messageEn,
      expectedEndAt: rawMaintenance?.expectedEndAt ? String(rawMaintenance.expectedEndAt) : DEFAULT_MAINTENANCE_CONFIG.expectedEndAt,
    };

    cached = { config, timestamp: now };
    return config;
  } catch (_err) {
    // If DB is unreachable or column does not exist, fallback to disabled maintenance
    return DEFAULT_MAINTENANCE_CONFIG;
  }
}

/**
 * Helper to check if a bearer token belongs to a SUPER_ADMIN.
 */
function isSuperAdminToken(authHeader?: string): boolean {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false;
  const token = authHeader.slice(7).trim();
  const secret = process.env.JWT_SECRET || 'jalsah-secret-key-production';

  try {
    const decoded = jwt.verify(token, secret) as any;
    return decoded?.role === 'SUPER_ADMIN';
  } catch {
    return false;
  }
}

/**
 * Fastify preHandler hook: Intercepts all traffic when maintenance mode is active.
 * Exclusions:
 * 1. /health
 * 2. /api/v1/settings/public (and /settings/public)
 * 3. SUPER_ADMIN authenticated requests (Bearer token)
 * 4. SUPER_ADMIN login attempts via POST /api/v1/auth/login
 */
export async function maintenanceMiddleware(
  request: FastifyRequest,
  reply: FastifyReply
): Promise<void> {
  const url = (request.url || '').split('?')[0] || '';

  // 1. Unconditional whitelist routes: /health and /settings/public
  if (url === '/health' || url.endsWith('/health') || url.includes('/settings/public')) {
    return;
  }

  const maintenance = await getMaintenanceConfig();
  if (!maintenance.enabled) {
    return;
  }

  // 2. Check if request carries an authenticated SUPER_ADMIN token (bypasses maintenance)
  if (isSuperAdminToken(request.headers.authorization)) {
    return;
  }

  // 3. Check if this is a SUPER_ADMIN login request
  if (url.includes('/auth/login') && request.method === 'POST') {
    const body = (request.body as any) || {};
    const identifier = body.identifier || body.username || body.email;

    if (identifier && typeof identifier === 'string') {
      try {
        const user = await defaultPrisma.user.findFirst({
          where: {
            OR: [
              { username: identifier.trim() },
              { email: identifier.trim() },
            ],
          },
          select: { role: true },
        });

        if (user?.role === 'SUPER_ADMIN') {
          // Allow super admin to proceed to authentication
          return;
        }
      } catch (_err) {
        // Fall through to 503 if user lookup fails
      }
    }
  }

  // 4. Also check OTP verification if called by a super admin with tempToken
  if (url.includes('/auth/verify-login-otp') && request.method === 'POST') {
    const body = (request.body as any) || {};
    if (body.tempToken) {
      const secret = process.env.JWT_SECRET || 'jalsah-secret-key-production';
      try {
        const decoded = jwt.verify(body.tempToken, secret) as any;
        if (decoded?.role === 'SUPER_ADMIN') {
          return;
        }
      } catch {}
    }
  }

  // 5. Reject all other traffic with HTTP 503 MAINTENANCE
  return reply.status(503).send({
    success: false,
    errorCode: 'MAINTENANCE',
    message: maintenance.messageAr || maintenance.messageEn || 'النظام تحت الصيانة حالياً، يرجى المحاولة لاحقاً',
    messageAr: maintenance.messageAr,
    messageEn: maintenance.messageEn,
    expectedEndAt: maintenance.expectedEndAt,
  });
}
