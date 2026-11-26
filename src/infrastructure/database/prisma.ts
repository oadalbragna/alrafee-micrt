// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/database/prisma.ts
// Database: PrismaClient Singleton Instance with PostgreSQL Driver Adapter
// ============================================================================

import 'dotenv/config';
import { PrismaClient } from '@prisma/client/wasm.js';
import { PrismaPg } from '@prisma/adapter-pg';
import pg from 'pg';

// Ensure BigInt values can be serialized to JSON safely
(BigInt.prototype as any).toJSON = function () {
  const n = Number(this);
  return Number.isSafeInteger(n) ? n : this.toString();
};

const globalForPrisma = globalThis as unknown as { prisma: PrismaClient | undefined };

function createPgPool(): pg.Pool {
  const rawUrl = process.env['DATABASE_URL'] ?? '';
  // Strip sslmode from URL so pg doesn't override ssl: { rejectUnauthorized: false }
  const connectionString = rawUrl.replace(/([?&])sslmode=[^&]*(&|$)/, '$1').replace(/[?&]$/, '');
  const isLocal = connectionString.includes('127.0.0.1') || connectionString.includes('localhost');
  const isProduction = process.env['NODE_ENV'] === 'production';

  const pool = new pg.Pool({
    connectionString,
    max: isProduction ? 2 : 10,
    idleTimeoutMillis: 15000,
    connectionTimeoutMillis: 15000,
    ...(isLocal ? {} : { ssl: { rejectUnauthorized: false } }),
  });

  // Neon wake-up retry helper: detects timeouts / scale-to-zero connection dropouts
  const isNeonSleepError = (err: any): boolean => {
    if (!err) return false;
    const msg = String(err.message || '');
    const code = String(err.code || '');
    return (
      code === 'ETIMEDOUT' ||
      code === 'ECONNRESET' ||
      code === '57P01' || // admin_shutdown
      /timeout|Connection terminated unexpectedly|connection timeout|Can't reach database/i.test(msg)
    );
  };

  // Wrap query with a single retry on timeout (for Neon scale-to-zero wakeup)
  const originalQuery = pool.query.bind(pool);
  (pool as any).query = async function (...args: any[]) {
    try {
      return await (originalQuery as any)(...args);
    } catch (err: any) {
      if (isNeonSleepError(err)) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        return await (originalQuery as any)(...args);
      }
      throw err;
    }
  };

  // Wrap connect with a single retry on timeout
  const originalConnect = pool.connect.bind(pool);
  (pool as any).connect = async function (...args: any[]) {
    try {
      return await (originalConnect as any)(...args);
    } catch (err: any) {
      if (isNeonSleepError(err)) {
        await new Promise((resolve) => setTimeout(resolve, 1000));
        return await (originalConnect as any)(...args);
      }
      throw err;
    }
  };

  return pool;
}

export const pgPool = createPgPool();

function createPrismaClient(): PrismaClient {
  const adapter = new PrismaPg(pgPool);
  return new PrismaClient({ adapter });
}

export const prisma = globalForPrisma.prisma ?? createPrismaClient();

if (process.env['NODE_ENV'] !== 'production') {
  globalForPrisma.prisma = prisma;
}

export default prisma;
