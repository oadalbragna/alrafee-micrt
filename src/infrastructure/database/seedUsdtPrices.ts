// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/infrastructure/database/seedUsdtPrices.ts
// Database Seed: Optional Idempotent USDT Price Populator (Non-Automatic)
// ============================================================================

import 'dotenv/config';
import { prisma } from './prisma.js';

export const DEFAULT_PLAN_USDT_PRICES: ReadonlyArray<{
  id: string;
  durationDays: number;
  priceUsdt: number;
}> = [
  { id: 'plan-1-month', durationDays: 30, priceUsdt: 5 },
  { id: 'plan-3-months', durationDays: 90, priceUsdt: 8 },
  { id: 'plan-6-months', durationDays: 180, priceUsdt: 12 },
  { id: 'plan-1-year', durationDays: 365, priceUsdt: 15 },
];

export interface UsdtSeedResult {
  updatedCount: number;
  skippedCount: number;
}

/**
 * Optionally populates `priceUsdt` on the 4 default subscription plans
 * ONLY when `priceUsdt` is currently NULL.
 * Strictly idempotent and never modifies existing SDG `price` values.
 */
export async function seedOptionalUsdtPlanPrices(
  prismaClient: any = prisma
): Promise<UsdtSeedResult> {
  let updatedCount = 0;
  let skippedCount = 0;

  for (const target of DEFAULT_PLAN_USDT_PRICES) {
    const res = await prismaClient.subscriptionPlan.updateMany({
      where: {
        OR: [{ id: target.id }, { durationDays: target.durationDays }],
        priceUsdt: null,
      },
      data: {
        priceUsdt: target.priceUsdt,
      },
    });

    if (res.count > 0) {
      updatedCount += res.count;
    } else {
      skippedCount += 1;
    }
  }

  return { updatedCount, skippedCount };
}

const isDirectExecution =
  process.argv[1]?.endsWith('seedUsdtPrices.ts') ||
  process.argv[1]?.endsWith('seedUsdtPrices.js');

if (isDirectExecution) {
  seedOptionalUsdtPlanPrices()
    .then((result) => {
      console.log(
        `[Seed USDT] Complete: updated=${result.updatedCount}, skipped=${result.skippedCount}`
      );
      process.exit(0);
    })
    .catch((err) => {
      console.error('[Seed USDT Error]:', err);
      process.exit(1);
    });
}
