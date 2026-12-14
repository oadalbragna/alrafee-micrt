import { randomUUID } from 'node:crypto';
import { prisma } from '../../src/infrastructure/database/prisma.js';

const ONE_YEAR_MS = 365 * 24 * 60 * 60 * 1000;

/**
 * Creates an isolated ACTIVE, APPROVED tenant with a relative +365-day
 * subscription expiry so route tests never fail on stale local seed dates.
 */
export async function createActiveTestTenant(prefix: string): Promise<string> {
  const oneYearFromNow = new Date(Date.now() + ONE_YEAR_MS);
  const tenant = await prisma.tenant.create({
    data: {
      name: `${prefix} Test Tenant`,
      slug: `${prefix}-${Date.now()}-${randomUUID().slice(0, 8)}`,
      currency: 'SDG',
      status: 'ACTIVE',
      approvalStatus: 'APPROVED',
      subscriptionStatus: 'ACTIVE',
      trialEndsAt: oneYearFromNow,
      subscriptionEndsAt: oneYearFromNow,
    },
  });
  return tenant.id;
}

/**
 * Removes an isolated test tenant created by createActiveTestTenant.
 */
export async function deleteTestTenant(tenantId: string | undefined): Promise<void> {
  if (!tenantId) return;
  await prisma.tenant.delete({ where: { id: tenantId } }).catch(() => {});
}
