// ============================================================================
// Platform: Commercial MikroTik Network & HotSpot Card Management System
// File: src/domain/exceptions/MaintenanceException.ts
// Domain Exception: Platform Maintenance Mode Interceptor Exception (HTTP 503)
// ============================================================================

export class MaintenanceException extends Error {
  public readonly errorCode = 'MAINTENANCE';
  public readonly statusCode = 503;
  public readonly messageAr: string;
  public readonly messageEn: string;
  public readonly expectedEndAt: string | null;

  constructor(
    maintenance: {
      messageAr?: string;
      messageEn?: string;
      expectedEndAt?: string | null;
    } = {}
  ) {
    const msg =
      maintenance.messageAr ||
      maintenance.messageEn ||
      'النظام تحت الصيانة حالياً، يرجى المحاولة لاحقاً';
    super(msg);
    this.name = 'MaintenanceException';
    this.messageAr = maintenance.messageAr || msg;
    this.messageEn =
      maintenance.messageEn ||
      'System is currently under maintenance, please try again later';
    this.expectedEndAt = maintenance.expectedEndAt ?? null;
  }
}
