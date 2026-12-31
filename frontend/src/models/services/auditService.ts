import { request } from "../apiClient";
import type { AuditEventOut, ChainVerification, Page, Severity } from "../types";

export interface AuditFilters {
  event_type?: string;
  severity?: Severity | "";
  user_id?: string;
  from?: string; // ISO-8601
  to?: string;   // ISO-8601
}

export const auditService = {
  list(filters: AuditFilters, limit = 50, offset = 0, signal?: AbortSignal): Promise<Page<AuditEventOut>> {
    return request<Page<AuditEventOut>>("/admin/audit", { query: { ...filters, limit, offset }, signal });
  },
  verify(): Promise<ChainVerification> {
    return request<ChainVerification>("/admin/audit/verify");
  },
};
