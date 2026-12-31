import { useState } from "react";
import { auditService, type AuditFilters } from "../models/services/auditService";
import { useAsync } from "./useAsync";

export const AUDIT_PAGE_SIZE = 50;

export function useAudit() {
  const [filters, setFiltersState] = useState<AuditFilters>({});
  const [offset, setOffset] = useState(0);
  const q = useAsync((signal) => auditService.list(filters, AUDIT_PAGE_SIZE, offset, signal), [filters, offset]);
  const setFilters = (f: AuditFilters) => {
    setOffset(0);
    setFiltersState(f);
  };
  return { page: q.data, loading: q.loading, error: q.error, reload: q.reload, filters, setFilters, offset, setOffset };
}
