import { useEffect, useState } from "react";
import { authService } from "../models/services/authService";
import type { DemoAccount } from "../models/types";

let cache: Promise<DemoAccount[]> | null = null;

/** Demo accounts from GET /auth/demo-accounts (empty when DEMO_MODE is off). */
export function useDemoAccounts(): DemoAccount[] {
  const [accounts, setAccounts] = useState<DemoAccount[]>([]);
  useEffect(() => {
    let alive = true;
    if (!cache) cache = authService.demoAccounts().catch(() => {
      cache = null;
      return [];
    });
    void cache.then((a) => {
      if (alive) setAccounts(a);
    });
    return () => {
      alive = false;
    };
  }, []);
  return accounts;
}
