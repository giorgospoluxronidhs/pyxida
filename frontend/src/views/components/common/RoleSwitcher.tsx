import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ROLE_LABELS } from "../../../models/constants";
import type { DemoAccount } from "../../../models/types";
import { useAuth } from "../../../controllers/useAuth";
import { useDemoAccounts } from "../../../controllers/useDemoAccounts";

/** One-click demo role switch (only rendered when GET /auth/demo-accounts is enabled). */
export function RoleSwitcher() {
  const accounts = useDemoAccounts();
  const { user, switchTo } = useAuth();
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  if (accounts.length === 0 || !user) return null;

  const onChange = async (username: string) => {
    const acc = accounts.find((a: DemoAccount) => a.username === username);
    if (!acc || acc.username === user.username) return;
    setBusy(true);
    try {
      await switchTo(acc);
      navigate("/", { replace: true });
    } catch {
      navigate("/login", { replace: true });
    } finally {
      setBusy(false);
    }
  };

  return (
    <label className="role-switcher">
      <span className="role-switcher-label">Demo account</span>
      <select value={user.username} disabled={busy} onChange={(e) => void onChange(e.target.value)}>
        {!accounts.some((a) => a.username === user.username) && <option value={user.username}>{user.username}</option>}
        {accounts.map((a) => (
          <option key={a.username} value={a.username}>
            {ROLE_LABELS[a.role]} · {a.display_name}
          </option>
        ))}
      </select>
    </label>
  );
}
