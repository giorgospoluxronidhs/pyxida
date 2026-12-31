import { NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../../controllers/useAuth";
import { ROLE_LABELS } from "../../models/constants";
import type { Role } from "../../models/types";
import { Icon, type IconName } from "../components/common/Icon";
import { RoleSwitcher } from "../components/common/RoleSwitcher";

interface NavItem { to: string; label: string; icon: IconName; roles: Role[]; section: "workspace" | "admin" }

export const NAV_ITEMS: NavItem[] = [
  { to: "/chat", label: "Assistant", icon: "chat", roles: ["student", "staff", "admin"], section: "workspace" },
  { to: "/documents", label: "Knowledge base", icon: "docs", roles: ["staff", "admin"], section: "workspace" },
  { to: "/dashboard", label: "Security dashboard", icon: "dashboard", roles: ["admin"], section: "admin" },
  { to: "/audit", label: "Audit log", icon: "audit", roles: ["admin"], section: "admin" },
  { to: "/users", label: "Users", icon: "users", roles: ["admin"], section: "admin" },
];

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "?") + (parts[1]?.[0] ?? "")).toUpperCase();
}

/** Left sidebar: brand, role-filtered navigation, and the signed-in user card. */
export function NavBar() {
  const { user, logout, logoutAll } = useAuth();
  const navigate = useNavigate();
  if (!user) return null;

  const onLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };
  const onLogoutAll = async () => {
    if (!window.confirm("Sign out of all sessions on every device?")) return;
    try {
      await logoutAll();
    } finally {
      navigate("/login", { replace: true });
    }
  };

  const items = NAV_ITEMS.filter((i) => i.roles.includes(user.role));
  const section = (s: NavItem["section"], title: string) => {
    const list = items.filter((i) => i.section === s);
    if (list.length === 0) return null;
    return (
      <div className="nav-section">
        <div className="nav-section-title">{title}</div>
        <ul className="nav-links">
          {list.map((i) => (
            <li key={i.to}>
              <NavLink to={i.to} className={({ isActive }) => (isActive ? "nav-link active" : "nav-link")}>
                <Icon name={i.icon} />
                <span>{i.label}</span>
              </NavLink>
            </li>
          ))}
        </ul>
      </div>
    );
  };

  return (
    <aside className="sidebar" aria-label="Application">
      <div className="brand">
        <span className="brand-mark"><Icon name="compass" size={20} /></span>
        <div className="brand-text">
          <div className="brand-name">Pyxida</div>
          <div className="brand-sub">Secure RAG</div>
        </div>
      </div>

      <nav aria-label="Main" className="nav">
        {section("workspace", "Workspace")}
        {section("admin", "Administration")}
      </nav>

      <div className="sidebar-foot">
        <RoleSwitcher />
        <div className="user-card" title={user.username}>
          <span className={`avatar avatar-${user.role}`} aria-hidden="true">{initials(user.display_name || user.username)}</span>
          <div className="user-meta">
            <span className="user-name" lang="el">{user.display_name}</span>
            <span className={`role-pill role-${user.role}`}>{ROLE_LABELS[user.role]}</span>
          </div>
        </div>
        <div className="sidebar-actions">
          <button type="button" className="btn btn-sm btn-quiet" onClick={() => void onLogout()}>
            <Icon name="logout" size={16} /> Sign out
          </button>
          <button type="button" className="btn btn-sm btn-quiet" onClick={() => void onLogoutAll()} title="Revoke all refresh tokens">
            <Icon name="devices" size={16} /> All devices
          </button>
        </div>
      </div>
    </aside>
  );
}
