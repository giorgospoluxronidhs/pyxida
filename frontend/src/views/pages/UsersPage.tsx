import { useState, type FormEvent } from "react";
import { useAuth } from "../../controllers/useAuth";
import { USERS_PAGE_SIZE, useUsers } from "../../controllers/useUsers";
import { ROLE_LABELS, ROLES } from "../../models/constants";
import type { Role, UserAdmin } from "../../models/types";
import { Badge } from "../components/common/Badge";
import { ErrorBanner, Notice } from "../components/common/ErrorBanner";
import { Pagination } from "../components/common/Pagination";
import { Spinner } from "../components/common/Spinner";

const USERNAME_RE = /^[a-z0-9._-]{3,64}$/;
const PASSWORD_MIN = 12; // PASSWORD_MIN_LENGTH default; server enforces

function CreateUserForm({ onCreate, pending }: { onCreate: (i: { username: string; password: string; display_name: string; role: Role; email?: string }) => Promise<boolean>; pending: boolean }) {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("student");
  const userBad = username !== "" && !USERNAME_RE.test(username);
  const passBad = password !== "" && password.length < PASSWORD_MIN;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (userBad || passBad) return;
    const ok = await onCreate({ username, password, display_name: displayName.trim(), role, email: email.trim() || undefined });
    if (ok) {
      setUsername(""); setDisplayName(""); setEmail(""); setPassword(""); setRole("student");
    }
  };

  return (
    <form className="card form" onSubmit={(e) => void submit(e)}>
      <header className="card-head"><h3>Create user</h3></header>
      <div className="form-row">
        <label htmlFor="u-name">Username</label>
        <input id="u-name" required value={username} onChange={(e) => setUsername(e.target.value.toLowerCase())} autoComplete="off" aria-invalid={userBad} />
        <span className={userBad ? "field-error" : "small muted"}>3–64 chars: a–z, 0–9, dot, underscore, hyphen</span>
      </div>
      <div className="form-row">
        <label htmlFor="u-display">Display name</label>
        <input id="u-display" required maxLength={128} value={displayName} onChange={(e) => setDisplayName(e.target.value)} lang="el" />
      </div>
      <div className="form-row">
        <label htmlFor="u-email">E-mail <span className="muted">(optional)</span></label>
        <input id="u-email" type="email" maxLength={254} value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="off" />
      </div>
      <div className="form-row">
        <label htmlFor="u-pass">Initial password</label>
        <input id="u-pass" type="password" required value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" aria-invalid={passBad} />
        <span className={passBad ? "field-error" : "small muted"}>At least {PASSWORD_MIN} characters</span>
      </div>
      <div className="form-row">
        <label htmlFor="u-role">Role</label>
        <select id="u-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
        </select>
      </div>
      <button type="submit" className="btn btn-primary" disabled={pending || userBad || passBad}>Create user</button>
    </form>
  );
}

function UserRow({ u, self, pending, users }: { u: UserAdmin; self: boolean; pending: boolean; users: ReturnType<typeof useUsers> }) {
  const locked = u.locked_until !== null && new Date(u.locked_until).getTime() > Date.now();
  return (
    <tr className={u.is_active ? undefined : "row-muted"}>
      <td>
        <div lang="el">{u.display_name}</div>
        <div className="small muted"><code>{u.username}</code>{u.email ? ` · ${u.email}` : ""}{u.is_demo ? " · demo" : ""}</div>
      </td>
      <td>
        <select aria-label={`Role of ${u.username}`} value={u.role} disabled={pending || self}
          onChange={(e) => {
            const role = e.target.value as Role;
            if (window.confirm(`Change role of ${u.username} to ${role}? Their sessions will be invalidated.`)) void users.update(u, { role });
          }}>
          {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
        </select>
      </td>
      <td>
        {u.is_active ? <Badge tone="pass">active</Badge> : <Badge tone="skipped">inactive</Badge>}
        {locked && <> <Badge tone="block">locked</Badge></>}
        {u.failed_login_count > 0 && <div className="small muted">{u.failed_login_count} failed logins</div>}
      </td>
      <td className="small nowrap">{u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "never"}</td>
      <td className="actions">
        <button type="button" className="btn btn-sm" disabled={pending || self}
          onClick={() => {
            if (window.confirm(`${u.is_active ? "Deactivate" : "Activate"} ${u.username}?`)) void users.update(u, { is_active: !u.is_active });
          }}>
          {u.is_active ? "Deactivate" : "Activate"}
        </button>
        <button type="button" className="btn btn-sm" disabled={pending || (!locked && u.failed_login_count === 0)} onClick={() => void users.unlock(u)}>Unlock</button>
        <button type="button" className="btn btn-sm btn-danger" disabled={pending}
          onClick={() => { if (window.confirm(`Revoke all sessions of ${u.username}?`)) void users.revokeSessions(u); }}>
          Revoke sessions
        </button>
      </td>
    </tr>
  );
}

export function UsersPage() {
  const { user } = useAuth();
  const users = useUsers();
  return (
    <div className="page">
      <header className="page-head">
        <h1>User management</h1>
        <p className="muted">Role and activation changes bump <code>token_version</code> and revoke refresh tokens, so they take effect immediately.</p>
      </header>
      {users.notice && <Notice tone="success">{users.notice}</Notice>}
      <ErrorBanner error={users.actionError} />
      <div className="docs-grid">
        <CreateUserForm onCreate={users.create} pending={users.pending} />
        <section className="card">
          <header className="card-head card-head-row">
            <h3>Users</h3>
            <label className="inline-field">
              Role
              <select value={users.role} onChange={(e) => users.setRole(e.target.value as Role | "")}>
                <option value="">All</option>
                {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABELS[r]}</option>)}
              </select>
            </label>
          </header>
          <ErrorBanner error={users.error} />
          {users.loading && !users.page ? <Spinner /> : users.page && (
            <>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr><th scope="col">User</th><th scope="col">Role</th><th scope="col">Status</th><th scope="col">Last login</th><th scope="col">Actions</th></tr>
                  </thead>
                  <tbody>
                    {users.page.items.map((u) => <UserRow key={u.id} u={u} self={u.id === user?.id} pending={users.pending} users={users} />)}
                  </tbody>
                </table>
              </div>
              <Pagination total={users.page.total} limit={USERS_PAGE_SIZE} offset={users.offset} onChange={users.setOffset} />
            </>
          )}
        </section>
      </div>
    </div>
  );
}
