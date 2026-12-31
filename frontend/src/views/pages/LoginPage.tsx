import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../../controllers/useAuth";
import { toApiError } from "../../controllers/useAsync";
import { useDemoAccounts } from "../../controllers/useDemoAccounts";
import type { ApiError } from "../../models/apiClient";
import { ROLE_LABELS } from "../../models/constants";
import type { DemoAccount } from "../../models/types";
import { ErrorBanner, Notice } from "../components/common/ErrorBanner";
import { Icon, type IconName } from "../components/common/Icon";
import { Spinner } from "../components/common/Spinner";

const ROLE_HINT = {
  student: "Chat over public documents only",
  staff: "Public + internal documents, uploads, quarantine",
  admin: "Everything + security dashboard, audit, users",
} as const;

const FEATURES: { icon: IconName; title: string; text: string }[] = [
  { icon: "key", title: "Identity & RBAC", text: "Short-lived JWTs, rotating refresh tokens, per-role access." },
  { icon: "filter", title: "Input & output guardrails", text: "Injection, jailbreak, toxicity and leakage checks." },
  { icon: "lock", title: "PII protection", text: "AMKA, AFM, IBAN, e-mail and phone redacted; history encrypted." },
  { icon: "search", title: "Role-filtered retrieval", text: "Students never retrieve internal or confidential documents." },
  { icon: "audit", title: "Tamper-evident audit log", text: "HMAC hash chain over every security event." },
];

export function LoginPage() {
  const { status, login, switchTo, notice } = useAuth();
  const demo = useDemoAccounts();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const from = (location.state as { from?: string } | null)?.from;
  const target = from && from !== "/login" ? from : "/";

  if (status === "loading") return <div className="center-page"><Spinner label="Restoring session…" /></div>;
  if (status === "authenticated" && !busy) return <Navigate to={target} replace />;

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await fn();
      navigate(target, { replace: true });
    } catch (err) {
      setError(toApiError(err));
      setPassword("");
    } finally {
      setBusy(false);
    }
  };

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    void run(() => login(username.trim(), password));
  };

  return (
    <div className="login-page">
      <section className="login-hero" aria-label="About">
        <div className="login-hero-inner">
          <div className="brand brand-light">
            <span className="brand-mark"><Icon name="compass" size={20} /></span>
            <div className="brand-text">
              <div className="brand-name">Pyxida</div>
              <div className="brand-sub">Secure RAG</div>
            </div>
          </div>
          <h1>Answers from your department's official documents, with security built into every step.</h1>
          <p className="login-lede">Pyxida is a retrieval-augmented assistant for the Department's students and staff. Every request passes through layered
            defences before and after the language model.</p>
          <ul className="feature-list">
            {FEATURES.map((f) => (
              <li key={f.title}>
                <span className="feature-icon"><Icon name={f.icon} size={18} /></span>
                <span><strong>{f.title}</strong><span className="feature-text">{f.text}</span></span>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="login-panel">
        <div className="login-cards">
          <form className="card form login-form" onSubmit={onSubmit} aria-labelledby="login-title">
            <div>
              <h2 id="login-title">Sign in</h2>
              <p className="muted small">Use your university account.</p>
            </div>
            {notice && <Notice tone="warn">{notice}</Notice>}
            <ErrorBanner error={error} onDismiss={() => setError(null)} />
            <div className="form-row">
              <label htmlFor="login-user">Username</label>
              <input id="login-user" type="text" autoComplete="username" required maxLength={64} value={username}
                onChange={(e) => setUsername(e.target.value)} autoFocus />
            </div>
            <div className="form-row">
              <label htmlFor="login-pass">Password</label>
              <input id="login-pass" type="password" autoComplete="current-password" required maxLength={256} value={password}
                onChange={(e) => setPassword(e.target.value)} />
            </div>
            <button type="submit" className="btn btn-primary btn-block btn-lg" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
          </form>

          {demo.length > 0 && (
            <section className="demo-card" aria-labelledby="demo-title">
              <div className="demo-head">
                <h2 id="demo-title">Demo accounts</h2>
                <span className="small muted">one-click sign-in · <code>DEMO_MODE</code></span>
              </div>
              <ul className="demo-list">
                {demo.map((a: DemoAccount) => (
                  <li key={a.username}>
                    <button type="button" className="demo-btn" disabled={busy} onClick={() => void run(() => switchTo(a))}>
                      <span className={`avatar avatar-${a.role}`} aria-hidden="true">{a.display_name.split(/\s+/).map((w) => w[0]).slice(0, 2).join("")}</span>
                      <span className="demo-main">
                        <span className="demo-name" lang="el">{a.display_name}</span>
                        <span className="demo-hint">{ROLE_HINT[a.role]}</span>
                      </span>
                      <span className={`role-pill role-${a.role}`}>{ROLE_LABELS[a.role]}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )}
          <p className="login-foot small muted" lang="el">Τμήμα Πληροφορικής · Γραμματεία</p>
        </div>
      </section>
    </div>
  );
}
