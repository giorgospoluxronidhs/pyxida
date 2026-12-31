import { Outlet } from "react-router-dom";
import { useAuth } from "../../controllers/useAuth";
import { NavBar } from "./NavBar";

export function AppLayout() {
  const { user } = useAuth();
  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">Skip to content</a>
      <NavBar />
      {/* key: reset all per-page state when the signed-in user changes (role switch) */}
      <main id="main" className="app-main" key={user?.id ?? "anon"}>
        <Outlet />
      </main>
    </div>
  );
}
