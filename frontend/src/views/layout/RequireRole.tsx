import type { ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "../../controllers/useAuth";
import type { Role } from "../../models/types";
import { Spinner } from "../components/common/Spinner";
import { ForbiddenPage } from "../pages/ForbiddenPage";

/** UI convenience only: every endpoint is authorised server-side. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  const location = useLocation();
  if (status === "loading") return <div className="center-page"><Spinner label="Restoring session…" /></div>;
  if (status !== "authenticated") return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return <>{children}</>;
}

export function RequireRole({ roles, children }: { roles: Role[]; children: ReactNode }) {
  const { user } = useAuth();
  if (!user || !roles.includes(user.role)) return <ForbiddenPage />;
  return <>{children}</>;
}
