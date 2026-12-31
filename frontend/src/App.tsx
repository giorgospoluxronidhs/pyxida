import { lazy, Suspense, type ReactNode } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./controllers/AuthContext";
import { useAuth } from "./controllers/useAuth";
import { AppLayout } from "./views/layout/AppLayout";
import { RequireAuth, RequireRole } from "./views/layout/RequireRole";
import { ChatPage } from "./views/pages/ChatPage";
import { DocumentsPage } from "./views/pages/DocumentsPage";
import { LoginPage } from "./views/pages/LoginPage";
import { NotFoundPage } from "./views/pages/NotFoundPage";
import { Spinner } from "./views/components/common/Spinner";

// Admin pages (and recharts) are split into separate chunks.
const DashboardPage = lazy(() => import("./views/pages/DashboardPage").then((m) => ({ default: m.DashboardPage })));
const AuditPage = lazy(() => import("./views/pages/AuditPage").then((m) => ({ default: m.AuditPage })));
const UsersPage = lazy(() => import("./views/pages/UsersPage").then((m) => ({ default: m.UsersPage })));

function Lazy({ children }: { children: ReactNode }) {
  return <Suspense fallback={<Spinner />}>{children}</Suspense>;
}

function HomeRedirect() {
  const { user } = useAuth();
  return <Navigate to={user?.role === "admin" ? "/dashboard" : "/chat"} replace />;
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route element={<RequireAuth><AppLayout /></RequireAuth>}>
            <Route index element={<HomeRedirect />} />
            <Route path="chat" element={<ChatPage />} />
            <Route path="chat/:conversationId" element={<ChatPage />} />
            <Route path="documents" element={<RequireRole roles={["staff", "admin"]}><DocumentsPage /></RequireRole>} />
            <Route path="dashboard" element={<RequireRole roles={["admin"]}><Lazy><DashboardPage /></Lazy></RequireRole>} />
            <Route path="audit" element={<RequireRole roles={["admin"]}><Lazy><AuditPage /></Lazy></RequireRole>} />
            <Route path="users" element={<RequireRole roles={["admin"]}><Lazy><UsersPage /></Lazy></RequireRole>} />
            <Route path="*" element={<NotFoundPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
