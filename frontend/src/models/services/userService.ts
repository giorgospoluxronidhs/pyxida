import { request } from "../apiClient";
import type { Page, Role, UserAdmin } from "../types";

export interface UserCreateInput {
  username: string;
  password: string;
  display_name: string;
  role: Role;
  email?: string;
}

export interface UserUpdateInput {
  role?: Role;
  is_active?: boolean;
  display_name?: string;
}

export const userService = {
  list(limit = 50, offset = 0, role?: Role | ""): Promise<Page<UserAdmin>> {
    return request<Page<UserAdmin>>("/admin/users", { query: { limit, offset, role } });
  },
  create(input: UserCreateInput): Promise<UserAdmin> {
    const body: UserCreateInput = { ...input };
    if (!body.email) delete body.email;
    return request<UserAdmin>("/admin/users", { method: "POST", json: body });
  },
  update(id: string, input: UserUpdateInput): Promise<UserAdmin> {
    return request<UserAdmin>(`/admin/users/${encodeURIComponent(id)}`, { method: "PATCH", json: input });
  },
  unlock(id: string): Promise<void> {
    return request<void>(`/admin/users/${encodeURIComponent(id)}/unlock`, { method: "POST" });
  },
  revokeSessions(id: string): Promise<void> {
    return request<void>(`/admin/users/${encodeURIComponent(id)}/revoke-sessions`, { method: "POST" });
  },
};
