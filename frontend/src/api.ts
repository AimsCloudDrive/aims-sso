export type SsoUser = {
  sub: string;
  username: string;
  email: string;
  name: string;
  email_verified: boolean;
};

export type AppItem = {
  id: string;
  name: string;
  home_url: string;
};

export type AvailableAppItem = {
  id: string;
  name: string;
  home_url: string;
  request_status: string | null;
  request_id: string | null;
};

export type AccessRequestItem = {
  id: string;
  app_id: string;
  app_name: string;
  status: "pending" | "approved" | "rejected" | "cancelled";
  reason: string | null;
  review_note: string | null;
  created_at: number;
  reviewed_at: number | null;
};

type AuthPayload = {
  user: SsoUser;
};

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");

  const response = await fetch(`/api${path}`, {
    ...options,
    headers,
    credentials: "include",
  });
  if (response.status === 204) {
    return undefined as T;
  }

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error ?? `请求失败（HTTP ${response.status}）`);
  }
  return data as T;
}

export const api = {
  me() {
    return request<AuthPayload>("/auth/me");
  },
  login(account: string, password: string) {
    return request<AuthPayload>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ account, password }),
    });
  },
  register(username: string, email: string, password: string, name: string) {
    return request<AuthPayload>("/auth/register", {
      method: "POST",
      body: JSON.stringify({ username, email, password, name }),
    });
  },
  apps() {
    return request<AppItem[]>("/apps");
  },
  availableApps() {
    return request<AvailableAppItem[]>("/apps/available");
  },
  myAccessRequests() {
    return request<AccessRequestItem[]>("/apps/access-requests");
  },
  createAccessRequest(appId: string, reason?: string) {
    return request<{ ok: boolean; id: string }>(`/apps/${appId}/access-requests`, {
      method: "POST",
      body: JSON.stringify({ reason: reason ?? null }),
    });
  },
  cancelAccessRequest(id: string) {
    return request<{ ok: boolean }>(`/apps/access-requests/${id}`, {
      method: "DELETE",
    });
  },
  verifyEmail(code: string) {
    return request<{ ok: boolean }>("/auth/email/verify", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
  },
  resendEmail() {
    return request<{ ok: boolean }>("/auth/email/resend", { method: "POST" });
  },
  logout() {
    return request<{ ok: boolean }>("/auth/logout", { method: "POST" });
  },
  passwordPublicKey() {
    return request<{ algorithm: string; public_key: string }>("/auth/password/public-key");
  },
  forgotPassword(account: string, email: string) {
    return request<{ ok: boolean }>("/auth/password/forgot", {
      method: "POST",
      body: JSON.stringify({ account, email }),
    });
  },
  resetPassword(account: string, email: string, encryptedPassword: string, code: string) {
    return request<{ ok: boolean }>("/auth/password/reset", {
      method: "POST",
      body: JSON.stringify({ account, email, password: encryptedPassword, code }),
    });
  },
  changePassword(currentPassword: string, newPassword: string) {
    return request<{ ok: boolean }>("/auth/password/change", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    });
  },
};
