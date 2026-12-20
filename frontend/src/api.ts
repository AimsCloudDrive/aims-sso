export type SsoUser = {
  sub: string;
  username: string;
  email: string;
  name: string;
};

export type AppItem = {
  id: string;
  name: string;
  home_url: string;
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
  logout() {
    return request<{ ok: boolean }>("/auth/logout", { method: "POST" });
  },
  forgotPassword(email: string) {
    return request<{ ok: boolean }>("/auth/password/forgot", {
      method: "POST",
      body: JSON.stringify({ email }),
    });
  },
  verifyResetCode(email: string, code: string) {
    return request<{ token: string }>("/auth/password/verify", {
      method: "POST",
      body: JSON.stringify({ email, code }),
    });
  },
  resetPassword(email: string, token: string, password: string) {
    return request<{ ok: boolean }>("/auth/password/reset", {
      method: "POST",
      body: JSON.stringify({ email, token, password }),
    });
  },
  changePassword(currentPassword: string, newPassword: string) {
    return request<{ ok: boolean }>("/auth/password/change", {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    });
  },
};
