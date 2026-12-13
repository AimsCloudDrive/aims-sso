import { FormEvent, useEffect, useState } from "react";
import { api, type SsoUser } from "./api";

type Page = "login" | "register" | "account";

function resolvePage(): Page {
  const path = window.location.pathname.replace(/\/+$/, "");
  if (path === "/register") return "register";
  if (path === "/account") return "account";
  return "login";
}

function safeReturnTo(raw: string | null): string {
  if (!raw) return "/account";
  if (raw.startsWith("/") && !raw.startsWith("//")) return raw;
  try {
    const url = new URL(raw);
    if (url.origin === window.location.origin) return raw;
  } catch {
    // 非法地址直接忽略
  }
  return "/account";
}

export default function App() {
  const [page] = useState<Page>(resolvePage);
  const [returnTo] = useState(() =>
    safeReturnTo(new URLSearchParams(window.location.search).get("return_to")),
  );

  const [mode, setMode] = useState<"login" | "register">(
    page === "register" ? "register" : "login",
  );
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const [user, setUser] = useState<SsoUser | null>(null);
  const [checking, setChecking] = useState(page === "account");

  useEffect(() => {
    if (page !== "account") return;
    let cancelled = false;
    api
      .me()
      .then((payload) => {
        if (!cancelled) setUser(payload.user);
      })
      .catch(() => {
        if (!cancelled) window.location.assign("/login");
      })
      .finally(() => {
        if (!cancelled) setChecking(false);
      });
    return () => {
      cancelled = true;
    };
  }, [page]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const payload =
        mode === "login"
          ? await api.login(email.trim(), password)
          : await api.register(email.trim(), password, name.trim());
      setUser(payload.user);
      window.location.assign(returnTo);
    } catch (err) {
      const message = (err as Error).message;
      setError(message === "未登录或会话已过期" ? "邮箱或密码错误" : message);
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    setBusy(true);
    try {
      await api.logout();
    } catch {
      // 即使请求失败也回到登录页
    }
    window.location.assign("/login");
  }

  if (page === "account") {
    if (checking) {
      return <div className="center muted">正在加载账户信息…</div>;
    }
    if (!user) {
      return null;
    }
    return (
      <div className="center">
        <div className="card">
          <div className="brand">
            <span className="mark">A</span>
            <div>
              <h1>AIMS 统一账户</h1>
              <p className="muted small">已登录，可访问所有接入应用</p>
            </div>
          </div>
          <dl className="profile">
            <div>
              <dt>昵称</dt>
              <dd>{user.name || "-"}</dd>
            </div>
            <div>
              <dt>邮箱</dt>
              <dd>{user.email}</dd>
            </div>
          </dl>
          <button className="danger" type="button" onClick={handleLogout} disabled={busy}>
            {busy ? "正在退出…" : "退出登录"}
          </button>
        </div>
      </div>
    );
  }

  const isRegister = mode === "register";
  return (
    <div className="center">
      <div className="card">
        <div className="brand">
          <span className="mark">A</span>
          <div>
            <h1>统一登录</h1>
            <p className="muted small">一个账号，访问所有 AIMS 应用</p>
          </div>
        </div>

        {returnTo !== "/account" && (
          <div className="hint">登录后将自动返回发起登录的应用</div>
        )}
        {error && <div className="alert">{error}</div>}

        <form onSubmit={handleSubmit}>
          {isRegister && (
            <label>
              昵称（可选）
              <input
                type="text"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="怎么称呼你"
                maxLength={32}
              />
            </label>
          )}
          <label>
            邮箱
            <input
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="you@example.com"
              autoComplete="email"
              required
            />
          </label>
          <label>
            密码
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder={isRegister ? "至少 8 位，包含字母与数字" : "请输入密码"}
              autoComplete={isRegister ? "new-password" : "current-password"}
              minLength={8}
              maxLength={64}
              required
            />
          </label>
          <button type="submit" disabled={busy}>
            {busy ? "处理中…" : isRegister ? "创建账号" : "登录"}
          </button>
        </form>

        <button
          type="button"
          className="link"
          onClick={() => {
            setMode(isRegister ? "login" : "register");
            setError("");
          }}
        >
          {isRegister ? "已有账号？返回登录" : "还没有账号？立即注册"}
        </button>
      </div>
      <p className="footnote muted small">AIMS SSO · 单点登录门户</p>
    </div>
  );
}
