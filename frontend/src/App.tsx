import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { api, type AppItem, type SsoUser } from "./api";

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

function hostOf(url: string) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

const ICON_TONES = ["i-blue", "i-purple", "i-pink", "i-green", "i-orange", "i-teal"];

function Wallpaper() {
  return (
    <div className="wallpaper" aria-hidden="true">
      <span className="blob b1" />
      <span className="blob b2" />
      <span className="blob b3" />
      <span className="blob b4" />
      <span className="noise" />
    </div>
  );
}

function Mark() {
  return (
    <span className="mark" aria-hidden="true">
      A
    </span>
  );
}

function Boot() {
  return (
    <div className="boot">
      <Wallpaper />
      <span className="boot-pill glass mono">
        <span className="dot" />
        正在校验会话 / AUTHENTICATING
      </span>
    </div>
  );
}

type PortalProps = {
  user: SsoUser;
  apps: AppItem[];
  busy: boolean;
  onLogout: () => void;
};

function Portal({ user, apps, busy, onLogout }: PortalProps) {
  const listRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{ y: number; top: number } | null>(null);
  const [bar, setBar] = useState({ visible: false, height: 0, offset: 0 });

  // 列表内容超出可视高度时，计算浮层滚动条的尺寸与位置
  const syncBar = useCallback(() => {
    const el = listRef.current;
    if (!el) return;
    const { scrollTop, scrollHeight, clientHeight } = el;
    if (scrollHeight <= clientHeight + 1) {
      setBar((prev) => (prev.visible ? { visible: false, height: 0, offset: 0 } : prev));
      return;
    }
    const height = Math.max(32, (clientHeight / scrollHeight) * clientHeight);
    const offset = (scrollTop / (scrollHeight - clientHeight)) * (clientHeight - height);
    setBar({ visible: true, height, offset });
  }, []);

  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    syncBar();
    el.addEventListener("scroll", syncBar, { passive: true });
    const observer = new ResizeObserver(syncBar);
    observer.observe(el);
    if (el.firstElementChild) observer.observe(el.firstElementChild);
    return () => {
      el.removeEventListener("scroll", syncBar);
      observer.disconnect();
    };
  }, [syncBar, apps.length]);

  function handleThumbDown(event: React.PointerEvent<HTMLDivElement>) {
    const el = listRef.current;
    if (!el) return;
    dragRef.current = { y: event.clientY, top: el.scrollTop };
    event.currentTarget.setPointerCapture(event.pointerId);
  }

  function handleThumbMove(event: React.PointerEvent<HTMLDivElement>) {
    const el = listRef.current;
    const drag = dragRef.current;
    if (!el || !drag) return;
    const range = el.clientHeight - bar.height;
    if (range <= 0) return;
    el.scrollTop = drag.top + ((event.clientY - drag.y) / range) * (el.scrollHeight - el.clientHeight);
  }

  function handleThumbUp() {
    dragRef.current = null;
  }

  const displayName = user.name || user.username || "AIMS 用户";
  const initial = displayName.slice(0, 1).toUpperCase();

  return (
    <div className="portal">
      <Wallpaper />

      <header className="topbar glass">
        <a className="brand" href="/account">
          <Mark />
          <span className="brand-text">
            <strong>AIMS</strong>
            <small>AIMS 系列应用入口</small>
          </span>
        </a>
        <span className="status-pill">
          <span className="dot" />
          会话有效
        </span>
        <div className="topbar-user">
          <span className="user">
            <span className="avatar">{initial}</span>
            <span className="who">
              <strong>{displayName}</strong>
              <small>{user.email}</small>
            </span>
          </span>
          <button className="glass-btn" type="button" onClick={onLogout} disabled={busy}>
            {busy ? "退出中…" : "退出"}
          </button>
        </div>
      </header>

      <main className="stage">
        <section className="apps">
          <header className="section-head">
            <h2>我的应用</h2>
            <span className="count glass">{String(apps.length).padStart(2, "0")}</span>
            <span className="usage">点击卡片进入对应应用 →</span>
          </header>

          <div className="app-scroll-wrap">
            <div className="app-scroll" ref={listRef}>
              {apps.length === 0 ? (
                <div className="empty glass">
                  <span>暂无可访问的应用</span>
                  <span className="muted small">请联系管理员为此账户授权应用。</span>
                </div>
              ) : (
                <div className="app-grid">
                  {apps.map((app, index) => (
                    <button
                      key={app.id}
                      type="button"
                      className="app glass"
                      onClick={() => window.location.assign(app.home_url)}
                    >
                      <span className={`app-icon ${ICON_TONES[index % ICON_TONES.length]}`}>
                        {app.name.slice(0, 1).toUpperCase()}
                      </span>
                      <span className="app-name">{app.name}</span>
                      <span className="app-host">{hostOf(app.home_url)}</span>
                      <span className="app-go">↗</span>
                    </button>
                  ))}
                </div>
              )}
            </div>

            {bar.visible && (
              <div className="app-scrollbar" aria-hidden="true">
                <div
                  className="app-scrollbar-thumb"
                  style={{ height: bar.height, transform: `translateY(${bar.offset}px)` }}
                  onPointerDown={handleThumbDown}
                  onPointerMove={handleThumbMove}
                  onPointerUp={handleThumbUp}
                  onPointerCancel={handleThumbUp}
                />
              </div>
            )}
          </div>
        </section>

        <footer className="foot">
          <span>AIMS 统一门户 · 系列应用统一登录</span>
          <span>© {new Date().getFullYear()} AIMS</span>
        </footer>
      </main>
    </div>
  );
}

export default function App() {
  const [page] = useState<Page>(resolvePage);
  const [returnTo] = useState(() =>
    safeReturnTo(new URLSearchParams(window.location.search).get("return_to")),
  );

  const [mode, setMode] = useState<"login" | "register">(
    page === "register" ? "register" : "login",
  );
  const [account, setAccount] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const [user, setUser] = useState<SsoUser | null>(null);
  const [apps, setApps] = useState<AppItem[]>([]);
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
    api
      .apps()
      .then((items) => {
        if (!cancelled) setApps(items);
      })
      .catch(() => {
        // 应用列表加载失败不影响账户信息展示
      });
    return () => {
      cancelled = true;
    };
  }, [page]);

  function switchMode(next: "login" | "register") {
    setMode(next);
    setError("");
    // 登录与注册的密码规则不同，切换时清空已输入的密码
    setPassword("");
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const payload =
        mode === "login"
          ? await api.login(account.trim(), password)
          : await api.register(username.trim(), email.trim(), password, name.trim());
      setUser(payload.user);
      window.location.assign(returnTo);
    } catch (err) {
      const message = (err as Error).message;
      setError(message === "未登录或会话已过期" ? "账号或密码错误" : message);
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
    if (checking) return <Boot />;
    if (!user) return null;
    return <Portal user={user} apps={apps} busy={busy} onLogout={handleLogout} />;
  }

  const isRegister = mode === "register";

  return (
    <div className="auth">
      <Wallpaper />

      <div className="auth-inner">
        <a className="brand" href="/login">
          <Mark />
          <span className="brand-text">
            <strong>AIMS</strong>
            <small>AIMS 系列应用统一登录</small>
          </span>
        </a>

        <span className="badge glass">
          <span className="dot" />
          AIMS Unified Portal
        </span>
        <h1>
          登录 <span className="grad inline">AIMS 统一门户</span>
        </h1>
        <p className="auth-sub">
          使用 AIMS 账号登录，即可访问控制台、数据洞察、工单、知识库等系列应用，无需重复输入密码。
        </p>
      </div>

      <div className="auth-panel">
        <div className="auth-card glass">
          <div className="segmented" data-mode={mode} role="tablist" aria-label="登录或注册">
            <span className="thumb" />
            <button
              type="button"
              role="tab"
              aria-selected={!isRegister}
              className={isRegister ? "" : "on"}
              onClick={() => {
                switchMode("login");
              }}
            >
              登录
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={isRegister}
              className={isRegister ? "on" : ""}
              onClick={() => {
                switchMode("register");
              }}
            >
              注册
            </button>
          </div>

          <header className="auth-head">
            <h2>{isRegister ? "创建统一账户" : "欢迎回来"}</h2>
            <p>
              {isRegister ? "注册后即可访问所有已授权应用" : "使用账号或邮箱登录统一门户"}
            </p>
          </header>

          {returnTo !== "/account" && (
            <div className="note">登录后将自动返回发起登录的应用</div>
          )}
          {error && <div className="alert">{error}</div>}

          <form onSubmit={handleSubmit}>
            {isRegister ? (
              <>
                <label>
                  账号
                  <input
                    type="text"
                    value={username}
                    onChange={(event) => setUsername(event.target.value)}
                    placeholder="3-32 位，字母 / 数字 / 下划线 / 中文"
                    autoComplete="username"
                    minLength={3}
                    maxLength={32}
                    required
                  />
                </label>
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
                  昵称（可选）
                  <input
                    type="text"
                    value={name}
                    onChange={(event) => setName(event.target.value)}
                    placeholder="怎么称呼你"
                    maxLength={32}
                  />
                </label>
              </>
            ) : (
              <label>
                邮箱 / 账号
                <input
                  type="text"
                  value={account}
                  onChange={(event) => setAccount(event.target.value)}
                  placeholder="邮箱或账号"
                  autoComplete="username"
                  required
                />
              </label>
            )}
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
            <button className="primary" type="submit" disabled={busy}>
              {busy ? "处理中…" : isRegister ? "创建账号" : "登录"}
            </button>
          </form>

          <p className="switch">
            <span>{isRegister ? "已有账号？" : "还没有账号？"}</span>
            <button
              type="button"
              onClick={() => {
                switchMode(isRegister ? "login" : "register");
              }}
            >
              {isRegister ? "返回登录" : "立即注册"}
            </button>
          </p>
        </div>

        <p className="auth-foot">AIMS Unified Portal · {new Date().getFullYear()}</p>
      </div>
    </div>
  );
}
