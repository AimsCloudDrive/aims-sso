import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  type AccessRequestItem,
  type AppItem,
  type AvailableAppItem,
  type SsoUser,
} from "./api";

type Page = "login" | "register" | "account" | "forgot" | "password";

function resolvePage(): Page {
  const path = window.location.pathname.replace(/\/+$/, "");
  if (path === "/register") return "register";
  if (path === "/account/password") return "password";
  if (path === "/account") return "account";
  if (path === "/forgot-password") return "forgot";
  return "login";
}

function passwordIssue(password: string): string | null {
  const length = [...password].length;
  if (length < 8 || length > 64) return "密码长度需为 8-64 位";
  if (!/[A-Za-z]/.test(password)) return "密码需包含字母";
  if (!/\d/.test(password)) return "密码需包含数字";
  return null;
}

async function encryptPassword(plain: string, publicKeyBase64: string): Promise<string> {
  if (!window.crypto?.subtle) {
    throw new Error("当前环境不支持密码加密，请使用 HTTPS 访问门户");
  }
  const binary = atob(publicKeyBase64);
  const keyBytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    keyBytes[index] = binary.charCodeAt(index);
  }
  const key = await window.crypto.subtle.importKey(
    "spki",
    keyBytes,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  const encrypted = await window.crypto.subtle.encrypt(
    { name: "RSA-OAEP" },
    key,
    new TextEncoder().encode(plain),
  );
  const bytes = new Uint8Array(encrypted);
  let result = "";
  for (let index = 0; index < bytes.length; index += 1) {
    result += String.fromCharCode(bytes[index]);
  }
  return btoa(result);
}

function passwordStrength(password: string) {
  if (!password) return { level: 0, label: "至少 8 位，包含字母与数字" };
  let score = 0;
  if ([...password].length >= 8) score += 1;
  if (/[A-Za-z]/.test(password) && /\d/.test(password)) score += 1;
  if ([...password].length >= 12 || /[^A-Za-z0-9]/.test(password)) score += 1;
  if (score <= 1) return { level: 1, label: "强度较弱" };
  if (score === 2) return { level: 2, label: "强度中等" };
  return { level: 3, label: "强度较强" };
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

type IconProps = { size?: number };

function ChevronDownIcon({ size = 14 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="m6 9 6 6 6-6"
        stroke="currentColor"
        strokeWidth="1.9"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function LockIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <rect x="4.5" y="10.5" width="15" height="10" rx="3" stroke="currentColor" strokeWidth="1.7" />
      <path
        d="M8 10.5V7.8a4 4 0 0 1 8 0v2.7"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinecap="round"
      />
      <circle cx="12" cy="15.5" r="1.3" fill="currentColor" />
    </svg>
  );
}

function LogoutIcon({ size = 16 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M10 5H7a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h3M15 8l4 4-4 4M19 12H9"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function EyeIcon({ size = 17 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinejoin="round"
      />
      <circle cx="12" cy="12" r="3" stroke="currentColor" strokeWidth="1.7" />
    </svg>
  );
}

function EyeOffIcon({ size = 17 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M3 3l18 18M10.6 6.1A9.7 9.7 0 0 1 12 6c6 0 9.5 6 9.5 6a17 17 0 0 1-3.2 4M6.2 7.8A16.6 16.6 0 0 0 2.5 12s3.5 6 9.5 6c1.5 0 2.9-.4 4.1-1M9.9 9.9a3 3 0 0 0 4.2 4.2"
        stroke="currentColor"
        strokeWidth="1.7"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function CheckIcon({ size = 18 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="m5 12.5 4.5 4.5L19 7.5"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ArrowLeftIcon({ size = 15 }: IconProps) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M19 12H5m0 0 6-6m-6 6 6 6"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function PasswordInput({
  value,
  onChange,
  placeholder,
  autoComplete,
  visible,
  onToggle,
  minLength,
  maxLength,
  required,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  autoComplete: string;
  visible: boolean;
  onToggle: () => void;
  minLength?: number;
  maxLength?: number;
  required?: boolean;
}) {
  return (
    <span className="input-wrap">
      <input
        type={visible ? "text" : "password"}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        autoComplete={autoComplete}
        minLength={minLength}
        maxLength={maxLength}
        required={required}
      />
      <button
        type="button"
        className="input-toggle"
        onClick={onToggle}
        aria-label={visible ? "隐藏密码" : "显示密码"}
        tabIndex={-1}
      >
        {visible ? <EyeOffIcon /> : <EyeIcon />}
      </button>
    </span>
  );
}

function StrengthMeter({ password }: { password: string }) {
  const strength = passwordStrength(password);
  return (
    <div className="strength" data-level={strength.level}>
      <span className="strength-bars" aria-hidden="true">
        <i />
        <i />
        <i />
      </span>
      <span className="strength-label">{strength.label}</span>
    </div>
  );
}

function CodeInput({
  digits,
  onChange,
  disabled,
}: {
  digits: string[];
  onChange: (digits: string[]) => void;
  disabled?: boolean;
}) {
  const refs = useRef<Array<HTMLInputElement | null>>([]);

  useEffect(() => {
    refs.current[0]?.focus();
  }, []);

  function update(next: string[]) {
    onChange(next.slice(0, 6));
  }

  return (
    <div
      className="code-input"
      onPaste={(event) => {
        const text = event.clipboardData.getData("text").replace(/\D/g, "").slice(0, 6);
        if (!text) return;
        event.preventDefault();
        const next = Array.from({ length: 6 }, (_, index) => text[index] ?? "");
        update(next);
        refs.current[Math.min(text.length, 5)]?.focus();
      }}
    >
      {Array.from({ length: 6 }, (_, index) => (
        <input
          key={index}
          ref={(el) => {
            refs.current[index] = el;
          }}
          type="text"
          inputMode="numeric"
          autoComplete={index === 0 ? "one-time-code" : "off"}
          maxLength={1}
          value={digits[index] ?? ""}
          disabled={disabled}
          aria-label={`验证码第 ${index + 1} 位`}
          onChange={(event) => {
            const raw = event.target.value.replace(/\D/g, "");
            const next = [...digits];
            if (!raw) {
              next[index] = "";
              update(next);
              return;
            }
            if (raw.length > 1) {
              for (let offset = 0; offset < raw.length && index + offset < 6; offset += 1) {
                next[index + offset] = raw[offset];
              }
              update(next);
              refs.current[Math.min(index + raw.length, 5)]?.focus();
              return;
            }
            next[index] = raw;
            update(next);
            if (index < 5) refs.current[index + 1]?.focus();
          }}
          onKeyDown={(event) => {
            if (event.key === "Backspace" && !digits[index] && index > 0) {
              const next = [...digits];
              next[index - 1] = "";
              update(next);
              refs.current[index - 1]?.focus();
              event.preventDefault();
            } else if (event.key === "ArrowLeft" && index > 0) {
              refs.current[index - 1]?.focus();
            } else if (event.key === "ArrowRight" && index < 5) {
              refs.current[index + 1]?.focus();
            }
          }}
        />
      ))}
    </div>
  );
}

type PortalProps = {
  user: SsoUser;
  apps: AppItem[];
  busy: boolean;
  onLogout: () => void;
  onUserChange: (user: SsoUser) => void;
};

function Portal({ user, apps, busy, onLogout, onUserChange }: PortalProps) {
  const listRef = useRef<HTMLDivElement>(null);
  const dragRef = useRef<{ y: number; top: number } | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [bar, setBar] = useState({ visible: false, height: 0, offset: 0 });
  const [menuOpen, setMenuOpen] = useState(false);
  const [available, setAvailable] = useState<AvailableAppItem[]>([]);
  const [requests, setRequests] = useState<AccessRequestItem[]>([]);
  const [accessOpen, setAccessOpen] = useState(false);
  const [accessError, setAccessError] = useState("");
  const [accessNotice, setAccessNotice] = useState("");
  const [workingId, setWorkingId] = useState("");
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [verifyCode, setVerifyCode] = useState("");
  const [verifyError, setVerifyError] = useState("");
  const [verifyNotice, setVerifyNotice] = useState("");
  const [verifyBusy, setVerifyBusy] = useState(false);

  const loadAccess = useCallback(async () => {
    try {
      const [avail, reqs] = await Promise.all([api.availableApps(), api.myAccessRequests()]);
      setAvailable(avail);
      setRequests(reqs);
    } catch {
      // 申请信息加载失败不影响门户主流程
    }
  }, []);

  useEffect(() => {
    void loadAccess();
  }, [loadAccess]);

  async function requestAccess(appId: string) {
    setWorkingId(appId);
    setAccessError("");
    setAccessNotice("");
    try {
      await api.createAccessRequest(appId);
      setAccessNotice("申请已提交，等待审批。");
      await loadAccess();
    } catch (err) {
      setAccessError((err as Error).message);
    } finally {
      setWorkingId("");
    }
  }

  async function cancelRequest(id: string) {
    setWorkingId(id);
    setAccessError("");
    setAccessNotice("");
    try {
      await api.cancelAccessRequest(id);
      setAccessNotice("申请已撤回。");
      await loadAccess();
    } catch (err) {
      setAccessError((err as Error).message);
    } finally {
      setWorkingId("");
    }
  }

  async function resendVerify() {
    setVerifyBusy(true);
    setVerifyError("");
    setVerifyNotice("");
    try {
      await api.resendEmail();
      setVerifyNotice("验证码已发送，请查收邮箱。");
    } catch (err) {
      setVerifyError((err as Error).message);
    } finally {
      setVerifyBusy(false);
    }
  }

  async function submitVerify(event: FormEvent) {
    event.preventDefault();
    setVerifyBusy(true);
    setVerifyError("");
    setVerifyNotice("");
    try {
      await api.verifyEmail(verifyCode.trim());
      const payload = await api.me();
      onUserChange(payload.user);
      setVerifyOpen(false);
      setVerifyCode("");
    } catch (err) {
      setVerifyError((err as Error).message);
    } finally {
      setVerifyBusy(false);
    }
  }

  function openAccess() {
    setAccessError("");
    setAccessNotice("");
    setAccessOpen(true);
    void loadAccess();
  }

  function openVerify() {
    setVerifyError("");
    setVerifyNotice("");
    setVerifyOpen(true);
  }

  const statusText: Record<string, string> = {
    pending: "待处理",
    approved: "已通过",
    rejected: "已拒绝",
    cancelled: "已撤回",
  };

  useEffect(() => {
    if (!menuOpen) return;
    function handlePointerDown(event: PointerEvent) {
      if (!menuRef.current?.contains(event.target as Node)) setMenuOpen(false);
    }
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") setMenuOpen(false);
    }
    document.addEventListener("pointerdown", handlePointerDown);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      document.removeEventListener("pointerdown", handlePointerDown);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [menuOpen]);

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
          <div className="user-menu" ref={menuRef}>
            <button
              type="button"
              className={`user-trigger ${menuOpen ? "open" : ""}`}
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              onClick={() => setMenuOpen((value) => !value)}
            >
              <span className="avatar">{initial}</span>
              <span className="who">
                <strong>{displayName}</strong>
                <small>{user.email || user.username}</small>
              </span>
              <span className="chevron" aria-hidden="true">
                <ChevronDownIcon />
              </span>
            </button>
            {menuOpen && (
              <div className="user-dropdown glass" role="menu">
                <div className="dropdown-head">
                  <span className="avatar large">{initial}</span>
                  <span className="who">
                    <strong>{displayName}</strong>
                    <small>{user.email || user.username}</small>
                  </span>
                </div>
                <div className="dropdown-sep" />
                <a className="dropdown-item" role="menuitem" href="/account/password">
                  <LockIcon />
                  <span>
                    <strong>更新密码</strong>
                    <small>修改当前账号的登录密码</small>
                  </span>
                </a>
                <button
                  className="dropdown-item danger"
                  role="menuitem"
                  type="button"
                  onClick={onLogout}
                  disabled={busy}
                >
                  <LogoutIcon />
                  <span>
                    <strong>{busy ? "退出中…" : "退出登录"}</strong>
                    <small>结束当前登录会话</small>
                  </span>
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="stage">
        {user.email && !user.email_verified && (
          <div className="verify-banner glass">
            <span>邮箱尚未验证（{user.email}），验证后才能使用邮箱找回密码。</span>
            <button type="button" className="glass-btn" onClick={openVerify}>
              去验证
            </button>
          </div>
        )}
        <section className="apps">
          <header className="section-head">
            <h2>我的应用</h2>
            <span className="count glass">{String(apps.length).padStart(2, "0")}</span>
            <button type="button" className="access-trigger glass" onClick={openAccess}>
              申请应用
            </button>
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

      {accessOpen && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setAccessOpen(false);
          }}
        >
          <div className="modal glass" role="dialog" aria-modal="true" aria-label="申请应用访问">
            <div className="modal-head">
              <div>
                <h3>申请应用访问</h3>
                <p>提交后由门户管理应用审批，审批通过后自动出现在“我的应用”。</p>
              </div>
              <button
                type="button"
                className="modal-close"
                aria-label="关闭"
                onClick={() => setAccessOpen(false)}
              >
                ×
              </button>
            </div>
            {accessError && <div className="alert">{accessError}</div>}
            {accessNotice && <div className="note">{accessNotice}</div>}

            <div className="modal-section-title">可申请的应用</div>
            {available.length === 0 ? (
              <div className="empty compact">
                <span>暂无可申请的应用</span>
              </div>
            ) : (
              <div className="access-list">
                {available.map((app) => (
                  <div className="access-row" key={app.id}>
                    <div className="access-info">
                      <strong>{app.name}</strong>
                      <small>{hostOf(app.home_url)}</small>
                    </div>
                    {app.request_status === "pending" && app.request_id ? (
                      <div className="access-actions">
                        <span className="status-tag pending">待处理</span>
                        <button
                          type="button"
                          className="glass-btn"
                          disabled={workingId === app.request_id}
                          onClick={() => void cancelRequest(app.request_id as string)}
                        >
                          撤回
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        className="glass-btn primary"
                        disabled={workingId === app.id}
                        onClick={() => void requestAccess(app.id)}
                      >
                        {workingId === app.id ? "提交中…" : "申请访问"}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}

            <div className="modal-section-title">我的申请</div>
            {requests.length === 0 ? (
              <div className="empty compact">
                <span>暂无申请记录</span>
              </div>
            ) : (
              <div className="access-list">
                {requests.map((item) => (
                  <div className="access-row" key={item.id}>
                    <div className="access-info">
                      <strong>{item.app_name}</strong>
                      <small>
                        {new Date(item.created_at).toLocaleString()}
                        {item.review_note ? ` · 审批备注：${item.review_note}` : ""}
                      </small>
                    </div>
                    <span className={`status-tag ${item.status}`}>
                      {statusText[item.status] ?? item.status}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {verifyOpen && (
        <div
          className="modal-backdrop"
          role="presentation"
          onMouseDown={(event) => {
            if (event.target === event.currentTarget) setVerifyOpen(false);
          }}
        >
          <div className="modal glass narrow" role="dialog" aria-modal="true" aria-label="验证邮箱">
            <div className="modal-head">
              <div>
                <h3>验证邮箱</h3>
                <p>验证码将发送至 {user.email || "当前账号邮箱"}，10 分钟内有效。</p>
              </div>
              <button
                type="button"
                className="modal-close"
                aria-label="关闭"
                onClick={() => setVerifyOpen(false)}
              >
                ×
              </button>
            </div>
            {verifyError && <div className="alert">{verifyError}</div>}
            {verifyNotice && <div className="note">{verifyNotice}</div>}
            <form className="verify-form" onSubmit={(event) => void submitVerify(event)}>
              <input
                className="code-input"
                value={verifyCode}
                onChange={(event) => setVerifyCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="6 位验证码"
                maxLength={6}
              />
              <div className="verify-actions">
                <button
                  type="button"
                  className="glass-btn"
                  disabled={verifyBusy}
                  onClick={() => void resendVerify()}
                >
                  发送验证码
                </button>
                <button type="submit" className="glass-btn primary" disabled={verifyBusy || verifyCode.length !== 6}>
                  {verifyBusy ? "处理中…" : "验证邮箱"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

function ChangePasswordPage() {
  const [user, setUser] = useState<SsoUser | null>(null);
  const [checking, setChecking] = useState(true);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);

  useEffect(() => {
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
  }, []);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setError("");
    const issue = passwordIssue(newPassword);
    if (issue) {
      setError(issue);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("两次输入的新密码不一致");
      return;
    }
    if (newPassword === currentPassword) {
      setError("新密码不能与当前密码相同");
      return;
    }
    setBusy(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setDone(true);
    } catch (err) {
      const message = (err as Error).message;
      if (message === "未登录或会话已过期") {
        window.location.assign("/login");
        return;
      }
      setError(message);
    } finally {
      setBusy(false);
    }
  }

  if (checking) return <Boot />;
  if (!user) return null;

  const displayName = user.name || user.username || "AIMS 用户";
  const initial = displayName.slice(0, 1).toUpperCase();

  return (
    <div className="portal settings-page">
      <Wallpaper />

      <header className="topbar glass">
        <a className="brand" href="/account">
          <Mark />
          <span className="brand-text">
            <strong>AIMS</strong>
            <small>AIMS 统一门户</small>
          </span>
        </a>
        <span className="status-pill">
          <span className="dot" />
          账号安全
        </span>
        <div className="topbar-user">
          <span className="user">
            <span className="avatar">{initial}</span>
            <span className="who">
              <strong>{displayName}</strong>
              <small>{user.email || user.username}</small>
            </span>
          </span>
          <a className="glass-btn back-link" href="/account">
            <ArrowLeftIcon />
            返回门户
          </a>
        </div>
      </header>

      <main className="settings-stage">
        <section className="settings-card glass">
          {done ? (
            <div className="done-state">
              <span className="done-icon">
                <CheckIcon size={26} />
              </span>
              <h2>密码已更新</h2>
              <p>新密码已生效，其他设备上的登录会话已自动失效。</p>
              <a className="primary link" href="/account">
                返回门户
              </a>
            </div>
          ) : (
            <>
              <header className="settings-head">
                <span className="settings-icon">
                  <LockIcon size={22} />
                </span>
                <div>
                  <h2>更新登录密码</h2>
                  <p>修改后，其他设备上的登录会话将自动失效</p>
                </div>
              </header>

              {error && <div className="alert">{error}</div>}

              <form className="settings-form" onSubmit={handleSubmit}>
                <label>
                  当前密码
                  <PasswordInput
                    value={currentPassword}
                    onChange={setCurrentPassword}
                    placeholder="请输入当前密码"
                    autoComplete="current-password"
                    visible={showCurrent}
                    onToggle={() => setShowCurrent((value) => !value)}
                    maxLength={64}
                    required
                  />
                </label>
                <label>
                  新密码
                  <PasswordInput
                    value={newPassword}
                    onChange={setNewPassword}
                    placeholder="至少 8 位，包含字母与数字"
                    autoComplete="new-password"
                    visible={showNew}
                    onToggle={() => setShowNew((value) => !value)}
                    minLength={8}
                    maxLength={64}
                    required
                  />
                </label>
                <StrengthMeter password={newPassword} />
                <label>
                  确认新密码
                  <PasswordInput
                    value={confirmPassword}
                    onChange={setConfirmPassword}
                    placeholder="再次输入新密码"
                    autoComplete="new-password"
                    visible={showNew}
                    onToggle={() => setShowNew((value) => !value)}
                    minLength={8}
                    maxLength={64}
                    required
                  />
                </label>
                {confirmPassword && confirmPassword !== newPassword && (
                  <p className="field-hint error">两次输入的新密码不一致</p>
                )}
                <div className="settings-actions">
                  <a className="glass-btn cancel-link" href="/account">
                    取消
                  </a>
                  <button className="primary" type="submit" disabled={busy}>
                    {busy ? "更新中…" : "保存新密码"}
                  </button>
                </div>
              </form>
            </>
          )}
        </section>
        <p className="settings-foot">密码需为 8-64 位，且同时包含字母与数字</p>
      </main>
    </div>
  );
}

const FORGOT_STEPS = ["验证账号", "重置密码"];
const EMPTY_CODE = ["", "", "", "", "", ""];

function ForgotPasswordPage() {
  const [step, setStep] = useState<"verify" | "reset" | "done">("verify");
  const [account, setAccount] = useState("");
  const [email, setEmail] = useState("");
  const [codeDigits, setCodeDigits] = useState<string[]>(EMPTY_CODE);
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [countdown, setCountdown] = useState(0);

  useEffect(() => {
    if (countdown <= 0) return;
    const timer = window.setTimeout(() => setCountdown((value) => value - 1), 1000);
    return () => window.clearTimeout(timer);
  }, [countdown]);

  const code = codeDigits.join("");
  const activeIndex = step === "verify" ? 0 : 1;

  function restart() {
    setStep("verify");
    setCodeDigits(EMPTY_CODE);
    setPassword("");
    setConfirm("");
    setError("");
    setNotice("");
  }

  async function handleSendCode(event?: FormEvent) {
    event?.preventDefault();
    setError("");
    setNotice("");
    const targetAccount = account.trim();
    const targetEmail = email.trim();
    if (!targetAccount) {
      setError("请输入账号");
      return;
    }
    if (!targetEmail) {
      setError("请输入注册邮箱");
      return;
    }
    setBusy(true);
    try {
      await api.forgotPassword(targetAccount, targetEmail);
      setAccount(targetAccount);
      setEmail(targetEmail);
      setStep("reset");
      setCodeDigits(EMPTY_CODE);
      setCountdown(60);
      setNotice("验证码已发送，请注意查收（含垃圾邮件箱）。");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleReset(event: FormEvent) {
    event.preventDefault();
    setError("");
    setNotice("");
    if (code.length !== 6) {
      setError("请输入 6 位验证码");
      return;
    }
    const issue = passwordIssue(password);
    if (issue) {
      setError(issue);
      return;
    }
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    setBusy(true);
    try {
      const keyPayload = await api.passwordPublicKey();
      const encryptedPassword = await encryptPassword(password, keyPayload.public_key);
      await api.resetPassword(account, email, encryptedPassword, code);
      setPassword("");
      setConfirm("");
      setCodeDigits(EMPTY_CODE);
      setStep("done");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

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
          Account Recovery
        </span>
        <h1>
          找回 <span className="grad inline">登录密码</span>
        </h1>
        <p className="auth-sub">
          通过账号与注册邮箱验证身份，验证成功即可设置新的登录密码，重新访问 AIMS 系列应用。
        </p>
      </div>

      <div className="auth-panel">
        <div className="auth-card glass">
          {step === "done" ? (
            <div className="done-state">
              <span className="done-icon">
                <CheckIcon size={26} />
              </span>
              <h2>密码已更新</h2>
              <p>你的登录密码已重置成功，请使用新密码登录 AIMS 统一门户。</p>
              <a className="primary link" href="/login">
                去登录
              </a>
            </div>
          ) : (
            <>
              <div className="steps" aria-label="找回密码步骤">
                {FORGOT_STEPS.map((label, index) => (
                  <div
                    key={label}
                    className={`step ${index < activeIndex ? "done" : ""} ${
                      index === activeIndex ? "on" : ""
                    }`}
                  >
                    <span className="step-bar" />
                    <span className="step-name">{label}</span>
                  </div>
                ))}
              </div>

              {step === "verify" && (
                <>
                  <header className="auth-head">
                    <h2>验证账号与邮箱</h2>
                    <p>输入账号及其绑定的注册邮箱，我们会发送 6 位验证码</p>
                  </header>
                  {error && <div className="alert">{error}</div>}
                  <form onSubmit={handleSendCode}>
                    <label>
                      账号
                      <input
                        type="text"
                        value={account}
                        onChange={(event) => setAccount(event.target.value)}
                        placeholder="请输入账号"
                        autoComplete="username"
                        required
                      />
                    </label>
                    <label>
                      注册邮箱
                      <input
                        type="email"
                        value={email}
                        onChange={(event) => setEmail(event.target.value)}
                        placeholder="you@example.com"
                        autoComplete="email"
                        required
                      />
                    </label>
                    <button className="primary" type="submit" disabled={busy}>
                      {busy ? "发送中…" : "发送验证码"}
                    </button>
                  </form>
                </>
              )}

              {step === "reset" && (
                <>
                  <header className="auth-head">
                    <h2>验证验证码并设置新密码</h2>
                    <p>
                      验证码已发送至 <strong className="email-highlight">{email}</strong>
                      ，请为账号 <strong className="email-highlight">{account}</strong> 设置新密码
                    </p>
                  </header>
                  {notice && <div className="note">{notice}</div>}
                  {error && <div className="alert">{error}</div>}
                  <form onSubmit={handleReset}>
                    <CodeInput digits={codeDigits} onChange={setCodeDigits} disabled={busy} />
                    <div className="code-actions">
                      <button type="button" className="text-btn" onClick={restart} disabled={busy}>
                        更换账号/邮箱
                      </button>
                      <button
                        type="button"
                        className="text-btn"
                        onClick={() => handleSendCode()}
                        disabled={busy || countdown > 0}
                      >
                        {countdown > 0 ? `${countdown}s 后重新发送` : "重新发送验证码"}
                      </button>
                    </div>
                    <label>
                      新密码
                      <PasswordInput
                        value={password}
                        onChange={setPassword}
                        placeholder="至少 8 位，包含字母与数字"
                        autoComplete="new-password"
                        visible={showPassword}
                        onToggle={() => setShowPassword((value) => !value)}
                        minLength={8}
                        maxLength={64}
                        required
                      />
                    </label>
                    <StrengthMeter password={password} />
                    <label>
                      确认新密码
                      <PasswordInput
                        value={confirm}
                        onChange={setConfirm}
                        placeholder="再次输入新密码"
                        autoComplete="new-password"
                        visible={showPassword}
                        onToggle={() => setShowPassword((value) => !value)}
                        minLength={8}
                        maxLength={64}
                        required
                      />
                    </label>
                    {confirm && confirm !== password && (
                      <p className="field-hint error">两次输入的密码不一致</p>
                    )}
                    <button
                      className="primary"
                      type="submit"
                      disabled={busy || code.length !== 6}
                    >
                      {busy ? "更新中…" : "验证并更新密码"}
                    </button>
                  </form>
                </>
              )}

              <p className="switch">
                <span>{step === "verify" ? "想起密码了？" : "返回登录？"}</span>
                <a href="/login">返回登录</a>
              </p>
            </>
          )}
        </div>

        <p className="auth-foot">AIMS Unified Portal · {new Date().getFullYear()}</p>
      </div>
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

  if (page === "password") return <ChangePasswordPage />;
  if (page === "forgot") return <ForgotPasswordPage />;

  if (page === "account") {
    if (checking) return <Boot />;
    if (!user) return null;
    return (
      <Portal
        user={user}
        apps={apps}
        busy={busy}
        onLogout={handleLogout}
        onUserChange={setUser}
      />
    );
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
              <span className="label-line">
                密码
                {!isRegister && <a href="/forgot-password">忘记密码？</a>}
              </span>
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
