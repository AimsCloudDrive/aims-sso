# AIMS 接入应用开发规范

本文是接入 AIMS 统一门户的应用开发规范，与 `portal-management-design.md` 配套。参考实现：

- 服务端应用（confidential client + 审计 outbox）：`trae-cn-auto-checkin`
- 浏览器 SPA（public client + PKCE + refresh）：`aims-patrol`

## 1. 选择客户端类型

| 类型 | 适用场景 | 凭证 | PKCE |
|---|---|---|---|
| confidential | 有后端服务的应用（如签到） | `client_id + client_secret`，secret 只能保存在服务端 | 建议使用 S256 |
| public | 纯浏览器 SPA（如门户管理） | 仅 `client_id` | 必须使用 S256 |

禁止把 `client_secret` 或门户 `JWT_SECRET` 写入前端代码或下发给浏览器。

## 2. 登录流程

1. 前端生成 `state`、`code_verifier`，计算 `code_challenge = BASE64URL(SHA256(code_verifier))`。
2. 跳转 `GET {SSO}/oauth/authorize`，参数：`response_type=code`、`client_id`、`redirect_uri`、`state`、`code_challenge`、`code_challenge_method=S256`。
3. 门户校验登录态和应用授权。无权限时回调 `redirect_uri?error=access_denied&state=...`，接入方必须处理该错误并展示无权限提示。
4. 回调拿到 `code` 后调用 `POST {SSO}/oauth/token`：

```json
{
  "grant_type": "authorization_code",
  "code": "...",
  "redirect_uri": "https://app.example.com/auth/callback",
  "client_id": "your-client-id",
  "client_secret": "仅 confidential 客户端需要",
  "code_verifier": "..."
}
```

响应包含：

```json
{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "...",
  "user": {
    "sub": "门户用户 id",
    "username": "...",
    "email": "...",
    "name": "...",
    "email_verified": true
  }
}
```

## 3. 令牌保存与刷新

- 推荐只保存在内存，不写入 `localStorage` / `sessionStorage`；页面刷新后依靠门户会话 Cookie 静默重新授权。
- access token 默认 15 分钟有效；收到 401 时使用 refresh token 刷新：

```json
{
  "grant_type": "refresh_token",
  "refresh_token": "...",
  "client_id": "your-client-id",
  "client_secret": "仅 confidential 客户端需要"
}
```

- refresh token 每次刷新都会轮换；旧 refresh token 再次使用会触发重放检测并撤销整个令牌家族。
- 门户退出、强制下线、会话过期、用户禁用、应用停用或授权撤销后，刷新会失败，接入方应清空本地内存令牌并重新走授权流程。
- public 客户端调用 `/oauth/token` 需要门户配置了对应来源的 CORS；confidential 客户端由服务端调用，不涉及 CORS。

## 4. 实时校验用户与权限

### 4.1 每次业务请求校验（推荐）

```http
GET {SSO}/oauth/userinfo
Authorization: Bearer <access_token>
```

- 200：返回 `sub / username / email / name / email_verified`；
- 401：令牌/会话/用户/应用无效，前端应重新授权；
- 403：用户已禁用、应用停用或授权被撤销，展示无权限；
- 成功的普通校验不进入审计，避免查询类请求污染审计日志。

服务端应用（如签到）应使用此接口作为鉴权中间件，不要自行解析或签发门户令牌。

### 4.2 按 user_id 查询

```http
POST {SSO}/oauth/access/check
Content-Type: application/json

{
  "client_id": "...",
  "client_secret": "...",
  "user_id": "<sso sub>"
}
```

返回 `{ "allowed": true|false, "reason": "ok|no_grant|app_disabled|user_disabled|user_not_found" }`。仅 confidential 客户端可用，且只能查询自身应用权限。

### 4.3 令牌自省

```http
POST {SSO}/oauth/introspect
Content-Type: application/json

{
  "client_id": "...",
  "client_secret": "...",
  "token": "<access_token>"
}
```

返回 `active`、`can_access`、用户信息、`sid`、`exp`；无效令牌返回 HTTP 200 `{ "active": false }`。

## 5. 审计上报

所有非 GET 业务操作、认证事件、定时任务执行和敏感导出都应进入门户审计；普通查询 GET 不上报。应用后端在业务成功后写入本地 `audit_outbox`，由后台 worker 批量重试上报：

```http
POST {SSO}/api/audit/events
Content-Type: application/json

{
  "client_id": "...",
  "client_secret": "...",
  "events": [
    {
      "event_id": "uuid，用于幂等",
      "occurred_at": 1766200000000,
      "actor_type": "user",
      "actor_sub": "<sso sub>",
      "action": "task.create",
      "target_type": "task",
      "target_id": "task-uuid",
      "outcome": "success",
      "detail": { "task_id": "...", "name": "..." },
      "request_id": "uuid",
      "ip": "1.2.3.4",
      "user_agent": "..."
    }
  ]
}
```

约定：

- 仅 confidential 且启用的客户端可上报，`app_id` 由客户端凭证确定；
- 单次最多 100 条，`event_id` 在同一应用下唯一，重复上报幂等忽略；
- `detail` 禁止包含密码、token、Cookie、secret、device_id 等敏感信息；
- 定时任务使用 `actor_type = "system"`，`actor_sub` 填任务归属用户，`detail.trigger = "scheduler"`；
- 门户管理应用自身的操作由门户服务端直接写审计，不需要前端上报。

## 6. 安全清单

- [ ] 不在前端保存 `client_secret` 或门户 `JWT_SECRET`
- [ ] public 客户端强制 PKCE S256
- [ ] 处理 `error=access_denied`
- [ ] 401 自动刷新一次，失败后重新授权，防止无限循环
- [ ] 403 展示无权限页面，不自动重试
- [ ] 不将令牌写入 `localStorage` / `sessionStorage`
- [ ] 业务失败与权限拒绝事件记录 `outcome = "failure" | "denied"`
- [ ] 审计 detail 脱敏，禁止记录凭据原文
- [ ] 退出登录跳转门户 `/oauth/logout`，携带 `client_id` 与同源 `post_logout_redirect_uri`
