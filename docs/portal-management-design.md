# AIMS 门户管理应用与统一审计设计方案（v3）

- 日期：2026-12-20
- 状态：待评审
- 涉及项目：
  - `aims-sso`（统一登录门户，公网入口 `https://aims.nevermonarch.cn`）
  - `aims-patrol`（新建，门户管理应用，独立域名 `https://patrol.aims.nevermonarch.cn`）
  - `trae-cn-auto-checkin`（Trae 签到应用，去掉自身会话并接入统一审计）

## 0. 相对上一版的修订

1. **取消管理员角色**：`users` 不再设计 `role` 字段，系统不做角色区分。门户管理能力完全由“门户管理应用”的访问授权决定，而该应用只授权给 `admin` 用户。
2. **管理端独立域名、不同源**：门户管理页面不再放在 `aims-sso` 的 `/admin`，而是作为独立 SPA 应用 `aims-patrol` 部署到 `patrol` 前缀域名，通过 OAuth 2.0 授权码 + PKCE 登录门户。
3. **新增刷新令牌**：OAuth 支持 `refresh_token` 授权类型，访问令牌短时效（默认 15 分钟），刷新令牌轮换 + 重放检测，并与门户会话绑定。
4. **审计范围明确**：普通查询 GET 不进入审计；认证事件、非 GET 业务操作、定时任务执行、敏感导出进入审计。
5. **推荐增强项全部纳入**：统一审计、审计 outbox 与幂等、审计查询导出与保留期、系统应用保护、限速、二次验证（step-up）、注册开关、批量授权、访问申请审批、会话管理、审计健康概览、邮箱验证、应用接入规范/SDK、token introspection 等。
6. **trae-checkin 改造**：移除应用自己的 JWT 会话和浏览器持久化 token，全部业务操作通过门户 access token 鉴权，业务行为通过审计上报接口写入门户审计系统。

## 1. 目标与非目标

### 1.1 目标

- 提供一个独立部署的门户管理应用 `aims-patrol`，仅 `admin` 用户可见、可登录、可调用其 API。
- 所有应用访问权限由“应用默认开放标记 + 用户级授权”决定，支持用户单独设置和批量操作。
- `admin` 用户由数据库直接创建：无邮箱、随机密码；提供命令行工具重置其密码和全部应用授权（含门户管理应用）。
- 接入应用能够判断某个用户当前是否有权访问自己，并能感知授权撤销、用户禁用、应用停用。
- 门户成为统一审计中心：SSO 自身事件、门户管理操作、`trae-checkin` 业务行为全部可查。
- `trae-checkin` 不再维护自己的登录会话；刷新令牌可用，但不在浏览器持久化。

### 1.2 非目标 / 明确不做

- 不引入 `role` 字段、RBAC、管理员/普通用户角色区分。
- 不引入超级管理员、审计只读角色等角色体系。
- 不把门户管理页面放在 `aims.nevermonarch.cn` 同源路径下。
- 不把普通查询 GET（列表、详情、`/api/auth/me`、成功校验的 `userinfo` 等）记入审计。
- 不把 `JWT_SECRET` 下发给任何接入应用。

## 2. 总体架构

```text
                     ┌────────────────────────────────────────────┐
                     │  浏览器                                     │
                     │                                            │
                     │  aims.nevermonarch.cn  门户 SPA             │
                     │  patrol.aims.nevermonarch.cn 门户管理 SPA   │
                     │  <checkin 域名> Trae 签到 SPA               │
                     └───────┬───────────────┬───────────────┬────┘
                             │ Cookie 会话    │ Bearer 令牌    │ Bearer 令牌(内存)
                             ▼               ▼               ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ aims-sso-server (Rust + Axum + MongoDB)                                 │
│                                                                         │
│  /api/auth/*        门户登录、注册、密码、邮箱验证                        │
│  /api/apps*         用户应用列表、申请访问                                │
│  /oauth/*           authorize / token / userinfo / logout               │
│                     access/check / introspect                           │
│  /api/patrol/*      门户管理应用 API（仅 Bearer + aims-patrol 授权）      │
│  /api/audit/events  应用审计上报入口（客户端凭证）                        │
│  /api/health        健康检查                                             │
└───────────────┬──────────────────────────────┬──────────────────────────┘
                │                              │
                ▼                              ▼
         MongoDB (aims_sso)            SMTP / 邮件
                ▲
                │ 直接操作数据库
        aims-sso-server admin ...（CLI 子命令）

trae-checkin 后端 ──(client_secret + code / refresh)──▶ aims-sso /oauth/token
                  ──(Bearer access token)──────────────▶ aims-sso /oauth/userinfo
                  ──(client_secret + 批量事件)──────────▶ aims-sso /api/audit/events
                  ──(本地 outbox 重试)──────────────────▶ 审计可靠投递
```

关键部署关系：

- 门户 SPA 与 `aims-sso-server` 同源（`aims.nevermonarch.cn`），继续使用 `sso_session` Cookie。
- 门户管理 SPA 部署在独立域名（`patrol.aims.nevermonarch.cn`），与门户不同源，不使用门户 Cookie，改用 OAuth Bearer 令牌访问 `/api/patrol/*`。
- `trae-checkin` 后端使用 confidential client 凭证；浏览器只持有短时效 access token 和内存中的 refresh token。

## 3. 身份与权限模型

### 3.1 没有角色，只有用户和应用授权

- `users` 不存在 `role` 字段。
- 门户管理能力 = 拥有 `aims-patrol` 应用的访问授权。
- `aims-patrol` 的授权只直接写入 `admin` 用户，默认不开放，不通过注册自动授予，也不允许在门户管理界面授予其他用户。
- 后端所有 `/api/patrol/*` 接口只校验：
  1. Bearer access token 有效且 `aud == "aims-patrol"`；
  2. `sid` 对应的门户会话存在且未过期；
  3. 用户存在且未禁用；
  4. `aims-patrol` 应用已启用；
  5. `app_grants` 存在 `(user_id, "aims-patrol")`。
- 因为第 5 条只有 `admin` 用户满足，所以实际效果是“只有 admin 用户能进入门户管理应用”。

### 3.2 `admin` 用户

- 固定用户名：`admin`；系统保留，注册接口拒绝该用户名。
- 无邮箱：数据库文档不写入 `email` 字段，`email` 类型为可选字符串；邮箱唯一索引改为 partial unique index（仅 `email` 为字符串时生效）。
- 密码：由 CLI 生成强随机密码，只输出一次。
- 初始不存在，由 `aims-sso-server admin init` 创建；也可用 `admin reset-all` 创建或重置。
- 保护规则：
  - 门户管理界面不能禁用、删除、修改 `admin` 用户；
  - `admin` 不能通过界面发送密码重置邮件（无邮箱）；
  - `admin` 的应用授权在界面上只读，由 CLI 维护；
  - 不变量：`admin` 始终拥有全部应用授权，包括 `aims-patrol`；新建应用时自动授予 `admin`。
- `admin` 登录使用用户名 `admin` + 密码；门户前端对 `email` 缺失做兼容显示。

### 3.3 门户管理应用（系统应用）

- `client_id`：`aims-patrol`
- 名称：`门户管理`
- 类型：public client（浏览器 SPA，无 `client_secret`，强制 PKCE S256）
- 地址：
  - `home_url = PATROL_BASE_URL`
  - `redirect_uris = ["{PATROL_BASE_URL}/auth/callback"]`
- 属性：
  - `enabled = true`
  - `default_accessible = false`
  - `is_system = true`
- 保护规则：
  - 不允许通过 `/api/patrol/*` 删除、停用、修改 `client_id`、修改 `is_system`；
  - 不允许授予 `admin` 以外的用户（用户授权接口过滤系统应用，传入则拒绝）；
  - 只能由迁移/CLI 确保其存在与恢复；
  - 不出现在普通用户的可用应用目录与访问申请中。

### 3.4 应用访问权

- 每个应用有 `default_accessible: bool`。
- 新用户注册时，自动为所有 `enabled = true && default_accessible = true` 的应用写入 `app_grants`（`source = "default"`）。
- 修改 `default_accessible` 只影响之后注册的新用户，不回溯修改已有用户的授权。
- 用户级授权由门户管理界面按用户编辑，整体替换该用户的非系统应用授权集合。
- 有效访问判定 `can_access(user, app)`：

```text
user 存在
&& user.disabled == false
&& app.enabled == true
&& app_grants 存在 (user_id, app_id)
```

- `admin` 用户同样遵循该判定，但通过 CLI 与新建应用自动授权保证其始终拥有全部应用。
- 没有角色绕过逻辑。

### 3.5 访问申请

- 用户可在门户查看“未授权但已启用”的非系统应用，并提交访问申请。
- 门户管理应用提供待处理申请列表，可批准或拒绝。
- 批准后自动写入 `app_grants`（`source = "request"`）并记录审计。
- 同一用户对同一应用同时只能有一个 `pending` 申请。

## 4. 数据模型

### 4.1 `users`

```text
_id: string                  // uuid
username: string             // 唯一；保留 admin
email?: string               // 可选；admin 无此字段；partial unique index
name: string
password_hash: string
disabled: boolean            // 默认 false
email_verified: boolean      // 默认 false；存量用户迁移为 true；admin 无邮箱
created_at: int64            // 毫秒
updated_at: int64
last_login_at?: int64
```

说明：

- 不再有 `role` 字段。
- 旧 `email` 唯一索引需迁移为 partial unique index：
  `{ email: 1 }`，`partialFilterExpression: { email: { $type: "string" } }`。
- `username` 唯一索引保留。

### 4.2 `clients`

```text
_id: string                  // client_id
name: string
client_type: "confidential" | "public"   // 默认 confidential
secret_hash?: string         // 仅 confidential 有
redirect_uris: [string]
home_url?: string
enabled: boolean             // 默认 true
default_accessible: boolean  // 默认 false（新建表单默认不勾选）
is_system: boolean           // 默认 false；aims-patrol 为 true
created_at: int64
updated_at: int64
```

### 4.3 `app_grants`

```text
_id: string                  // uuid
user_id: string
app_id: string
source: "default" | "admin" | "request" | "cli" | "system"
created_by?: string          // 操作者 user_id；系统/CLI 可空
created_at: int64
```

索引：

- `{ user_id: 1, app_id: 1 }` 唯一
- `{ app_id: 1 }`

### 4.4 `sessions`

在现有字段基础上扩展：

```text
_id: string                  // sha256(session token)
user_id: string
created_at: int64
expires_at: int64
last_seen_at: int64          // 访问时更新（节流写入）
ip?: string
user_agent?: string
```

索引：

- `{ expires_at: 1 }`
- `{ user_id: 1 }`

### 4.5 `refresh_tokens`

```text
_id: string                  // sha256(refresh_token)
family_id: string            // 轮换家族 id
session_id: string           // 绑定的门户会话 _id
user_id: string
client_id: string
created_at: int64
expires_at: int64
used_at?: int64              // 已轮换时间
revoked: boolean             // 默认 false
revoked_reason?: string
```

索引：

- `{ session_id: 1 }`
- `{ user_id: 1 }`
- `{ family_id: 1 }`
- `{ expires_at: 1 }`

### 4.6 `oauth_codes`

沿用现有结构，增加 `session_id` 字段，用于把授权码与门户会话绑定。

### 4.7 `access_requests`

```text
_id: string
user_id: string
app_id: string
status: "pending" | "approved" | "rejected" | "cancelled"
reason?: string              // 用户申请说明
review_note?: string         // 审批备注
created_at: int64
reviewed_at?: int64
reviewed_by?: string         // 审批操作的 user_id（即 admin）
```

索引：

- `{ user_id: 1, app_id: 1, status: 1 }`
- `{ status: 1, created_at: -1 }`

### 4.8 `audit_logs`

```text
_id: string
event_id: string             // 幂等键；应用事件由应用生成，门户事件由服务端生成
app_id: string               // "sso" | "aims-patrol" | "trae-checkin" | 其他 client_id
actor_type: "user" | "system" | "client" | "cli"
actor_id?: string            // 用户 sub；系统任务可填归属用户
actor_username?: string
action: string               // 例如 user.disable / task.create / oauth.authorize.denied
target_type?: string
target_id?: string
outcome: "success" | "failure" | "denied"
detail?: object              // 脱敏后的补充信息，限制大小
request_id?: string
ip?: string
user_agent?: string
occurred_at: int64           // 事件发生时间（毫秒）
received_at: int64           // 门户接收时间（毫秒）
```

索引：

- `{ app_id: 1, event_id: 1 }` 唯一
- `{ occurred_at: -1 }`（同时作为 TTL 索引，保留天数由配置决定）
- `{ app_id: 1, occurred_at: -1 }`
- `{ actor_id: 1, occurred_at: -1 }`
- `{ action: 1, occurred_at: -1 }`

### 4.9 `email_verifications`

```text
_id: string                  // 规范化邮箱
user_id: string
code_hash: string
expires_at: int64
attempts: int32
last_sent_at: int64
```

### 4.10 `settings`

```text
_id: "portal"
registration_enabled: boolean   // 默认 true，保持现状；可在门户管理应用关闭
updated_at: int64
updated_by?: string
```

### 4.11 `migrations`

```text
_id: string                  // 迁移版本号，例如 2026-12-app-access-v1
applied_at: int64
```

### 4.12 `trae-checkin` 新增 `audit_outbox`

```text
_id: string                  // event_id
payload: object              // 完整事件体
status: "pending" | "sent"
attempts: int32
next_retry_at: int64
last_error?: string
created_at: int64
sent_at?: int64
```

索引：

- `{ status: 1, next_retry_at: 1 }`
- `{ sent_at: 1 }`（可选 TTL 清理已发送记录）

## 5. 存量迁移与初始化

### 5.1 迁移步骤（启动时执行，`migrations` 记录版本）

1. 索引调整：
   - 删除旧的 `users.email` 唯一索引，创建 partial unique index；
   - 创建 `app_grants` 唯一索引；
   - 创建 `refresh_tokens`、`audit_logs`、`access_requests`、`email_verifications` 相关索引；
   - 补充 `sessions.user_id`、`oauth_codes.session_id` 索引。
2. `users`：
   - 缺失 `disabled` 设为 `false`；
   - 缺失 `email_verified` 的存量用户设为 `true`；
   - 缺失 `updated_at` 设为 `created_at`。
3. `clients`：
   - 存量应用设置 `enabled = true`、`default_accessible = true`、`client_type = "confidential"`、`is_system = false`；
   - 确保 `aims-patrol` 系统应用存在（由 `PATROL_BASE_URL` 生成 `home_url` 与 `redirect_uris`，public、default_accessible=false、is_system=true）。
4. `app_grants`：
   - 为所有存量用户补齐全部存量应用的授权（保持当前“登录后可见全部应用”的行为）。
5. `seed_client` 行为修正：
   - 环境变量中的 `SEED_CLIENT_*` 只在应用不存在时创建，不再每次启动覆盖 `secret_hash`、`redirect_uris`、`home_url`；
   - 避免重启覆盖门户管理应用里对应用和密钥的修改。

### 5.2 `admin` 用户初始化

- 不在迁移里自动生成 `admin` 密码；必须由运维执行：

```bash
aims-sso-server admin init
```

- 生成随机密码并输出一次，创建 `admin` 用户、确保 `aims-patrol` 存在且启用、授予 `admin` 全部应用授权（含 `aims-patrol`）。

## 6. OAuth 与令牌设计

### 6.1 客户端类型

| 类型 | 示例 | 凭证 | PKCE | 使用场景 |
|---|---|---|---|---|
| confidential | `trae-checkin`、其他服务端应用 | `client_id + client_secret`（仅服务端保存） | 支持，签到继续使用 S256 | 有后端的应用 |
| public | `aims-patrol` | 无 secret，仅 `client_id` | 强制 S256 | 纯浏览器 SPA |

### 6.2 授权码流程

1. 前端生成 `state`、`code_verifier`、`code_challenge`（S256）。
2. 跳转 `GET /oauth/authorize?response_type=code&client_id=...&redirect_uri=...&state=...&code_challenge=...&code_challenge_method=S256`。
3. 门户校验客户端存在且启用、回调地址已注册、PKCE 参数合法。
4. 未登录时跳转门户登录页，登录后回到 `/oauth/authorize`。
5. 校验 `can_access(user, client)`：
   - 通过：生成授权码，记录 `client_id / user_id / redirect_uri / code_challenge / session_id / expires_at`，回调 `redirect_uri?code=...&state=...`。
   - 不通过：回调 `redirect_uri?error=access_denied&state=...`。
6. 客户端调用 `POST /oauth/token`：
   - `grant_type=authorization_code`；
   - confidential 客户端必须提供正确 `client_secret`；
   - public 客户端不提供 secret，但必须提供正确 `code_verifier`（授权码必须带 `code_challenge`）；
   - 校验授权码、PKCE、客户端、回调地址、用户未禁用、客户端启用、当前仍有应用授权；
   - 授权码一次性消费；失败时同样作废；
   - 返回 `access_token`、`token_type`、`expires_in`、`refresh_token`、`user`。

### 6.3 access token

- 继续使用 JWT HS256（服务端密钥，不下发给接入方）。
- Claims：

```text
iss: "aims-sso"
aud: <client_id>
sub: <user_id>
username, email, name
iat, exp
jti
sid: <门户会话 _id，即 sha256(session token)>
```

- 有效期：默认 15 分钟，由 `ACCESS_TOKEN_TTL_MINUTES` 配置。
- 实时校验（`/oauth/userinfo`、`/oauth/introspect`、`/api/patrol/*`）除验签外，还需检查：
  1. `sid` 对应的 `sessions` 文档存在且未过期；
  2. 用户存在且未禁用；
  3. `aud` 对应客户端存在且启用；
  4. 存在 `app_grants (sub, aud)`。
- 这样门户会话销毁、用户禁用、应用停用、授权撤销都会立即让 access token 在校验接口失效，而不用等 15 分钟过期。

### 6.4 refresh token

- 有效期：默认 7 天，但不超过绑定会话的 `expires_at`。
- 存储：数据库只存 `sha256(refresh_token)`，不存明文。
- 轮换：每次刷新签发新的 refresh token，旧的标记 `used_at` 并失效。
- 重放检测：若已轮换的旧 token 再次出现，撤销整个 `family_id` 的所有 refresh token，写审计 `oauth.token.refresh_reuse`，返回 `invalid_grant`。
- 刷新时校验：
  1. refresh token 存在、未过期、未撤销、未使用；
  2. 绑定会话存在且未过期；
  3. 客户端存在且启用（confidential 需 secret，public 仅 client_id）；
  4. 用户存在且未禁用；
  5. 当前仍存在应用授权；
  6. 不满足则撤销该 token / family 并返回错误。
- 刷新成功返回新的 `access_token`、`expires_in`、`refresh_token`、`user`；`sid` 保持不变。
- 门户会话销毁、密码重置、强制下线、用户禁用/删除时，删除对应会话的 refresh token；`/api/auth/logout`、`/oauth/logout` 删除该用户全部 refresh token。

### 6.5 OAuth 接口清单

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/oauth/authorize` | 授权码入口；无权限返回 `error=access_denied` |
| POST | `/oauth/token` | 支持 `authorization_code`、`refresh_token`；对 patrol 来源开放 CORS |
| GET | `/oauth/userinfo` | Bearer access token 换用户信息；实时校验会话/用户/授权 |
| GET | `/oauth/logout` | 销毁门户会话、撤销 refresh token、按注册信息回跳 |
| POST | `/oauth/access/check` | 客户端凭证 + `user_id`，查询该用户当前能否访问该客户端 |
| POST | `/oauth/introspect` | 客户端凭证 + `token`，返回令牌是否有效、用户、会话、当前应用授权状态 |
| POST | `/api/audit/events` | 接入应用批量上报审计事件（客户端凭证） |

### 6.6 应用查询“用户能否访问自己”

#### 方式 A：`/oauth/userinfo`（`trae-checkin` 每次请求使用）

```http
GET /oauth/userinfo
Authorization: Bearer <access_token>
```

- 成功：返回 `sub / username / email / name`。
- 会话失效、用户禁用、应用停用、授权撤销：返回 401/403，并写审计 `oauth.userinfo.denied`。
- 成功校验不写审计（属于普通校验 GET）。

#### 方式 B：`POST /oauth/access/check`（服务端按 `user_id` 查询）

请求：

```json
{
  "client_id": "trae-checkin",
  "client_secret": "...",
  "user_id": "<sso sub>"
}
```

响应：

```json
{
  "allowed": true,
  "reason": "ok"
}
```

`reason`：`ok` / `no_grant` / `app_disabled` / `user_disabled` / `user_not_found`。

规则：

- 客户端凭证错误返回 401；
- 只能查询凭证所属客户端自身，不能查询其他应用；
- 响应 `Cache-Control: no-store`；
- 被拒绝时写审计 `oauth.access_check.denied`。

#### 方式 C：`POST /oauth/introspect`（令牌自省）

请求：

```json
{
  "client_id": "trae-checkin",
  "client_secret": "...",
  "token": "<access_token>"
}
```

响应（有效）：

```json
{
  "active": true,
  "sub": "...",
  "username": "...",
  "email": "...",
  "name": "...",
  "client_id": "trae-checkin",
  "sid": "...",
  "exp": 1760000000,
  "can_access": true
}
```

- `active`：令牌签名、过期、会话、用户状态有效；
- `can_access`：当前客户端启用且用户有授权；
- 令牌 `aud` 必须等于凭证所属客户端，否则返回 `active: false`；
- 无效令牌按 RFC 7662 返回 HTTP 200 `{ "active": false }`。

### 6.7 CORS 规则

- 仅允许门户管理应用来源 `PATROL_ORIGIN`（由 `PATROL_BASE_URL` 推导，精确匹配）。
- 仅对以下路径生效：
  - `/oauth/token`（patrol SPA 授权码换取与刷新）
  - `/api/patrol/*`（patrol SPA 调用管理 API）
- 允许方法：`GET, POST, PUT, PATCH, DELETE, OPTIONS`
- 允许请求头：`Authorization, Content-Type, X-Step-Up-Token`
- 不启用 `Access-Control-Allow-Credentials`，不使用 Cookie。
- 响应带 `Vary: Origin`；预检缓存 600 秒。
- `/api/audit/events` 仅服务端调用，不开放浏览器 CORS。
- 门户自身 `/api/auth/*`、`/api/apps*` 继续同源 Cookie 访问。

## 7. 门户管理应用（`aims-patrol`）

### 7.1 部署与登录

- 独立前端项目，部署到 `PATROL_BASE_URL`（`https://patrol.aims.nevermonarch.cn`）。
- 独立 Caddy 站点 → 内网静态托管（SPA fallback 到 `index.html`）。
- 使用 `aims-patrol` public client：
  1. 进入 patrol，无内存 token 时跳转 `/oauth/authorize`（PKCE S256）；
  2. 门户会话存在则直接授权回跳，否则要求登录门户；
  3. 回调 `/auth/callback` 用 `code + code_verifier` 调 `/oauth/token`（无 secret）换取 access + refresh；
  4. token 只保存在内存，不写 `localStorage` / `sessionStorage`；
  5. 刷新页面时重新走 OAuth，依靠门户会话静默回跳；
  6. access token 过期（401）时用 refresh token 调 `/oauth/token` 刷新并重试一次，失败则重新 OAuth；
  7. 退出时清空内存 token，跳转 `/oauth/logout?client_id=aims-patrol&post_logout_redirect_uri=...`。
- 非 admin 用户访问：
  - `/oauth/authorize` 返回 `error=access_denied`，patrol 显示“仅 admin 用户可访问门户管理应用”；
  - 直接调用 `/api/patrol/*` 返回 401/403。

### 7.2 页面结构

1. **概览**
   - 用户总数/禁用数、应用总数/启用数、授权关系数、活跃会话数；
   - 待处理访问申请数；
   - 近期审计事件、登录失败次数、各应用最近审计上报时间。
2. **用户**
   - 搜索账号/邮箱/昵称、按状态筛选、按应用授权筛选、分页；
   - 查看用户详情、启用/禁用、强制下线、发送密码重置邮件（无邮箱不可用）、删除；
   - 应用权限抽屉：列出全部非系统应用及启用/默认开放状态，支持全选/清空，保存整体替换；
   - 会话列表：查看活跃会话（IP、UA、创建时间、过期时间、最近活跃），支持单个会话下线；
   - `admin` 行受保护：不可禁用/删除/编辑授权，仅可查看会话。
3. **应用**
   - 列表：名称、client_id、类型（confidential/public）、启用状态、新用户默认开放、授权人数、系统标记、最近审计时间；
   - 新建/编辑：名称、入口地址、回调地址列表、启用、新用户默认开放、客户端类型（新建时选择）；
   - 创建/轮换密钥：一次性展示 `client_secret`，关闭后不可再查看；
   - 授权人数与批量操作：“授权给所有非 admin 用户 / 撤销全部非 admin 用户授权”；
   - 系统应用 `aims-patrol` 只读，不显示删除/停用/修改入口。
4. **访问申请**
   - 待处理/已处理列表，批准/拒绝（可填备注）。
5. **审计日志**
   - 筛选：应用、操作者、动作、结果、时间范围、关键词、分页；
   - 事件详情抽屉；
   - CSV 导出（该 GET 操作需要写审计 `audit.export`）。
6. **系统设置**
   - 公开注册开关（`registration_enabled`）；
   - 审计保留天数说明（由环境变量控制，只读展示）。

### 7.3 门户管理 API 清单

统一前缀 `/api/patrol`，全部要求 Bearer access token（`aud = aims-patrol`）+ 实时会话/用户/应用/授权校验。

#### 概览与设置

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/patrol/overview` | 统计与最近审计概览 |
| GET | `/api/patrol/settings` | 读取注册开关等设置 |
| PATCH | `/api/patrol/settings` | 修改注册开关；写审计 |
| POST | `/api/patrol/step-up` | 校验当前密码，签发 5 分钟 step-up token |

#### 用户

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/patrol/users` | 列表，支持 `query / status / app_id / page / page_size` |
| GET | `/api/patrol/users/:id` | 详情 |
| PATCH | `/api/patrol/users/:id` | 仅允许修改 `disabled`；禁止操作 `admin` |
| POST | `/api/patrol/users/:id/logout` | 强制下线：删除全部会话、refresh token、未兑换授权码 |
| POST | `/api/patrol/users/:id/password-reset` | 发送重置验证码；无邮箱或 `admin` 返回 400 |
| DELETE | `/api/patrol/users/:id` | 删除用户并级联清理；禁止删除 `admin`；需要 step-up |
| GET | `/api/patrol/users/:id/apps` | 全部非系统应用及授权状态；`admin` 返回只读全量 |
| PUT | `/api/patrol/users/:id/apps` | 替换非系统应用授权；`admin` 不可修改；需要 step-up |
| GET | `/api/patrol/users/:id/sessions` | 会话列表 |
| DELETE | `/api/patrol/sessions/:session_id` | 下线指定会话，并撤销其 refresh token |

#### 应用

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/patrol/apps` | 应用列表（含授权人数、系统标记、最近审计时间） |
| POST | `/api/patrol/apps` | 创建应用；confidential 返回一次性 secret；自动授予 `admin` |
| PATCH | `/api/patrol/apps/:id` | 修改名称、入口、回调地址、启用、默认开放；系统应用受限 |
| POST | `/api/patrol/apps/:id/rotate-secret` | 仅 confidential；返回一次性新 secret；需要 step-up |
| DELETE | `/api/patrol/apps/:id` | 禁止删除系统应用；级联清理授权/授权码/refresh token；需要 step-up |
| POST | `/api/patrol/apps/:id/grants/bulk` | `{action: "grant_all" | "revoke_all"}`；仅影响非 admin 用户；需要 step-up |

#### 访问申请

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/patrol/access-requests` | 列表，支持状态筛选 |
| POST | `/api/patrol/access-requests/:id/approve` | 批准，写入 `app_grants`（source=request），写审计 |
| POST | `/api/patrol/access-requests/:id/reject` | 拒绝，可带备注，写审计 |

#### 审计

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/patrol/audit-logs` | 筛选分页查询 |
| GET | `/api/patrol/audit-logs/:id` | 事件详情 |
| GET | `/api/patrol/audit-logs/export` | CSV 导出；写审计 `audit.export` |

### 7.4 高风险操作二次验证（step-up）

- 流程：前端弹窗要求输入当前登录密码 → `POST /api/patrol/step-up` → 返回 `step_up_token`（JWT，5 分钟有效，claims 含 `purpose = "step_up"`、`sub`、`aud = "aims-patrol"`、`sid`、`exp`）。
- 高风险请求需带请求头 `X-Step-Up-Token`。
- 要求 step-up 的操作：
  - 删除用户、删除应用；
  - 轮换应用密钥；
  - 修改用户应用授权（`PUT /users/:id/apps`）；
  - 批量授权/撤销；
  - 修改注册开关。
- step-up 密码校验失败写审计并限速。

## 8. 统一审计系统

### 8.1 审计来源

| 来源 | `app_id` | 记录方式 |
|---|---|---|
| 门户认证与 OAuth | `sso` | `aims-sso-server` 内部写 `audit_logs` |
| 门户管理应用操作 | `aims-patrol` | `/api/patrol/*` 写操作由服务端写审计 |
| Trae 签到业务行为 | `trae-checkin` | 签到后端写本地 `audit_outbox`，批量上报 `/api/audit/events` |
| CLI 重置 | `sso` | CLI 直接写 `audit_logs`，`actor_type = "cli"` |

### 8.2 审计范围：普通 GET 不进入审计

明确不审计：

- 门户：`GET /api/auth/me`、`GET /api/apps`、`GET /api/apps/available`、`GET /api/apps/access-requests`；
- 签到：`GET /api/accounts`、`GET /api/tasks`、`GET /api/runs`、`GET /api/auth/me`、`GET /api/health`；
- 门户管理：列表、详情、概览、设置读取等 GET；
- 成功的 `/oauth/userinfo` 校验、成功的 `/oauth/access/check` 校验、`/oauth/introspect`。

仍然审计的例外：

- OAuth 认证类 GET：`/oauth/authorize`（允许/拒绝）、`/oauth/logout`；
- 敏感数据导出类 GET：审计日志 CSV 导出、后续任何数据导出下载；
- 被拒绝的校验：`/oauth/userinfo` 403、`/oauth/access/check` 返回 `allowed=false`。

### 8.3 事件目录

#### 门户 / SSO

```text
auth.register
auth.login.success
auth.login.failure
auth.login.rate_limited
auth.logout
auth.password.forgot
auth.password.reset
auth.password.change
auth.email.verify
auth.email.resend
oauth.authorize.allowed
oauth.authorize.denied
oauth.token.issued
oauth.token.refreshed
oauth.token.refresh_reuse
oauth.token.denied
oauth.userinfo.denied
oauth.access_check.denied
oauth.logout
session.revoked
session.revoke_all
cli.admin.init
cli.admin.reset_password
cli.admin.reset_access
cli.admin.reset_all
```

#### 门户管理应用

```text
patrol.user.disable
patrol.user.enable
patrol.user.delete
patrol.user.logout
patrol.user.password_reset
patrol.user.apps.update
patrol.app.create
patrol.app.update
patrol.app.rotate_secret
patrol.app.delete
patrol.app.grants.bulk
patrol.access_request.approve
patrol.access_request.reject
patrol.audit.export
patrol.settings.update
patrol.step_up.success
patrol.step_up.failure
```

#### Trae 签到（经 `/api/audit/events` 上报）

```text
app.login
account.create
account.delete
task.create
task.update
task.toggle
task.delete
task.run_now
task.scheduled_run        // 定时调度执行，成功/失败都记录
task.notify               // 通知邮件发送结果（可选）
```

说明：

- 所有非 GET 业务操作都记录，成功/失败均记录；
- 定时任务没有浏览器请求，`actor_type = "system"`，`actor_id` 填任务归属用户的 `sub`，`detail.trigger = "scheduler"`；
- 普通 GET 查询不记录；
- 失败操作要写 `outcome = "failure"`，权限拒绝写 `outcome = "denied"`。

### 8.4 审计字段与脱敏

- 所有事件统一字段见 4.8。
- `detail` 为 JSON 对象，服务端限制大小（建议 8KB），超限截断并标记。
- 禁止写入审计的字段：密码、`client_secret`、`access_token`、`refresh_token`、Cookie、验证码、Trae 账号 token/Cookie/device_id、加密密钥。
- 服务端对 `detail` 做键名黑名单过滤（`password`、`token`、`secret`、`cookie`、`authorization` 等）并截断字符串。
- 审计日志只追加，不提供修改/删除 API。
- 保留期由 `AUDIT_RETENTION_DAYS`（默认 180）控制 TTL 索引；过期自动清理。

### 8.5 应用审计上报接口

```http
POST /api/audit/events
Content-Type: application/json

{
  "client_id": "trae-checkin",
  "client_secret": "...",
  "events": [
    {
      "event_id": "uuid",
      "occurred_at": 1766200000000,
      "actor_type": "user",
      "actor_sub": "<sso sub>",
      "action": "task.create",
      "target_type": "task",
      "target_id": "task-uuid",
      "outcome": "success",
      "detail": { "name": "每日签到", "enabled": true },
      "request_id": "uuid",
      "ip": "1.2.3.4",
      "user_agent": "..."
    }
  ]
}
```

响应：

```json
{
  "accepted": 1,
  "duplicates": 0
}
```

规则：

- 仅 confidential 且启用的客户端可上报；凭证错误返回 401；
- `app_id` 由客户端凭证决定，忽略请求体中的任何 `app_id`；
- `actor_sub` 若提供，必须存在于门户用户表；
- `event_id` 在同一 `app_id` 下唯一，重复事件幂等忽略并计入 `duplicates`；
- 单次最多 100 条，请求体最大 1MB；超过返回 400/413；
- 按客户端限流；
- 服务端写入 `received_at`；`occurred_at` 与 `received_at` 都保留，便于发现时钟偏差和延迟。

### 8.6 `trae-checkin` 审计 outbox

- 业务处理成功后，把事件写入本地 `audit_outbox`（与业务数据同 MongoDB 实例）；`status = pending`。
- 后台 worker 每 2 秒扫描到期事件，批量（最多 50 条）上报门户。
- 成功：标记 `sent`，记录 `sent_at`。
- 失败：`attempts += 1`，按指数退避更新 `next_retry_at`（最长 5 分钟），记录 `last_error`。
- 已发送记录保留 7 天后清理。
- `GET /api/health` 返回 `audit_outbox_pending` 与最老待发送事件时间，便于运维发现积压。
- 门户管理概览展示各应用最近一次审计事件时间；超过阈值未上报可提示异常。

### 8.7 审计查询与导出

- 门户管理端支持筛选：`app_id`、`actor_id`、`actor_username`、`action`、`outcome`、`from`、`to`、`query`、分页。
- 事件详情展示完整字段和格式化 `detail`。
- CSV 导出字段：时间、应用、操作者、动作、对象、结果、IP、请求 ID、详情摘要；导出操作本身写审计。
- 后续可扩展：按用户/应用聚合时间线、告警规则（登录失败激增、权限拒绝激增）。

## 9. `trae-checkin` 改造

### 9.1 改造前

- 回调时后端用授权码换门户 token，再签发签到应用自己的 JWT（HS256，168 小时）；
- 前端把签到 JWT 存 `localStorage`，所有 `/api/*` 由签到后端 `require_auth` 本地验签；
- 签到后端不持续调用门户，无法感知门户侧授权撤销；
- 没有业务审计上报。

### 9.2 改造后

#### 后端

- 删除本地 JWT 签发/验证逻辑（`auth.rs` 中的 `issue_token` / `decode_token`）；
- 删除 `JWT_SECRET`、`JWT_TTL_HOURS` 配置（以及对应环境变量）；
- 保留本地 `users` 集合作为 `sso_sub` 到业务数据归属（`user_id`）的映射，不做历史数据迁移；
- 新增/调整接口：

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/auth/sso/config` | 返回 issuer、client_id、redirect_uri（不变） |
| POST | `/api/auth/sso/callback` | 用 `code + code_verifier` + 客户端凭证调门户 `/oauth/token`，返回 `{access_token, refresh_token, expires_in, user}`；不再签发本地 JWT |
| POST | `/api/auth/sso/refresh` | 接收 `refresh_token`，用客户端凭证调门户 `/oauth/token`（`grant_type=refresh_token`），返回新 token 对 |
| GET | `/api/auth/me` | 返回当前门户用户信息（email/name/sub），从 userinfo 结果读取 |

- 鉴权中间件 `require_auth`：
  1. 读取 `Authorization: Bearer <access_token>`；
  2. 调用门户 `GET /oauth/userinfo`；
  3. 成功：按 `sub` 查找或创建本地用户，注入 `AuthUser { id: 本地用户 id, sso_sub }`；
  4. 门户返回 401：返回 401，提示前端刷新或重新授权；
  5. 门户返回 403：返回 403 `code = "access_denied"`，前端展示无权限；
  6. 不做本地 JWT 验签，不共享门户 `JWT_SECRET`。
- 业务接口路径和业务逻辑基本不变，仍按本地 `user_id` 隔离数据。
- 所有非 GET 业务接口、定时任务、登录回调增加审计事件写入 `audit_outbox`。
- 定时任务 `scheduler.rs` 每次执行后写 `task.scheduled_run` 事件（成功/失败、耗时、错误摘要、task/run id），通知邮件写 `task.notify`（可选）。
- 不在普通 GET 查询中写审计。

#### 前端

- 删除 `localStorage` 中的 `trae_checkin_token` 及相关读写；
- access token、refresh token、过期时间只保存在内存模块变量；
- 启动逻辑：
  - 无内存 token 时直接发起 OAuth PKCE 跳转；
  - 门户会话存在时静默回跳，用户无感知；
  - 门户会话不存在时显示门户登录页；
- 回调处理：
  - 读取 `code`、`state`，校验 `state` 与 `sessionStorage` 中的 PKCE 临时值；
  - 若回调带 `error=access_denied`，显示“当前账号未开通签到应用访问权限”，提供返回门户按钮，不自动重试；
  - 成功则调签到后端 `/api/auth/sso/callback` 换取门户 token，保存到内存，`history.replaceState` 回首页；
- API 请求封装：
  - 自动带 `Authorization: Bearer <access_token>`；
  - 收到 401：用 refresh token 调签到后端 `/api/auth/sso/refresh` 一次，成功后重试原请求；
  - 刷新失败或收到 403：清空内存 token；403 显示无权限，401 重新跳 OAuth；
  - 防止循环刷新/无限跳转（单次重试 + 跳转标记）；
- 退出登录：清空内存 token，跳转门户 `/oauth/logout?client_id=trae-checkin&post_logout_redirect_uri=...`；
- 刷新页面会重新走一次门户授权（依赖门户 Cookie 静默完成），签到自身不保留任何持久会话。

### 9.3 签到审计事件细则

- `app.login`：回调换取 token 成功，`actor_sub = user.sub`，`detail` 只含登录方式（如 `oauth_pkce`），不含 token；
- `account.create`：`detail` 含 `account_id`、`label`、`auth_type`、`region`，绝不包含 token/Cookie/device_id 原文；
- `account.delete`：`detail` 含 `account_id`、`label`，以及连带删除任务数量；
- `task.create / task.update / task.toggle / task.delete`：`detail` 含 `task_id`、`name`、`enabled`、调度时间、变更字段摘要；
- `task.run_now`：`detail` 含 `task_id`、`run_id`、`trigger = "manual"`，结果成功/失败；
- `task.scheduled_run`：`detail` 含 `task_id`、`run_id`、`trigger = "scheduler"`、`status`、`duration_ms`、错误摘要；
- 失败事件写 `outcome = "failure"`，权限不足写 `outcome = "denied"`。

### 9.4 发布与兼容

- 部署后旧的签到本地 JWT 全部失效，用户首次访问会通过门户会话静默重新授权一次；
- 旧 `localStorage` 中的 token 会被前端忽略并清除；
- 环境变量移除 `JWT_SECRET`、`JWT_TTL_HOURS`（或保留但不再使用）；
- 签到本地 `users`、`accounts`、`tasks`、`runs` 数据不需要迁移。

## 10. CLI 设计

命令入口为 `aims-sso-server`，无子命令时保持现有行为启动 HTTP 服务；新增 `admin` 子命令直接连接 MongoDB，不监听端口。

| 命令 | 行为 |
|---|---|
| `aims-sso-server admin init` | 确保 `admin` 用户存在（不存在则创建并生成随机密码输出一次）；确保 `aims-patrol` 系统应用存在且启用；授予 `admin` 全部应用授权（含 `aims-patrol`） |
| `aims-sso-server admin reset-password` | 为 `admin` 生成新随机密码并输出一次；销毁 `admin` 全部会话、refresh token、未兑换授权码；不改应用授权 |
| `aims-sso-server admin reset-access` | 确保 `admin` 用户存在且启用；确保 `aims-patrol` 存在且启用；把 `admin` 的授权重置为全部应用（含 `aims-patrol`）；不改密码 |
| `aims-sso-server admin reset-all` | 执行以上全部：确保 `admin` 存在、无邮箱、未禁用；重置随机密码；清空会话/refresh token/授权码；重置授权为全部应用（含 `aims-patrol`）；确保系统应用可用 |

规则：

- 需要环境变量：`MONGODB_URI`、`MONGODB_DB`、`PATROL_BASE_URL`（用于确保系统应用地址）；不需要 `JWT_SECRET`。
- 随机密码满足门户密码策略（8-64 位、含字母和数字，建议 24 位以上），只在标准输出打印一次，不写日志、不写数据库明文、不写审计 detail。
- `admin` 用户固定无邮箱，数据库不写 `email` 字段；`name` 设为 `admin`。
- `admin` 的授权来源标记为 `cli` 或 `system`。
- 每次 CLI 操作写审计日志：`actor_type = "cli"`，`app_id = "sso"`，`action = cli.admin.*`，`detail` 只记录命令名与结果摘要。
- 命令幂等，可重复执行；失败返回非零退出码。

## 11. 推荐增强项清单（全部纳入）

| 能力 | 阶段 | 说明 |
|---|---|---|
| 门户自身统一审计 | 一 | SSO、OAuth、patrol、CLI 全部进入 `audit_logs` |
| 审计 outbox + 幂等 + 批量 + 重试 | 一 | `trae-checkin` 可靠上报 |
| 审计查询、详情、CSV 导出、TTL 保留 | 一 | 导出写审计 |
| 系统应用保护 | 一 | `is_system`，禁止删除/停用/授予非 admin |
| 限速与失败审计 | 一 | 登录、token、refresh、access check、audit ingest、step-up、patrol API |
| 高风险操作 step-up | 一 | 删除、轮换密钥、修改授权、批量授权、注册开关 |
| 注册开关 + 保留用户名 | 一 | `admin` 禁止注册；公开注册可关闭 |
| 应用授权批量操作 | 一 | 授权给所有非 admin / 撤销全部非 admin |
| 会话管理 | 一 | 会话列表、单会话下线、强制下线、refresh token 联动 |
| 刷新令牌 | 一 | 15 分钟 access + 7 天 refresh，轮换与重放检测 |
| 访问申请与审批 | 二 | 门户申请、patrol 审批、自动授权与审计 |
| 审计健康概览 | 二 | 各应用最近上报时间；签到健康接口暴露 outbox 积压 |
| 邮箱验证/绑定 | 二 | 新注册邮箱验证；存量用户迁移为已验证；`admin` 无邮箱 |
| `/oauth/introspect` 与 `/oauth/access/check` | 二 | 接入方实时判断用户权限 |
| 应用接入规范与 SDK/模板 | 二 | PKCE、内存 token、刷新、权限校验、审计 outbox 封装 |
| OAuth 签名升级 RS256 + JWKS | 三 | 后续如开放第三方应用或需要本地验签时实施；当前继续 HS256 + 在线校验 |

## 12. 安全设计

1. **令牌安全**
   - access token 15 分钟；refresh token 仅存哈希、轮换、重放撤销整族；
   - 令牌绑定门户会话 `sid`；门户退出、强制下线、会话过期、密码重置后 access/refresh 均失效；
   - `JWT_SECRET` 只存在于 `aims-sso-server`，不下发给任何接入应用；
   - public client `aims-patrol` 强制 PKCE S256，无 secret。

2. **浏览器存储与 XSS**
   - patrol 和 checkin 的 token 只放内存，不写 `localStorage` / `sessionStorage`；
   - 两个前端配置严格 CSP（禁止内联脚本/未知来源），降低 token 被 XSS 读取风险；
   - 刷新页面通过门户会话静默重新授权，不持久化 refresh token。

3. **跨域与 CSRF**
   - patrol 与门户不同源，CORS 精确匹配 `PATROL_ORIGIN`，不允许 credentials；
   - `/api/patrol/*` 只接受 `Authorization: Bearer`，不读取 Cookie，天然规避 Cookie CSRF；
   - `/api/audit/events` 不开放浏览器 CORS，仅服务端调用；
   - 门户同源 Cookie 接口保持 `HttpOnly + SameSite=Lax`。

4. **限速**
   - `/api/auth/login`：按 IP + 账号；
   - `/api/auth/password/forgot`、`/api/auth/password/reset`：按 IP + 账号 + 邮箱；
   - `/oauth/token`、`/oauth/access/check`、`/oauth/introspect`：按客户端 + IP；
   - `/api/audit/events`：按客户端；
   - `/api/patrol/step-up`：按用户 + IP，失败次数限制；
   - `/api/patrol/*`：按用户；
   - 触发限速写审计 `auth.login.rate_limited` 等事件；返回 429 + `Retry-After`。
   - 单实例使用内存限流器；后续多实例再迁移到 Redis/Mongo。
   - 反向代理场景通过 `TRUST_PROXY=true` 决定是否信任 `X-Forwarded-For`。

5. **`admin` 账号与系统应用**
   - `admin` 保留用户名、无邮箱、随机密码、CLI 重置；
   - 门户管理界面无法禁用/删除 `admin`，无法修改其授权；
   - `aims-patrol` 系统应用只读、默认关闭、只授予 `admin`；
   - 新建应用自动授予 `admin`，保持“admin 拥有全部应用”的不变量。

6. **审计防篡改与脱敏**
   - 审计只追加，不提供更新/删除 API；
   - 上报凭证绑定 `app_id`，客户端不能伪造其他应用事件；
   - `event_id` 幂等，防重复；
   - 敏感字段黑名单 + 大小限制；
   - CLI 与所有管理写操作都进入审计；
   - 审计查询/导出权限本身受 `aims-patrol` 授权保护。

7. **密码与邮箱**
   - 密码继续使用 Argon2id；
   - 新注册用户邮箱需验证；存量用户迁移为已验证；`admin` 无邮箱，只能 CLI 重置；
   - 忘记密码必须先校验账号 + 邮箱唯一匹配正常用户：未匹配提示“该账号和邮箱没有注册”，禁用账号提示“账号已被禁用”，未验证邮箱需先登录验证；
   - 发送验证码与重置密码均要求账号 + 邮箱；重置请求同时提交账号、邮箱、验证码和加密后的新密码；
   - 新密码在浏览器使用服务端 RSA-OAEP（SHA-256，3072 位）公钥加密，服务端解密后再做密码策略校验与 Argon2id 哈希；密钥对仅保存在服务进程内存，重启后自动轮换；
   - 验证码 6 位、限时、限尝试次数，校验有效期内且正确后才更新密码并注销该用户全部会话。

## 13. 部署与配置

### 13.1 新增/调整环境变量（`aims-sso`）

```text
# 门户管理应用独立域名
PATROL_BASE_URL=https://patrol.aims.nevermonarch.cn
# 可选显式指定 CORS 来源，默认由 PATROL_BASE_URL 推导
PATROL_ORIGIN=https://patrol.aims.nevermonarch.cn

# 令牌
ACCESS_TOKEN_TTL_MINUTES=15
REFRESH_TOKEN_TTL_DAYS=7

# 审计
AUDIT_RETENTION_DAYS=180

# 代理与限速
TRUST_PROXY=true
RATE_LIMIT_LOGIN_PER_MINUTE=10
RATE_LIMIT_TOKEN_PER_MINUTE=60
RATE_LIMIT_AUDIT_PER_MINUTE=600
RATE_LIMIT_PATROL_PER_MINUTE=300
STEP_UP_TTL_SECONDS=300
```

### 13.2 域名与站点

域名分工固定如下：

| 用途 | 域名 | 说明 |
|---|---|---|
| 统一登录门户 | `https://aims.nevermonarch.cn` | 保持现状不变，仍指向 `aims-sso-server`，承载登录、门户、`/oauth/*`、`/api/patrol/*` 与审计上报接口 |
| 门户管理应用 | `https://patrol.aims.nevermonarch.cn` | 独立部署 `aims-patrol` 静态 SPA，与门户不同源；OAuth 回调为 `https://patrol.aims.nevermonarch.cn/auth/callback` |

- 新增 DNS：`patrol.aims.nevermonarch.cn`（位于 `aims.nevermonarch.cn` 域名下，与管理端客户端回调地址保持一致）。
- Caddy 新增站点：`patrol.aims.nevermonarch.cn` → frp → 内网 nginx → `aims-patrol` 静态产物；证书需覆盖该子域名。
- 门户 `aims.nevermonarch.cn` 站点不变，仍指向 `aims-sso-server`；其 CORS 允许来源为 `https://patrol.aims.nevermonarch.cn`。

### 13.3 `trae-checkin` 环境变量

移除：

```text
JWT_SECRET
JWT_TTL_HOURS
```

保留/确认：

```text
SSO_ISSUER=https://aims.nevermonarch.cn
SSO_CLIENT_ID=trae-checkin
SSO_CLIENT_SECRET=...
SSO_REDIRECT_URI=https://<checkin 域名>/auth/callback
```

### 13.4 发布顺序

1. 备份 MongoDB（`aims_sso`、`trae_checkin`）。
2. 部署新版 `aims-sso-server`（自动执行迁移与索引调整）。
3. 执行 `aims-sso-server admin init`，记录输出的随机密码。
4. 部署 `aims-patrol` 到 `patrol.aims.nevermonarch.cn`。
5. 部署新版 `trae-checkin` 后端与前端，更新环境变量。
6. 用 `admin` 登录门户，确认门户中出现“门户管理”卡片且其他用户不可见。
7. 验证签到应用跳转、刷新、无权限提示和审计上报。

## 14. 实施阶段与验收

### 阶段一：基础与核心链路

- 数据模型、迁移、索引、`seed_client` 修正；
- 应用访问权（默认开放、用户授权、`can_access`）；
- `aims-patrol` 系统应用与 `admin` 用户 CLI；
- OAuth public client、PKCE、refresh token 轮换与重放检测、`sid` 绑定；
- `/api/patrol/*` 管理 API、CORS；
- 独立 `aims-patrol` 前端；
- 门户审计、审计上报接口、`trae-checkin` 改造与 outbox；
- 限速、step-up、注册开关、系统应用保护、批量授权、会话管理。

### 阶段二：增强能力

- 访问申请与审批；
- 审计健康概览与导出体验完善；
- 邮箱验证；
- `/oauth/introspect`、`/oauth/access/check`；
- 应用接入规范与 SDK/模板。

### 阶段三：后续演进

- RS256 + JWKS；
- 更多告警与审计分析能力。

### 验收清单

- `admin init` 后可用打印密码登录；门户仅 `admin` 看到“门户管理”；其他用户访问 patrol 被拒绝；
- `aims-patrol` 独立域名通过 OAuth PKCE 登录，刷新页面可静默重登，access token 过期可自动 refresh；
- 新注册用户只看到默认开放且启用的应用；后台单独授权/撤销立即在门户、`/oauth/authorize`、`/oauth/token`、`/oauth/userinfo`、`/oauth/access/check`、`/oauth/introspect` 生效；
- 应用停用、用户禁用、强制下线后，已有 access token 和 refresh token 立即失效；
- `trae-checkin` 不再签发本地 JWT，不在浏览器持久化 token；无权限用户看到明确提示；所有非 GET 业务操作和定时执行可在门户审计中查到；
- 普通查询 GET 不出现在审计日志；
- 审计导出、限速、step-up、注册开关、访问申请、会话管理、邮箱验证均可用；
- CLI `reset-password`、`reset-access`、`reset-all` 可恢复 `admin` 账户和全部应用授权（含 `aims-patrol`）。

## 15. 假设与待确认

1. **管理端域名**：已确定为 `patrol.aims.nevermonarch.cn`，位于 `aims.nevermonarch.cn` 域名下；`PATROL_BASE_URL`、DNS、Caddy、OAuth 回调地址均按此配置。
2. **注册开关默认值**：保持现状默认开放（`registration_enabled = true`），部署后可在门户管理应用关闭。
3. **邮箱验证策略**：存量用户迁移为已验证，新注册用户需验证邮箱；是否要求未验证邮箱禁止登录，还是仅提示并限制找回密码，请确认。本文按“允许登录但提示验证、未验证不开放邮箱找回密码”设计。
4. **patrol 与 checkin 的 token 均只存内存**：刷新页面会通过门户会话静默重新授权一次；如果希望 patrol 刷新页面不跳转，可改为 `sessionStorage` 保存 refresh token，但会削弱“无应用会话”的语义，默认不采用。
5. **step-up 覆盖范围**：本文列出的高风险操作是否都需要二次输入密码，还是只保留删除、轮换密钥、修改授权三类。
