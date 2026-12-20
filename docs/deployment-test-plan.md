# AIMS 门户管理 v3 部署与验收测试文档

> 适用版本：`aims-sso` 门户管理 v3、`aims-patrol` 独立管理端、`trae-cn-auto-checkin` 去本地会话改造。
> 部署日期：2026-12-20
> 测试方式：公网黑盒测试（API + 浏览器），必要时在内网机查看服务日志与 MongoDB 状态。

## 1. 测试环境与部署拓扑

| 项目 | 值 |
| --- | --- |
| 公网服务器 | `47.109.110.125` |
| 门户地址 | `https://aims.nevermonarch.cn` |
| 管理端地址 | `https://patrol.aims.nevermonarch.cn` |
| 签到应用地址 | `https://trae-checkin.aims.nevermonarch.cn` |
| 公网入口 | Caddy 容器 `1Panel-caddy-0Bjw`（host 网络，自动 HTTPS） |
| 内网穿透 | frps `60000`；门户 `60080`，签到 `60081`，管理端 `60082` |
| 内网服务 | nginx：门户 `8080`，签到 `8081`，管理端 `8082`；后端：门户 `127.0.0.1:18080`，签到 `127.0.0.1:18081` |
| 数据库 | MongoDB 容器 `dsp-mongo`，`aims_sso` / `trae_checkin` |

### 1.1 需要配置的公网 DNS 解析

请在域名服务商处新增：

| 记录类型 | 主机记录 | 记录值 | 说明 |
| --- | --- | --- | --- |
| A | `patrol.aims.nevermonarch.cn` | `47.109.110.125` | 与 `aims.nevermonarch.cn`、`trae-checkin.aims.nevermonarch.cn` 一致 |

> 只需新增这一条 A 记录；现有 `aims.nevermonarch.cn` 和 `trae-checkin.aims.nevermonarch.cn` 已解析到同一 IP。
> DNS 生效后 Caddy 会自动申请并续期 `patrol.aims.nevermonarch.cn` 的 Let's Encrypt 证书，无需手工签发。

### 1.2 本次部署已完成项

- [x] 内网数据库与配置备份：`/var/backups/aims-portal-v3-20261220-194049`
- [x] 公网 Caddyfile 备份：`/opt/1panel/apps/caddy/caddy/data/conf/Caddyfile.bak.portal-v3-20261220-194050`
- [x] `aims-sso-server` 新版本部署，数据库迁移 `2026-12-portal-v3` 已完成
- [x] `trae-checkin-server` 新版本部署，已移除本地 JWT 依赖
- [x] 门户、签到、管理端三个前端静态资源已替换
- [x] `/etc/aims-sso.env` 已增加门户管理配置（`PATROL_BASE_URL`、`PATROL_ORIGIN`、令牌 TTL、审计保留期、`TRUST_PROXY=true` 等）
- [x] `/etc/trae-checkin.env` 已移除 `JWT_SECRET`、`JWT_TTL_HOURS`
- [x] 内网 nginx 新增 `8082`（`aims-patrol.conf`），frpc 新增 `60082` 映射
- [x] 公网 Caddy 已增加 `patrol.aims.nevermonarch.cn` 站点块
- [x] 已执行 `admin init`：创建无邮箱 `admin` 用户，并授予全部 2 个应用（含 `aims-patrol`）
- [x] 初步冒烟：门户/签到旧站点 200；管理端 frp 隧道 200；admin 登录成功；OAuth PKCE 换 token 成功；`/api/patrol/overview` 返回正常；CORS 预检通过

### 1.3 测试凭据

- `admin` 密码：部署时已单独提供，**不写入本文档**；测试结束后以最终 CLI 重置结果为准。
- 普通测试用户：测试过程中通过门户注册新建，命名使用 `patrol-test-<时间戳>`，测试完成后清理。
- 测试应用：在管理端新建 `patrol-test-app`，测试完成后删除。

### 1.4 当前已知等待项

- `patrol.aims.nevermonarch.cn` DNS 尚未配置，Caddy 证书申请暂为 NXDOMAIN 重试状态；DNS 配置生效后自动恢复。

---

## 2. 测试范围与通过标准

通过标准：下列所有 P0/P1 用例通过，且无阻塞性缺陷；允许存在已记录的非阻塞问题。

- P0：登录、令牌、权限、审计主链路、管理端核心页面、签到应用主链路。
- P1：安全保护、限流、CLI 重置、导出、边界场景。

---

## 3. 测试用例

### A. 基础连通性与部署验证

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| A1 | P0 | 分别访问 `https://aims.nevermonarch.cn`、`https://patrol.aims.nevermonarch.cn`、`https://trae-checkin.aims.nevermonarch.cn` | 三个站点均返回 200，证书有效，无证书警告 | |
| A2 | P0 | 访问 `https://aims.nevermonarch.cn/api/health` 与 `https://trae-checkin.aims.nevermonarch.cn/api/health` | 门户返回 `{"ok":true}`；签到返回 `ok=true` 且 `audit_outbox_pending` 为数字（最终应为 0） | |
| A3 | P1 | 访问 `http://aims.nevermonarch.cn/` 等 HTTP 地址 | Caddy 自动 308/301 跳转到 HTTPS | |
| A4 | P1 | 检查公网 Caddy 日志与内网 `systemctl is-active aims-sso trae-checkin nginx frpc_app` | 服务均为 active；`patrol.aims.nevermonarch.cn` 证书获取成功 | |
| A5 | P1 | 检查管理端静态资源 `index.html` 与 assets 加载 | 页面完整加载，无 404/500，控制台无阻塞性错误 | |

### B. 门户基础功能与存量数据迁移

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| B1 | P0 | 使用 `admin` 登录门户 | 登录成功；无“邮箱未验证”提示条（admin 无邮箱）；显示 `trae-checkin` 和“门户管理”两个应用 | |
| B2 | P0 | 使用存量普通用户登录门户（如 `aaaa` 或 `25632286`，密码由账号持有人提供） | 登录成功；仅看到 `trae-checkin`，不显示“门户管理” | |
| B3 | P1 | 存量用户登录后点击 `trae-checkin` | 能进入签到应用并正常加载原有数据 | |
| B4 | P1 | 检查 MongoDB 迁移结果 | `clients` 含 `trae-checkin`（confidential、default_accessible=true）与 `aims-patrol`（public、default_accessible=false、is_system=true）；存量用户均有 `trae-checkin` 授权；仅 `admin` 有 `aims-patrol` 授权 | |
| B5 | P1 | 在门户退出登录后刷新 | 会话失效，回到登录页；再访问受保护页面需重新登录 | |
| B6 | P1 | 门户“申请应用”入口 | 普通用户能看到未授权应用列表与申请记录；已授权应用不出现在可申请列表 | |

### C. OAuth 2.0、令牌刷新与权限实时校验

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| C1 | P0 | 浏览器访问 `https://patrol.aims.nevermonarch.cn`，用 `admin` 登录 | 自动跳转门户登录，登录后回到管理端并进入概览页，无重复跳转循环 | |
| C2 | P0 | 普通用户访问管理端 | 管理端显示“无访问权限/仅 admin 用户可访问”，不显示管理页面 | |
| C3 | P0 | 使用授权码 + PKCE S256 换取 token（管理端或脚本） | 返回 `access_token`、`refresh_token`、`expires_in=900`、`user`；access token 为 HS256 JWT，含 `sid` | |
| C4 | P0 | 使用 `refresh_token` 调用 `/oauth/token` | 返回新的 access token 和新的 refresh token（轮换）；旧 refresh token 再次使用应被拒绝并撤销整个令牌族 | |
| C5 | P1 | 退出登录后使用原 refresh token 刷新 | 刷新失败，不返回新令牌 | |
| C6 | P0 | 调用 `/oauth/userinfo` 校验有效 token | 返回当前用户信息；`sub/username/email/name` 正确 | |
| C7 | P0 | 调用 `/oauth/access/check`（client 凭证 + `user_id`）检查有/无授权用户 | 有授权返回可访问；无授权返回不可访问；`admin` 对 `aims-patrol` 可访问，普通用户不可访问 | |
| C8 | P1 | 调用 `/oauth/introspect` 检查有效/无效/已撤销 token | 有效 token 返回 active=true 与用户/应用信息；无效或已撤销返回 active=false | |
| C9 | P1 | 管理端刷新页面（内存令牌丢失） | 利用门户会话自动完成 PKCE 重新授权，无需重新输入密码 | |
| C10 | P1 | 管理端等待 access token 过期（或缩短 TTL 验证后恢复） | API 请求触发自动刷新，用户无感知；刷新失败时回到登录页 | |

### D. `aims-patrol` 管理端功能

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| D1 | P0 | 登录管理端查看“概览” | 用户数、应用数、授权数、活跃会话、待处理申请、近 24h 登录失败、近期审计均正常展示 | |
| D2 | P0 | “用户”页：搜索、分页、查看用户详情 | 列表正常；`admin` 标记为系统保留用户；普通用户可查看 | |
| D3 | P0 | 对普通测试用户执行禁用、启用、强制下线 | 操作成功并产生审计；禁用后该用户无法登录/已有会话失效；启用后恢复 | |
| D4 | P0 | 打开用户“应用权限”抽屉，勾选/取消 `trae-checkin` 并保存 | 保存成功；用户应用列表实时变化；产生审计；需 step-up 的操作按提示二次验证 | |
| D5 | P1 | 打开用户“会话”抽屉，下线指定会话 | 该会话立即失效，对应 refresh token 被撤销 | |
| D6 | P1 | 对普通用户触发“发送重置密码” | 返回成功提示；产生审计；SMTP 正常时用户收到邮件 | |
| D7 | P0 | 尝试对 `admin` 用户执行禁用、删除、修改应用权限、强制下线、发送重置邮件 | 均被后端拒绝并提示系统保护，不产生实际变更 | |
| D8 | P0 | “应用”页：查看应用列表、创建测试应用 `patrol-test-app` | 创建成功；新应用默认授予 `admin`；产生审计 | |
| D9 | P0 | 编辑测试应用名称、回调地址、首页地址、启用状态、`default_accessible` | 保存成功；产生审计；字段回显正确 | |
| D10 | P1 | 对测试应用轮换密钥（confidential 类型） | 弹出一次性新密钥；旧密钥失效；产生审计 | |
| D11 | P1 | 对测试应用执行批量授权（选择用户授予/撤销） | 批量操作成功，受影响数量正确；产生审计 | |
| D12 | P1 | 删除测试应用 | 删除成功；关联授权/refresh token 清理；产生审计 | |
| D13 | P0 | 尝试删除、停用、编辑或给普通用户授予 `aims-patrol` | 系统应用保护生效，操作被拒绝 | |
| D14 | P0 | “访问申请”页：测试用户提交申请后，管理端批准/拒绝 | 申请列表显示 pending；批准后用户获得授权；拒绝后用户可看到拒绝状态；均产生审计 | |
| D15 | P0 | “审计日志”页：按应用、动作、结果、时间筛选，查看详情 | 列表与详情字段完整；普通 GET 查询不新增审计记录 | |
| D16 | P1 | 导出审计日志 CSV | 下载成功；导出行为本身写入审计（`audit.export` 等） | |
| D17 | P0 | “设置”页：关闭/开启注册开关 | 修改成功（需 step-up）；关闭后门户注册接口拒绝新注册；开启后恢复 | |
| D18 | P1 | 触发需要 step-up 的操作（如设置修改、轮换密钥） | 弹出二次验证；错误密码失败；正确密码后操作自动继续；5 分钟内复用有效 | |

### E. 应用访问权限模型

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| E1 | P0 | 新建用户注册（注册开关开启时） | 自动获得 `default_accessible=true` 且启用的应用授权；不获得 `aims-patrol` | |
| E2 | P1 | 管理端将测试应用设为 `default_accessible=false` 后注册新用户 | 新用户不再自动获得该应用 | |
| E3 | P0 | 管理端撤销测试用户 `trae-checkin` 授权，用户刷新门户/签到页 | 门户不再显示该应用；签到页显示无权限；已有签到 API 请求返回 403 `access_denied` | |
| E4 | P1 | 重新授予 `trae-checkin` 授权 | 用户可重新访问签到应用，无需重新登录门户 | |
| E5 | P1 | 停用 `trae-checkin` 应用 | 用户门户不再显示；OAuth 授权/令牌校验拒绝；重新启用后恢复 | |
| E6 | P1 | 用户提交未授权应用访问申请，管理端批准/拒绝 | 批准后获得授权并可访问；拒绝后申请状态更新 | |
| E7 | P1 | 用户禁用后尝试使用未过期 access token 调用 `/oauth/userinfo` 与签到 API | 立即返回 401/403，不因 JWT 未过期而放行 | |
| E8 | P1 | 撤销授权后使用未过期 access token 调用 `/oauth/access/check` / `/oauth/userinfo` | 实时返回不可访问/拒绝 | |

### F. `trae-checkin` 改造验证

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| F1 | P0 | 访问 `https://trae-checkin.aims.nevermonarch.cn` | 未登录时自动跳转门户 OAuth 登录；登录后回到签到应用 | |
| F2 | P0 | 登录后查看账号、任务、执行记录 | 存量用户数据正常显示，归属正确（按 `sso_sub`/邮箱映射） | |
| F3 | P1 | 在签到页刷新浏览器 | 通过门户会话自动重新授权，无需重新输入密码；本地不持久化令牌 | |
| F4 | P0 | 普通用户无签到应用授权时访问签到页 | 显示无权限页，不反复自动跳转 | |
| F5 | P0 | 在签到应用创建/修改/删除账号或任务、立即执行任务 | 业务操作成功，并产生对应审计事件（`account.*`、`task.*`、`task.run_now` 等） | |
| F6 | P1 | 等待/触发定时任务执行 | 产生 `task.scheduled_run` 审计；有通知邮箱时产生 `task.notify`；审计 outbox 最终清空 | |
| F7 | P0 | 查看签到 `/api/health` 的 `audit_outbox_pending` | 业务操作后短暂大于 0，随后被 worker 上报并回到 0 | |
| F8 | P1 | 在签到应用退出登录 | 跳转门户退出，门户会话与 refresh token 失效；签到内存令牌清空 | |
| F9 | P1 | 检查签到前端本地存储 | `localStorage`/`sessionStorage` 不含 access/refresh token（仅临时 PKCE verifier/state 在回调时清理） | |
| F10 | P1 | 直接请求签到普通 GET 接口（如账号/任务列表） | 返回正常；门户审计日志不新增对应 GET 事件 | |

### G. 统一审计

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| G1 | P0 | 执行登录、登录失败、注册、退出、OAuth authorize/token、管理端写操作 | 均产生审计记录，字段含 `app_id/action/outcome/actor/target/ip/occurred_at` 等 | |
| G2 | P1 | 检查请求 IP 与 User-Agent | 经 Caddy/nginx/frp 后能记录真实客户端 IP（`TRUST_PROXY=true` 生效） | |
| G3 | P1 | 重复提交相同 `event_id` 的签到审计事件 | 幂等，不产生重复记录 | |
| G4 | P1 | 检查审计 detail 敏感键（如 token/password/secret/cookie） | 敏感字段被脱敏，不出现明文凭据 | |
| G5 | P1 | 检查 `audit_logs` 索引与 TTL 配置 | 存在 `audit_occurred_at_ttl` 索引，TTL 与 `AUDIT_RETENTION_DAYS=180` 一致 | |
| G6 | P1 | 检查普通查询 GET（门户应用列表、管理端用户/应用/审计列表等） | 不写入审计；仅敏感导出 GET 写审计 | |

### H. CLI 管理能力

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| H1 | P0 | 执行 `admin reset-access` | 重新确保 `aims-patrol` 存在并启用；`admin` 重新获得全部应用授权；输出授予数量；写 `cli.admin.reset_access` 审计 | |
| H2 | P0 | 执行 `admin reset-password` | 输出新的随机密码；`admin` 旧密码失效、已有会话与 refresh token 被清理；写 `cli.admin.reset_password` 审计 | |
| H3 | P0 | 执行 `admin reset-all` | 输出新的随机密码；账号状态/密码/会话/全部授权恢复；写 `cli.admin.reset_all` 审计；新密码可登录且能看到两个应用 | |
| H4 | P1 | 用重置后的 `admin` 登录管理端 | 可正常登录并访问全部管理页面 | |

### I. 安全保护与边界

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| I1 | P0 | 非管理端 Origin 发起跨域预检/请求 `/api/patrol/*`、`/oauth/token` | 不返回允许该 Origin 的 CORS 头；管理端 Origin 返回正确 ACAO | |
| I2 | P1 | 连续错误登录同一账号超过 10 次/分钟 | 返回 429，并产生限流审计；等待窗口后可恢复 | |
| I3 | P1 | 注册保留用户名 `admin` | 被拒绝（保留用户名） | |
| I4 | P1 | 关闭注册开关后调用注册接口 | 被拒绝并提示注册已关闭 | |
| I5 | P1 | 管理端敏感操作缺少/伪造 step-up token | 返回 403 `step_up_required`；伪造 token 无效 | |
| I6 | P1 | 访问不存在/已停用应用的管理端接口 | 返回合理 4xx，不泄露敏感信息 | |
| I7 | P1 | 检查登录/忘记密码/令牌/审计上报等限流配置 | 配置生效；未出现误伤正常管理端请求 | |

### J. 回归与回滚

| 编号 | 级别 | 测试步骤 | 预期结果 | 结果 |
| --- | --- | --- | --- | --- |
| J1 | P0 | 回归门户登录、注册、忘记密码、修改密码、应用列表 | 功能正常，无旧版本回归 | |
| J2 | P1 | 回归签到应用登录、账号/任务管理、执行记录 | 功能正常，数据未丢失 | |
| J3 | P1 | 检查服务日志无持续 panic/error | `journalctl -u aims-sso -u trae-checkin` 无持续异常 | |
| J4 | P1 | 记录回滚路径 | 数据库备份、旧二进制、旧静态目录、旧 nginx/frpc/Caddy 配置均存在且可恢复 | |

---

## 4. 测试执行记录

> 执行时间：2026-12-20（DNS 生效、Caddy 证书签发后）。
> 自动化 API 用例：126 项通过、0 项失败；另有浏览器 UI、CLI、定时任务审计专项验证通过。

### 4.1 自动化 API 测试结果

| 范围 | 结果 | 说明 |
| --- | --- | --- |
| A1–A3、A5 基础连通性 | 通过 | 三站点 HTTPS 200；health 正常；HTTP 自动跳转 HTTPS；管理端 HTML 正常 |
| B1、B4、B5、B6 门户与迁移 | 通过 | admin 登录、无邮箱、可见两个应用；迁移数据正确；登出失效；可申请应用列表正确 |
| C3、C4、C5、C6、C7、C8 OAuth 与令牌 | 通过 | PKCE 换取令牌、refresh 轮换、旧 refresh 重放撤销令牌族、登出后 refresh 失效、userinfo、access check、introspect 均通过 |
| D1–D5、D7–D18 管理端 API | 通过 | 概览、用户搜索/详情、禁用/启用、强制下线、会话下线、应用 CRUD/编辑/轮换密钥/批量授权/删除、访问申请审批、审计查询/详情/导出、设置、step-up、系统应用与 admin 保护均通过 |
| E1–E8 权限模型 | 通过 | 默认应用授权、`default_accessible=false` 不默认授予、撤销/恢复实时生效、禁用用户实时拒绝、访问申请批准/拒绝均通过 |
| F1、F2、F5、F7、F10 签到改造 | 通过 | 签到 SSO 配置、授权码换令牌、`sso/callback`、`/api/auth/me`、refresh 代理、账号/任务操作审计、outbox 归零、普通 GET 不审计均通过 |
| G3、G4、G6 审计幂等/脱敏/GET 不审计 | 通过 | 重复 event_id 幂等；detail 敏感键脱敏为 `[REDACTED]`；管理端普通 GET 不新增 sso 审计 |
| I1–I6 安全保护 | 通过 | CORS 仅允许管理端 Origin；错误客户端凭证 401；保留用户名 `admin` 拒绝注册；注册关闭拒绝；step-up 强制；不存在资源 404；登录限流 429 |
| D6 发送重置密码邮件 | 通过（接口） | 接口返回 200；收件人为测试假邮箱，未验证真实收件箱投递 |
| H1–H4 CLI | 通过 | 见 4.2 |

### 4.2 CLI 重置专项结果

| 用例 | 结果 | 证据 |
| --- | --- | --- |
| H1 `admin reset-access` | 通过 | 输出“共授予 2 个应用（含门户管理应用）”；`admin_grants=2`；写入 `cli.admin.reset_access` 审计 |
| H2 `admin reset-password` | 通过 | 旧密码 401、新密码 200；重置后 `refresh_tokens=0`、原有大量会话被清理；写入 `cli.admin.reset_password` 审计 |
| H3 `admin reset-all` | 通过 | 上一轮密码 401、最终密码 200；`admin` 可见 `trae-checkin,aims-patrol`；`grants=2`、`disabled=false`；写入 `cli.admin.reset_all` 审计 |
| H4 重置后登录管理端 | 通过 | 最终密码登录门户返回两个应用；OAuth PKCE 换取管理端令牌正常 |

> 最终 `admin` 密码以部署交付消息中的 CLI `reset-all` 输出为准，不写入本文档。

### 4.3 浏览器 UI 验证结果

| 用例 | 结果 | 证据 |
| --- | --- | --- |
| 门户 admin 登录 | 通过 | 登录后进入 `/account`，显示 `trae-checkin` 与“门户管理”两个应用；无邮箱验证横幅 |
| 管理端 PKCE 登录与页面 | 通过 | 从门户会话自动完成管理端 OAuth 登录；概览/用户/应用/访问申请/审计日志/设置页面均正常加载数据 |
| 管理端 step-up 弹窗 | 通过 | 设置页点击“公开注册”开关弹出“二次验证”密码框；取消后开关恢复，未产生变更 |
| 签到应用 SSO 与刷新 | 通过 | 访问签到页自动通过门户 SSO 登录并显示 admin；刷新页面后仍保持登录、无需输入密码；页面 `localStorage`、`sessionStorage` 均为空 |
| 管理端刷新静默授权 | 通过 | 从门户直接打开管理端自动完成授权，无重复跳转或登录循环 |

### 4.4 定时任务与审计 outbox 专项

| 用例 | 结果 | 证据 |
| --- | --- | --- |
| F6 定时任务执行审计 | 通过 | 创建到期任务（使用无效 Trae 凭据）后调度器触发：`task.scheduled_run` 审计 `outcome=failure`、`actor_type=system`、`trigger=scheduler`、`status=failed` |
| F6 通知审计 | 通过 | `task.notify` 审计 `outcome=success`、`email_status=sent`、`recipient_count=1` |
| F7 outbox | 通过 | 事件上报后 `/api/health` 的 `audit_outbox_pending=0`；MongoDB `audit_outbox` 无未发送记录 |
| 清理 | 通过 | 测试任务、账号、测试用户、测试应用均已删除；`CLEANUP_OK` |

### 4.5 服务端与数据库检查

| 用例 | 结果 | 证据 |
| --- | --- | --- |
| A4 服务状态与证书 | 通过 | `aims-sso`、`trae-checkin`、`nginx`、`frpc_app` 均 active；Caddy 成功为 `patrol.aims.nevermonarch.cn` 签发证书；三站点 HTTPS 200 |
| G5 审计索引与 TTL | 通过 | `audit_occurred_at_ttl` 索引 `expireAfterSeconds=15552000`（180 天） |
| B4 迁移结果 | 通过 | `clients=2`（`trae-checkin`、`aims-patrol`）；存量用户保留并已授予 `trae-checkin`；仅 `admin` 有 `aims-patrol`；系统应用 `is_system=true`、`default_accessible=false` |
| J3 日志检查 | 通过 | `journalctl` 未见持续 panic/error；测试期间仅命中过限流（预期行为） |
| J4 回滚路径 | 通过 | 数据库/配置/旧二进制备份在 `/var/backups/aims-portal-v3-20261220-194049`；公网 Caddyfile 备份在 `Caddyfile.bak.portal-v3-20261220-194050`；旧静态目录保留 `static.old-*` |

### 4.6 未执行或仅部分验证项

| 用例 | 状态 | 原因 |
| --- | --- | --- |
| B2、B3 存量普通用户登录 | 未执行（跳过） | 无存量普通用户密码；已通过数据库与迁移结果确认存量用户保留且获得 `trae-checkin` 授权 |
| C10 浏览器等待 15 分钟 access token 过期自动刷新 | 部分验证 | 已验证 refresh_token 轮换、签到后端代理刷新、401 重试逻辑；未实际等待 15 分钟观察浏览器自动刷新 |
| E5 停用 `trae-checkin` 生产应用 | 等价验证 | 为避免影响现有签到用户，使用测试应用验证停用/启用与实时校验逻辑，未实际停用生产 `trae-checkin` |
| I7 全量限流 | 部分验证 | 已验证登录 429、step-up 限流 429；未对 token/审计上报接口做压力级限流测试 |
| D6 邮件真实收件箱投递 | 部分验证 | 接口返回 200，调度通知邮件 `email_status=sent`；测试邮箱为 `example.com`，未验证真实收件箱 |


## 5. 测试数据清理

- 删除测试应用 `patrol-test-app`（若测试中创建）。
- 删除测试用户 `patrol-test-*` 及其授权、会话、refresh token。
- 确认注册开关恢复为测试前状态。
- 如执行了 CLI 重置，以最终输出的 `admin` 密码为准并交付给管理员。
- 清理本机临时测试 cookie/token 文件（位于系统临时目录，不在项目仓库内）。
