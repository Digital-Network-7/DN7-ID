# 内部应用 SDK

[接入指南](应用接入指南.md) · [接口索引](接口索引.md) · [在线文档](https://id.dn7.cn/docs?type=internal) · [浏览器源代码](../sdk/browser/index.ts) · [Rust SDK](../sdk/rust) · [Rust 后端示例](../examples/dn7-internal.rs)

## 应用身份与用户委托

本页对应 DN7-ID 同步发布的登录 SDK。跨应用服务采用[独立 HTTP 协议](protocol/application-identity.md)。另见[服务发现](protocol/service-discovery.md)、[委托](protocol/user-delegation.md)、[事件流](protocol/application-events.md)和[迁移说明](protocol/migration-0.1.14.md)。不要用登录 SDK 的用户访问令牌访问其他服务。

## 版本和安装

浏览器端强制使用 [DN7 ID 在线 SDK](https://id.dn7.cn/dn7-id.js)，运行时仅提供当前版本。版本号与身份服务同步。旧协议请求会被拒绝，已打开的旧页面需刷新。后端推荐使用 [Rust SDK](../sdk/rust)，仍可独立实现下文的应用协议。已有后端可以固定满足需求的历史版本。参见 [Drive 和 Distribution 迁移清单](内部应用迁移.md)。

```html
<script defer src="https://id.dn7.cn/dn7-id.js"></script>
<script defer src="/auth.js"></script>
```

前端 TypeScript 工程把 [dn7-id.d.ts](https://id.dn7.cn/dn7-id.d.ts) 放入类型目录。使用 React 时通过 `DN7ID.react(React)` 取得 `useDN7ID(options)`、`useCustomLogin(options)` 和 `useSession()`。前两者在组件挂载后返回实例，初始值为 null。请保持 options 引用稳定。组件卸载自动清理。无框架网页也可直接调用。

- `DN7ID.init({start,complete,container})` 创建统一客户端，支持 `silent()`、`login()`、`register()`、`logout()`、`officialLogout()`、`retryLogout()`、`close()` 和 `destroy()`。container 用于官方小窗。`subscribe` 配合 `getSnapshot` 观察本应用的状态变化。
- `DN7ID.create` 专门提供小窗与静默确认，`DN7ID.custom` 绑定应用提供的表单和官方 DN7 Verify。SDK 通过系统语言提供提示。宿主可用 `DN7ID.error(error)` 将异常转换成 reason 与 message。
- 复制 [CI 检查脚本](../sdk/check-browser.mjs) 到内部应用，用 `node check-browser.mjs index.html src` 检查浏览器代码。检查覆盖官方脚本引用、直接调用私有认证端点、前端存放应用密钥等常见集成错误。静态检查不承担鉴权。浏览器中的 SDK 版本和协议标记可被复制，服务端会独立检查应用凭据、用途、精确来源、请求时效和会话归属。
- 浏览器只持久记录“待重试”或“已换号”提示。待重试提示包含独立随机的退出标记，不含账号、会话键、回执或令牌。同源标签页使用 BroadcastChannel 和存储事件。请将应用会话实际状态保存在服务端，第三方 Cookie 不可用时可由用户主动选择官方确认。

### 可选 Rust SDK

```toml
# .cargo/config.toml
[registries.dn7]
index = "sparse+https://id.dn7.cn/sdk/cargo/"
```

```toml
# Cargo.toml
[dependencies]
dn7-id-sdk = { registry = "dn7", version = "=0.1.14", features = ["axum"] }
```

使用 Rust 1.90 及以上版本，无需 Axum 时省略 features。历史后端版本保留在只读索引。此地址不接受发布或管理请求。无需 crates.io 上的同名包、npm 包或额外凭据。

| 功能 | SDK 接口和约束 |
| --- | --- |
| 应用初始化 | 每个应用复用一个 `Client::new`。仅测试时用 `Client::local` 指定回环签发方。所有地址来自可信配置。 |
| 登录 | 浏览器用 `start_login`、`finish_bound_login`。官方跳转用 `authorization_ticket`、`finish_bound_redirect`。两种方式都先用 `bind_login` 绑定。后端保存 Pending，交付页面的只有 descriptor 或授权地址。 |
| 业务授权 | 每个受保护的业务请求创建一次 `client.request(&session, Activity::Passive)`，调用 `identity()`。真实交互才用 UserAction，单次请求内合并重复检查。 |
| 资料与目录 | 在该请求上调用 `profile`、`nickname`、`avatar`、`contact`、`account_link`。账号中心返回时一次性校验 `PendingReturn::finish`。全量目录用 `groups`，离线应用准入用 `access`。 |
| 存储与刷新 | 实现 `Store` 的 load 与原子 replace。使用 `managed` 获取最新凭据后继续鉴权。同一会话跨实例串行刷新，无并发重放宽限期。刷新前记录租约，成功后按版本交换。响应丢失时禁止重复消费旧刷新令牌。原访问令牌到期且刷新结果不明时返回 `Uncertain`，需重新登录。 |
| 观察、撤销、退出 | `watch` 仅返回是否变化。`revoke` 撤销访问令牌。整页退出推荐 `end_session_ticket` 并校验回调 state。保留 `logout_confirmation` 与 `end_session`。自定义退出使用 `suspend_logout`、`complete_logout`。 |
| Webhook 与补拉 | 签名使用 `Webhook::verify` 和请求原始字节。`events` 补拉，`profile.updated` 对应 ProfileUpdated，`process_event` 调用应用的 Inbox 事务处理后回执。也可独立调用 `acknowledge`。注销事件须提供真实清理结果。 |
| 后端退出通知 | `backchannel` 核验退出 JWT 并调用 Inbox，按 jti 幂等消费，只撤销对应 sid。 |
| 可选 Axum 提取器 | 中间件从本站 HttpOnly Cookie 解析本地会话键，执行 `axum::authorize`，成功后把 Authenticated 放进当前请求扩展。 |

Session、Stored、Pending 和 PendingLogout 仅供应用后端加密保存。不得记录到日志或序列化到浏览器响应。只有确认的会话失效才能清理本地凭据，超时或服务异常时停止本次操作并保留可恢复的记录。可参考[真实服务联调](../sdk/contract/tests/service.rs)。

## Rust SDK 的登录事务与故障处理

应用后端为每个访客会话生成独立的 32 字节随机绑定值。只从本站 HttpOnly Cookie 对应的服务端记录读取，拒绝使用页面提交的值。发起与完成浏览器 SDK 操作时检查应用来源和 CSRF。`LoginStore::insert` 按 SDK 给的键原子写入，已存在时拒绝覆盖，到期时间为 `Pending::expires_at()`。`take` 原子读取并删除，所有实例共享同一数据源。

1. 在 `start_login` 后调用 `bind_login`。页面只接收 descriptor。拿到回执后调用 `finish_bound_login`，将原浏览器绑定值、request 和 receipt 一起验证。
2. 整页登录用 `authorization_ticket`，同样先绑定。只交付 `/authorize?request=…` 地址。回调向 `finish_bound_redirect` 提交不含问号的原始查询串。重复字段、过期或已消费的记录均拒绝。直接使用 `authorization` 时，URL 会带公开的 Client ID。自行使用低层 `finish_login` 和 `finish_redirect` 须实现等效的原子绑定。
3. 成功后实时内省，再按原访客会话版本建立业务会话并换发新的 Cookie。并发完成时只允许一笔替换，旧回调不能覆盖新账号。登录请求有效 10 分钟，浏览器请求有效 5 分钟，回执有效 60 秒。
4. 正式内部应用整页退出用 `end_session_ticket(&session, &registered_callback)`。确认原登录、来源及 CSRF，先暂停该业务会话。后端向 `/logout` POST 已签发的 ID 令牌提示、退出回调、应用 ID 和随机 state。只把 `/logout/confirm?request=…` 发给浏览器。应用把 pending 与原业务会话版本绑定 5 分钟，回调时一次性取出并执行 `verify_query`。仅清理对应版本，已换号时保留新登录。两种整页票据只接受固定签发方返回的单一 303 票据地址。
5. `Stored::expiring(session, deadline)` 的 deadline 为应用的绝对过期时间（Unix 秒）。采用不超过 30 天的存储期限，按 `expires_at()` 设置 TTL，更新令牌不续期。兼容构造器 `Stored::new` 默认取 30 天上限。`managed` 按需清理到期记录。无原生 TTL 的存储须定期调用 `cleanup_expired`，只有版本仍相符才可删除。

| SDK 返回 | 业务处理 |
| --- | --- |
| `AccessDenied` | 返回 403 并显示无权限。包括 `invalid_grant` 携带 `dn7_reason=access_denied`，不循环发起登录。 |
| `Inactive` | 返回 401。停止使用已失效的登录凭据。 |
| `Unavailable` | 返回 503 并保留会话。发现文档与预设不匹配、JWKS 获取失败或服务中断时拒绝本次操作。 |
| `Uncertain` | 刷新结果不明时绝不再次提交原刷新令牌。在原访问令牌有效期间须继续实时内省。到期后 `requires_login()` 为真，返回 401 并重新登录。 |

`client.discover().await` 可在启动时预检。首次携带凭据的请求和票据请求会自动检查内部签发方、固定端点、授权码、PKCE S256、签名算法、认证方式和退出能力。请求始终使用本地预设的地址，不跟随发现文档替换端点。发现文档与 JWKS 分别缓存 5 分钟，并发刷新合并，失败后冷却 5 秒。紧急撤下公钥时在各实例可信运维路径调用 `client.clear_jwks_cache().await`，刷新失败时不使用过期公钥。取得有效密钥集后再判断签名是否匹配。参考[发现规范](https://openid.net/specs/openid-connect-discovery-1_0.html)、[RP 发起退出规范](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)及 [OAuth 安全最佳实践](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1)。

## 在创建登录事务前预检

从用户不可控的服务端配置构造 `Client`。调用 `preflight` 时会先核对发现文档，用 HTTP Basic 认证当前凭据。只在初始化、配置变更或手动检查时调用。调试环境使用 `Preflight::debug()`，正式凭据使用 `Preflight::production()`。两种凭据的配置独立，调试回调必须是已登记的 HTTPS 本机或局域网地址。

```rust
let mut config = dn7_id_sdk::Preflight::production();
config.post_logout_redirect_uri = Some(&registered_logout_callback);
config.webhook = Some("https://drive.dn7.cn/hooks/dn7");
config.backchannel_logout_uri = Some("");
let report = client.preflight(config).await?;
if !report.is_match() { return Err(dn7_id_sdk::Error::Configuration); }
```

省略字段跳过检查，空字符串检查该项是否未配置。报告按项返回布尔值。`InvalidClient` 表示应用或凭据不可用。`Unavailable` 应留待稍后重试。成功只说明登记值匹配，仍需独立确认通知能送达。参见[接口参数](接口索引.md#内部应用预检)。

## 整页回调和同步

`LogoutState`、`PendingReturn`、`PendingFallback` 与登录的 `Pending` 都提供 `state()` 和 `expires_at()`。按「发起浏览器会话 + 用途 + state」隔离并行回调，截止时间使用 Unix 秒，不得晚于应用会话。一次性取出，核对实际回调路由，再用对应的方法完成。不要记录原始查询串。

整页登录、账号管理或官方退出完成后，在业务后端核对回调并提交会话变更，再在返回页运行以下代码。`renderStatus` 和 `showRetry` 由应用实现。

```js
const client = DN7ID.init({
  start: '/auth/dn7/start', complete: '/auth/dn7/complete',
  sessionStatus: '/auth/dn7/status'
})
// 本站后端已核实回调并更新会话后执行
const result = await client.syncSession()
if (result.status === 'complete') renderStatus(client.getSnapshot())
else showRetry()
```

`sessionStatus` 可以是应用同源 HTTPS 路径或请求自己后端的函数。路径使用 POST、空 JSON 对象和本站 Cookie。接口仅从业务服务端读取当前会话，验证来源，响应设置 `Cache-Control: no-store`。返回 `{"status":"signed_in"}`、`signed_out`、`pending` 或 `session_changed`。暂停时可附原 `logout_tag` 供重试。禁止用 URL 参数、浏览器缓存或回调页自报的身份决定结果。不要把令牌放进状态响应。

`client.syncSession()` 和 `form.syncSession()` 仅更新界面及同源标签页。`complete` 表示已读取，具体状态看 `getSnapshot()`。`failed`、`busy` 和 `cancelled` 不覆盖已有状态。登录变化后，重新取得当前视图的退出标记。状态不能代替服务端鉴权，浏览器语言仍跟随系统设置。

## 自定义全域退出

若网络中断，且后端已暂停该次登录，用户可明确选择官方确认。仅接受带 CSRF 的 POST。后端凭本站 Cookie 确定记录，核对原有 `logout_tag` 后调用以下方法。

```rust
let hosted = client.fallback_logout(&store, &key, logout_tag, &registered_logout_callback).await?;
// 按浏览器和 state 保存 hosted.pending，仅向浏览器返回 hosted.url。
// 在登记的回调路由原子取出 saved 后提交原始查询串（不含问号）。
client.complete_fallback_logout(&store, &key, saved, raw_query).await?;
```

只允许正式内部应用沿用签名提示和原会话，最长 5 分钟，本地会话先到期时取较短者。无须调用 `managed` 或重新使用刷新令牌。未暂停、仍在续期、回调过期、版本变化和确认取消都不能清除新登录。若后端没有收到原请求，先按原标记重试暂停。不得以状态未知为由恢复访问。

所有正式内部应用登录方式均可使用，包括静默登录。适用范围与正式浏览器来源一致，调试应用及授权应用不能发起。仅结束当前浏览器的 DN7 ID 会话和关联内部应用会话。其他浏览器、身份组授权、独立业务 API 密钥和记住的登录名保持原状。

```js
const routes = {
  start: '/auth/dn7/start',
  complete: '/auth/dn7/complete',
  logoutTag: appSession.logout_tag,
  onLocalLogout: () => clearPrivateView()
}
async function logout() {
  const result = await DN7ID.logout({
    ...routes,
    confirm: () => showLogoutConfirmation()
  })
  if (result.status === 'pending') showRetryButton(result.message)
  if (result.status === 'session_changed') showLoginButton()
  if (result.status === 'complete') showSignedOut()
}
const retry = () => DN7ID.retryLogout(routes)
```

在渲染已登录页面时，应用后端把 `Stored::logout_tag()` 作为 `appSession.logout_tag` 传给页面。独立实现时每次建立应用会话都要重新生成随机 UUID v4，刷新令牌时保持不变。标记只用来比较，严禁用它查询会话或代替登录、来源和 CSRF 校验。用户换号时重新初始化页面实例。重试使用第一次点击时的标记。

示例中的界面函数由应用提供。弹窗应说明“将退出此浏览器中的 DN7 ID 和全部内部应用。授权应用可能仍保持登录，其他设备不受影响。”回调返回 true 才会执行。应用已明确取得确认时可改传 `confirmed:true`。不再弹出 ID 确认页或要求另一次身份验证。也可调用统一客户端或自定义表单的 `logout` 和 `retryLogout`。小窗实例 `DN7ID.create(...).logout()` 保留官方确认。

1. 当前页先取消未完成的登录和观察，清理隐私界面。应用后端收到 `{action:"logout",ui:"custom",logout_tag,retry}` 后核验来源和 CSRF，经本站安全 Cookie 确定会话，再调用 `client.suspend_logout(&store, key, logout_tag, retry)`。标记不匹配时返回 `{"status":"session_changed"}`，不改新会话。匹配时原子暂停原会话，阻断后续访问。用 Basic 和表单调用 `/api/v1/app/browser`，提交 action=logout、ui=custom、redirect_uri、token。可附上同一应用的 id_token_hint 来确认旧会话已结束，不能靠它单独结束活跃会话。
2. 后端返回 ID 下发的描述，包含 `origin`、`action`、`ui`、`debug=false`、`request`、`expires_in=60`。SDK 自动携带 ID 专属 Cookie 访问 `/api/v1/auth/direct/logout`。此接口仅返回 60 秒的一次性回执。延迟的退出响应不会改写新登录的 Cookie。
3. 业务后端通过 `/api/v1/app/browser/result` 兑换并核对用途。`signed_out` 和 `already_ended` 均为 ended=true。`session_changed` 为 ended=false，须保留新登录。后端向页面返回 `{"status":"complete","reason":"signed_out"}`，按实际结果替换 reason。仅在原会话版本仍然匹配时落库，重试或迟到结果不得清理新会话。
4. 结果不确定时返回 `pending`，禁止自动重新登录。网络中断前若请求尚未到达业务服务器，应立即隐藏前端数据，恢复网络后由用户主动重试。服务器对已完成尝试保留短时幂等记录。只有原尝试能续办。用户可改走官方确认，禁止自动二次弹窗。用户主动重新登录时用 `client.login()` 或 `form.init('login', true)`，分配新会话键。
5. `session_changed` 只退出旧应用会话，等待手动登录。调试环境必须实现 onLocalLogout 通知业务后端清理调试会话，清理失败时抛出错误或返回 false。仅在成功后返回 `local_only`。授权应用只处理本站退出。

## 选择接入方式

| 页面 | 接口 | 登录体验 |
| --- | --- | --- |
| 公开页 | `DN7ID.create(...).init({silent:true})` | 有统一登录时建立应用会话，其余情况继续访问公开内容 |
| 受保护页 | `DN7ID.create(...).init({protected:true})` | 先静默检查，必要时打开官方 iframe |
| 自定义登录和注册 | `DN7ID.custom(...)` | 应用提供输入框，ID 提供 DN7 Verify，已登录时先复用会话 |
| 其他域名或需要恢复账号 | 业务后端发起顶层授权码流程 | 在 ID 官方页面处理 |

正式应用须在 HTTPS 的 `dn7.cn` 或其子域顶层打开，并登记同源的完整登录回调。身份服务域 `id.dn7.cn` 不可作为应用域。协议、主机和端口必须全部匹配。身份服务按启用状态、客户端版本与精确回调复核每一步。授权应用只接入自己的 OIDC 签发方。

## 使用自定义表单

内置于同一个 [dn7-id.js](https://id.dn7.cn/dn7-id.js)，不需要其他运行库。应用后端先准备下文的两个同源接口。输入框放在业务页面，验证组件由 ID 脚本在指定的空容器内渲染。验证组件没有换肤参数。浏览器直接向 ID 提交验证信息，ID 设置本域 HttpOnly、Secure、SameSite=Lax Cookie，应用只收到一次性回执。

**信任边界**　应用页面中的脚本有能力读取用户输入。仅登记自己完全控制的站点。请禁用表单日志、第三方统计和会话回放，禁止把密码与验证码发送给业务服务器、写入存储或放在 URL 中。需要隔离凭据时请使用官方小窗或顶层登录。页面 CSP 应为 `script-src` 和 `connect-src` 允许 ID 正式来源。组件使用内置样式及 `data:` 图片与音频。启用严格样式策略时，在加载 SDK 的脚本标签上带上每次响应独立生成的随机 nonce，并在 `style-src` 中允许相同的 nonce。组件只对自身样式复用它。

```js
const login = DN7ID.custom({
  verify: document.querySelector('#dn7-verify'),
  start: '/auth/dn7/start',
  complete: '/auth/dn7/complete',
  fallback: () => location.assign('/auth/login'),
  remember: () => document.querySelector('#remember').checked,
  onChange(state) {
    // 仅在 ready 时启用密码与通行密钥按钮。
    renderLoginState(state)
    if (state.status === 'complete') location.replace('/')
  }
})
await login.init()
```

业务页面需在 SDK 加载完成后运行示例，使用真实的容器和登录状态处理函数。原生表单与 React 组件见[在线示例](https://id.dn7.cn/docs?type=internal#modes)。React 卸载时调用 `destroy()`。不要同时挂载多种自动登录流程。

| 状态或操作 | 处理方式 |
| --- | --- |
| `checking`、`verify` | 等待自动检查、点击或图形与音频验证。保持验证容器可用，组件移除后重新挂载。 |
| `ready` | 密码入口调用 `login.login({login, password, remember})`。登录名可填用户名、数字 ID 或邮箱。仅当用户主动勾选过记住我时，`hint` 才可能带用户名。 |
| 通行密钥 | 登录名使用 `autocomplete="username webauthn"`。按钮调用 `login.passkey()`。仅正式应用使用相关来源，RP ID 不变，`/.well-known/webauthn` 只发布有效的正式来源。平台不支持时保留官方入口。 |
| `second`、`mail_check` | 分别输入验证器或邮箱的六位数字字符串，调用 `login.code(value)`。返回原状态和错误提示时允许重试。管理员强制二次验证，普通用户沿用密钥设置和风险判断。 |
| 注册 | 切换到 `login.init('register')`。用户阅读条款后主动同意。就绪后提交 `login.register({username,nickname,password,confirm,accepted,remember})`。 |
| `emailRequired` 或填写了可选邮箱 | 先调用 `login.sendEmail(email)`。收到 `email_sent` 后，注册参数附加相同的 `email` 和 `email_code`。更换邮箱或重发前重新初始化。 |
| `official_required` | 调用 `login.official()` 从业务后端重新发起官方登录。恢复码、撤销注销和账号安全操作留在 ID。找回、申诉、协议和隐私地址见 `login.links`。 |
| `complete`、`access_denied` | 前者说明业务服务器已接受回执并完成处理。后者停止自动登录，提示无权限。 |
| `failed`、`expired`、`cancelled` | 展示 message，允许用户主动重新开始。不要静默重发凭据或重复核销。 |

### 本机和局域网 HTTPS 调试

启用[调试凭据](应用接入指南.md#本地调试)，登记可被浏览器信任的本机或私网 HTTPS 回调。使用真实 DN7 ID 和独立的调试凭据。无需本地账号。`init()` 返回 `local_confirmation`，在按钮点击时调用 `confirmLocal()` 或点击 DN7 Verify。ID 顶层窗口列出应用和完整回调，确认后才接入已有会话或允许继续在业务表单输入。请保留窗口到登录完成，调试许可仅由 ID 页面持有。

回调指向局域网设备时，普通授权页和自定义确认窗口均显示私网提示。请核实当前网络、目标设备及完整回调地址。跨站调试不依赖第三方 Cookie，不允许静默认证、iframe、全域退出、相关来源通行密钥或观察票据。浏览器屏蔽弹窗、切断 opener 或要用通行密钥时，点击 `official()` 走顶层授权。调试退出只撤销本地令牌。调试应用与父应用必须同时有效。

## 使用官方小窗

应用负责弹窗外壳、遮罩、开关、焦点和动画。SDK 把 iframe 放在指定容器，DN7 ID 提供应用标识与认证表单。以下 `/auth/…` 路径由应用实现。把脚本按顺序放到页面中。使用 CSP 时，为 `script-src`、`frame-src` 和 `connect-src` 按需允许 `https://id.dn7.cn`。

```html
<dialog id="identity" aria-label="DN7 ID">
  <button id="dismiss" type="button">关闭</button>
  <div id="dn7-form"></div>
</dialog>
<button id="login" type="button">登录</button>
<button id="signup" type="button">注册</button>
<button id="logout" type="button">退出</button>
<p id="feedback" role="status"></p>
<script defer src="https://id.dn7.cn/dn7-id.js"></script>
<script defer src="/identity.js"></script>
```

已登录页面由本站后端在 `body` 上设置 `data-csrf` 与 `data-logout-tag`，输出时按 HTML 属性上下文转义。本站 `/auth/logout` 只能接受 POST，拒绝 GET。验证来源、CSRF、本站会话和原登录标记后才暂停该次登录，随后由后端创建一次性官方确认链接。ID 返回时使用单独登记的回调路由。

应用服务端按当前页面设置 `<body data-guest="true" data-protected="false">`，按业务状态显示相应按钮。以下为 `/identity.js`，各框架也可在挂载后创建实例、卸载时调用 `client.destroy()`。

```js
const shell = document.querySelector('#identity')
const page = document.body.dataset
function update({status}) {
  if (status === 'complete') location.reload()
  if (status === 'access_denied') document.querySelector('#feedback').textContent = '当前账号无权访问'
  if (status === 'failed') document.querySelector('#feedback').textContent = '操作未完成，请稍后重试'
}
const client = window.DN7ID.create({
  container: document.querySelector('#dn7-form'),
  start: '/auth/dn7/start',
  complete: '/auth/dn7/complete',
  async fallback({action, screen_hint}) {
    if (action !== 'logout') {
      location.assign('/auth/login?screen_hint=' + encodeURIComponent(screen_hint || 'login'))
      return
    }
    // 页面上由本应用后端注入的 CSRF 值和原登录标记
    const {csrf, logoutTag} = document.body.dataset
    if (!csrf || !logoutTag) throw Error('请刷新应用后重试')
    const response = await fetch('/auth/logout', {
      method: 'POST', credentials: 'same-origin', redirect: 'error', cache: 'no-store',
      headers: {'Content-Type':'application/json', 'X-CSRF-Token':csrf},
      body: JSON.stringify({logout_tag:logoutTag})
    })
    if (!response.ok) throw Error('未能发起退出')
    const exit = await response.json()
    const url = new URL(exit.url)
    if (url.origin !== 'https://id.dn7.cn' || url.pathname !== '/logout/confirm' ||
        url.username || url.password || url.hash || !url.searchParams.get('request')) {
      throw Error('无效的退出确认地址')
    }
    location.assign(url.href)
  },
  onOpen() { shell.showModal() },
  onClose() { shell.close() },
  theme: {'--dn7-accent':'#265cde', '--dn7-radius':'12px'},
  isGuest: () => page.guest === 'true',
  saveWatch: '/auth/dn7/watch/save',
  checkWatch: '/auth/dn7/watch/check',
  onWatchResult: update
})
shell.addEventListener('cancel', e => { e.preventDefault(); client.close() })
document.querySelector('#dismiss').onclick = () => client.close()
document.querySelector('#login').onclick = () => client.login().then(update)
document.querySelector('#signup').onclick = () => client.register().then(update)
document.querySelector('#logout').onclick = () => client.logout().then(update)
if (page.guest === 'true') {
  client.init(page.protected === 'true' ? {protected:true} : {silent:true}).then(update)
}
```

公开页自行决定是否调用 `init({silent:true})`。默认 `init()` 跳过检查。受保护页的 `init({protected:true})` 先静默检查，需要交互时用同一个请求打开小窗。应用后端始终负责保护数据。已有本地登录的页面无需发起静默登录。跨标签页切换账号后，旧页面保留原身份，停止受保护操作，等待用户主动刷新或重新登录。

- `login()`、`register()`、`logout()` 直接发起交互。通行密钥需要浏览器支持，父页应允许 ID 使用 `publickey-credentials-get`。小窗还提供独立登录入口。找回、申诉和安全管理在新标签页打开。此小窗流程需要在 ID 内确认，父窗口不能代为提交。应用自定义确认请用上文的 DN7ID.logout。
- `onOpen({action})`、`onClose({action})` 管理外壳。SDK 自动更新 iframe 高度并通知 `onResize(height)`，单位为像素。建议应用设置容器宽度及最大高度，窄屏允许滚动。例 `#identity{width:min(94vw,460px)} #dn7-form iframe{max-height:80dvh}`。
- `close()` 取消当前尝试并停止观察，`destroy()` 同时停用实例。已经送到服务器的操作无法通过关闭页面撤销。
- `init()`、`login()`、`register()`、`logout()` 返回 Promise，结果仅含 `status`。成功为 `complete`，跳过为 `skipped`，未登录或需要交互分别为 `login_required` 和 `interaction_required`。公开页可保持访客。取消为 `cancelled`，拒绝为 `access_denied`，两者均不自动重试。
- 交互请求无法建立、小窗 15 秒未就绪或用户选择独立登录时，调用一次 `fallback({action,screen_hint})`，返回 `fallback`。请沿用独立的顶层登录或退出确认流程。应用须在顶层回调失败时显示结果，避免回到自动发起页形成循环。未配置回退、回退失败、公开页检查异常或提交回执后换码失败均返回 `failed`。

## 应用后端接口

SDK 对同源路径使用 JSON POST、本站 Cookie，拒绝重定向。确认调用来源、防跨站请求伪造，并将每次尝试绑定到发起者的本地会话。需要自定义请求头时可将路径换成接收同一参数对象的异步函数。以下 ID 后端端点仅由应用服务器调用，使用 HTTP Basic 和表单 POST。

自定义登录的后端参数为 `action=login`、`ui=custom`、`screen_hint=login` 或 `signup`。自定义请求不接受 `dn7_watch=true`，需要观察时由 `DN7ID.create` 在访客页单独发起。其余授权码和 PKCE 参数与小窗相同。只将 `{action,ui,origin,request,debug,expires_in}` 交给页面。后端不能直接信任前端指定的回调、用户 ID、调试标志或凭据。确认业务后端和登录请求同源，防止 CSRF。回执仅在原访客会话中一次性兑换。应用必须按服务器端实际保存的状态决定能否创建业务会话。详见 [Rust 示例](../examples/dn7-internal.rs)。

以下为 `DN7ID.create` 的小窗与静默流程，步骤 3 的核销规则也适用于自定义登录。

1. `start` 接收 `{action,screen_hint,silent,dn7_watch}`。后端向 ID 的 `/api/v1/app/browser` 提交 `action` 和已登记的 `redirect_uri`。登录另传 `response_type=code`、`scope=openid`、`screen_hint=login` 或 `signup`、一次性 `state`、`nonce`、`code_challenge` 和 `code_challenge_method=S256`。需要观察才加 `dn7_watch=true`。退出另传当前用户在该应用的访问令牌 `token`。返回给 SDK 的字段仅为 `{action,origin,request,frame}`，有效 5 分钟。服务端保存请求与原会话、PKCE verifier、用途和目标的对应关系。
2. SDK 用 `POST https://id.dn7.cn/api/v1/auth/silent` 发送请求号和当前 SDK 协议标记，或加载 `https://id.dn7.cn/embed/login?request=…`、`/embed/logout?request=…`。小窗双向核对精确来源、窗口、请求与消息类型。完成时只交付一次性回执。
3. `complete` 接收 `{request,receipt}`。函数形式还提供 `action` 与 `silent` 供界面使用。服务端按保存的用途和会话校验，再于 60 秒内向 `/api/v1/app/browser/result` 提交 `request` 和 `receipt`。登录结果核对 `action`、`state`、`iss`，用 `code` 走[原有换码、验签和鉴权流程](应用接入指南.md)。静默登录落地前原子检查访客状态，禁止覆盖已有账号。小窗退出核对 `action=logout` 和 `ended=true` 后清理对应会话。成功返回 `204` 或 `{"status":"complete"}`。拒绝返回 `{"error":"access_denied"}`。客户端密钥、授权码、令牌和用户凭据均留在所属服务内。
4. 可选的 `isGuest()` 同步返回当前页是否仍为访客，配合 `saveWatch({dn7_watch})` 和 `checkWatch({})` 使用。全部配置后，公开页可将观察票据交后端原样保管，最长 12 小时。SDK 仅在前台每 25 秒调用一次 `checkWatch`。后端以 Basic 调用 ID 的 `/oauth/watch`，表单字段为 `watch`，返回 `{"changed":true}` 或 `{"changed":false}`。变化后停用旧票据，SDK 重新静默验证，结果通知 `onWatchResult`。观察结果不能作为登录凭证。

## 实时样式

传 `theme` 或调用 `client.setTheme({...})` 替换当前主题，传 `{}` 还原。样式仅保留在当前实例内。小窗独立逐项校验，忽略未知字段与非法值，必要时自动调整文字对比度。

| 变量 | 可用值 |
| --- | --- |
| `--dn7-accent`、`--dn7-surface`、`--dn7-text` | 主按钮背景、输入框背景和文字，限六位十六进制颜色，如 `#234567` |
| `--dn7-radius` | `0px` 至 `24px` 的整数 |
| `--dn7-gap` | `8px` 至 `24px` 的整数 |
| `--dn7-font-size` | `14px` 至 `20px` 的整数，输入框最小 16px |

身份标识、安全提示、验证挑战和退出确认使用 DN7 ID 固定样式。禁止传入 HTML、任意 CSS、外部 URL 或脚本。
