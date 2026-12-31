# 内部应用 SDK

[接入指南](应用接入指南.md) · [接口索引](接口索引.md) · [在线文档](https://id.dn7.cn/docs?type=internal) · [SDK 源码](../web/src/sdk/index.js) · [Rust 后端示例](../examples/dn7-internal.rs)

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

跨站调试不依赖第三方 Cookie，不允许静默认证、iframe、全域退出、相关来源通行密钥或观察票据。浏览器屏蔽弹窗、切断 opener 或要用通行密钥时，点击 `official()` 走顶层授权。调试退出只撤销本地令牌。调试应用与父应用必须同时有效。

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
  fallback({action, screen_hint}) {
    location.assign(action === 'logout' ? '/auth/logout' : '/auth/login?screen_hint=' + screen_hint)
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

- `login()`、`register()`、`logout()` 直接发起交互。通行密钥需要浏览器支持，父页应允许 ID 使用 `publickey-credentials-get`。小窗还提供独立登录入口。找回、申诉和安全管理在新标签页打开。统一退出需用户在 ID 内确认，父窗口不能代为提交。
- `onOpen({action})`、`onClose({action})` 管理外壳。SDK 自动更新 iframe 高度并通知 `onResize(height)`，单位为像素。建议应用设置容器宽度及最大高度，窄屏允许滚动。例 `#identity{width:min(94vw,460px)} #dn7-form iframe{max-height:80dvh}`。
- `close()` 取消当前尝试并停止观察，`destroy()` 同时停用实例。已经送到服务器的操作无法通过关闭页面撤销。
- `init()`、`login()`、`register()`、`logout()` 返回 Promise，结果仅含 `status`。成功为 `complete`，跳过为 `skipped`，未登录或需要交互分别为 `login_required` 和 `interaction_required`。公开页可保持访客。取消为 `cancelled`，拒绝为 `access_denied`，两者均不自动重试。
- 交互请求无法建立、小窗 15 秒未就绪或用户选择独立登录时，调用一次 `fallback({action,screen_hint})`，返回 `fallback`。请沿用独立的顶层登录或退出确认流程。应用须在顶层回调失败时显示结果，避免回到自动发起页形成循环。未配置回退、回退失败、公开页检查异常或提交回执后换码失败均返回 `failed`。

## 应用后端接口

SDK 对同源路径使用 JSON POST、本站 Cookie，拒绝重定向。确认调用来源、防跨站请求伪造，并将每次尝试绑定到发起者的本地会话。需要自定义请求头时可将路径换成接收同一参数对象的异步函数。以下 ID 后端端点仅由应用服务器调用，使用 HTTP Basic 和表单 POST。

自定义登录的后端参数为 `action=login`、`ui=custom`、`screen_hint=login` 或 `signup`。自定义请求不接受 `dn7_watch=true`，需要观察时由 `DN7ID.create` 在访客页单独发起。其余授权码和 PKCE 参数与小窗相同。只将 `{action,ui,origin,request,debug,expires_in}` 交给页面。后端不能直接信任前端指定的回调、用户 ID、调试标志或凭据。确认业务后端和登录请求同源，防止 CSRF。回执仅在原访客会话中一次性兑换。应用必须按服务器端实际保存的状态决定能否创建业务会话。详见 [Rust 示例](../examples/dn7-internal.rs)。

以下为 `DN7ID.create` 的小窗与静默流程，步骤 3 的核销规则也适用于自定义登录。

1. `start` 接收 `{action,screen_hint,silent,dn7_watch}`。后端向 ID 的 `/api/v1/app/browser` 提交 `action` 和已登记的 `redirect_uri`。登录另传 `response_type=code`、`scope=openid`、`screen_hint=login` 或 `signup`、一次性 `state`、`nonce`、`code_challenge` 和 `code_challenge_method=S256`。需要观察才加 `dn7_watch=true`。退出另传当前用户在该应用的访问令牌 `token`。返回给 SDK 的字段仅为 `{action,origin,request,frame}`，有效 5 分钟。服务端保存请求与原会话、PKCE verifier、用途和目标的对应关系。
2. SDK 用 `POST https://id.dn7.cn/api/v1/auth/silent` 发送 `{request}`，或加载 `https://id.dn7.cn/embed/login?request=…`、`/embed/logout?request=…`。小窗双向核对精确来源、窗口、请求与消息类型。完成时只交付一次性回执。
3. `complete` 接收 `{request,receipt}`。函数形式还提供 `action` 与 `silent` 供界面使用。服务端按保存的用途和会话校验，再于 60 秒内向 `/api/v1/app/browser/result` 提交 `request` 和 `receipt`。登录结果核对 `action`、`state`、`iss`，用 `code` 走[原有换码、验签和鉴权流程](应用接入指南.md)。静默登录落地前原子检查访客状态，禁止覆盖已有账号。退出核对 `action=logout` 和 `ended=true` 后清理对应会话。成功返回 `204` 或 `{"status":"complete"}`。拒绝返回 `{"error":"access_denied"}`。客户端密钥、授权码、令牌和用户凭据均留在所属服务内。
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
