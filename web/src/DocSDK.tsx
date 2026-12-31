import {Initializer,RustInstall} from './DocLab'
import rustExample from '../../examples/dn7-internal.rs?raw'
import {Example} from './DocsDemo'
import {AddressList,ClaimsGuide,CodeFlow,Definitions,ErrorGuide,Extensions,SessionGuide,Standards} from './DocGuide'

const vanilla=`<form id="login" method="post">
  <label>账号 <input id="name" autocomplete="username webauthn" required></label>
  <label>密码 <input id="pw" type="password" autocomplete="current-password" required></label>
  <label><input id="keep" type="checkbox">记住我</label>
  <div id="verify"></div>
  <button id="submit" disabled>登录</button>
  <button type="button" id="key" disabled>使用通行密钥</button>
  <button type="button" id="official">使用官方登录</button>
  <p role="status" id="message"></p>
</form>
<script src="https://id.dn7.cn/dn7-id.js"></script>
<script>
const el = id => document.getElementById(id)
const client = DN7ID.custom({
  verify: el('verify'),
  start: '/auth/dn7/start',
  complete: '/auth/dn7/complete',
  remember: () => el('keep').checked,
  fallback: () => location.assign('/auth/login'),
  onChange({status, message, hint}) {
    el('submit').disabled = el('key').disabled = status !== 'ready'
    if (hint && !el('name').value) el('name').value = hint
    el('message').textContent = message || ''
    if (status === 'complete') location.replace('/')
    // Minimal example. For an in-page OTP form see the React example.
    if (['second', 'mail_check', 'official_required'].includes(status)) {
      el('pw').value = ''
      el('message').textContent = '请点击「使用官方登录」重新验证'
    }
  }
})
el('login').onsubmit = async event => {
  event.preventDefault()
  await client.login({login: el('name').value, password: el('pw').value,
    remember: el('keep').checked})
  el('pw').value = ''
}
el('key').onclick = () => client.passkey()
el('official').onclick = () => client.official()
client.init()
</script>`

const react=`import {useEffect, useRef, useState} from 'react'

export function Login() {
  const ui = useRef(null), mount = useRef(null), keep = useRef(null)
  const name = useRef(null), password = useRef(null), code = useRef(null)
  const [state, set] = useState({status: 'checking'})
  useEffect(() => {
    const client = window.DN7ID.custom({
      verify: mount.current, start: '/auth/dn7/start',
      complete: '/auth/dn7/complete', remember: () => !!keep.current?.checked,
      fallback: () => location.assign('/auth/login'),
      onChange(next) {
        set(next)
        if (next.hint && name.current && !name.current.value) name.current.value = next.hint
        if (next.status === 'complete') location.replace('/')
      }
    })
    ui.current = client
    client.init()
    return () => { client.destroy(); ui.current = null }
  }, [])
  const otp = ['second', 'mail_check'].includes(state.status)
  async function submit(e) {
    e.preventDefault()
    if (otp) return ui.current.code(code.current.value)
    if (state.status !== 'ready') return
    const input = password.current
    const pending = ui.current.login({login: name.current.value,
      password: input.value, remember: keep.current.checked})
    input.value = ''
    await pending
  }
  return <form method="post" onSubmit={submit}>
    {!otp && <>
      <label>账号 <input ref={name} autoComplete="username webauthn" required /></label>
      <label>密码 <input type="password" ref={password} autoComplete="current-password" required /></label>
      <label><input type="checkbox" ref={keep} />记住我</label>
    </>}
    <div ref={mount} />
    {otp && <label>{state.status === 'second' ? '动态验证码' : '邮箱验证码'}
      <input ref={code} inputMode="numeric" autoComplete="one-time-code" required />
    </label>}
    <button disabled={!otp && state.status !== 'ready'}>{otp ? '确认验证' : '登录'}</button>
    <button type="button" onClick={() => ui.current.official()}>使用官方登录</button>
    <p role="status">{state.message}</p>
  </form>
}`

export function SDKGuide(){
  return <>
    <Initializer/>
    <Definitions rows={[
      ['DN7ID.init','返回统一客户端，支持 silent、login、register、logout、officialLogout、retryLogout 和状态订阅。'],
      ['syncSession()','整页回调后向本站 sessionStatus 读取已核实的状态。init 与 custom 实例均可调用，状态变化同步到同源标签页。'],
      ['DN7ID.create',<>适合公开页、受保护页和 ID 小窗。用 <code>init({'{silent:true}'})</code> 在访客页检查登录，未登录时不打断访问。</>],
      ['DN7ID.custom','应用设计表单。传入 verify 容器、start、complete 和 onChange。页面挂载后调用 init()，先检查已有会话，未登录时自动运行 DN7 Verify。'],
      ['start · complete','可以传同源 HTTPS 路径或异步函数。请求均使用 POST JSON。前者交付请求描述，登录完成时后者返回 204 或 {"status":"complete"}。自定义退出需返回确认结果及 reason。'],
      ['fallback','用业务后端发起一次新的顶层授权，适合恢复码、通行密钥不兼容或本地确认窗口受限的情况。不要复用用过的回执或授权码。'],
      ['destroy()','组件卸载时中止请求和通行密钥建议，关闭调试通道，移除验证组件。']
    ]}/>
    <p className="callout">只有受控的内部页面才能接入自定义表单。该页面中的脚本能读取用户输入，请移除第三方分析脚本、会话回放和表单日志。希望凭据始终只在 ID 页面中输入时，请选 ID 小窗或顶层登录。</p>
  </>
}

export function ModesGuide(){
  return <>
    <h3>公开页与 ID 小窗</h3>
    <p>正式 HTTPS 站点限 dn7.cn 和其子域，排除 id.dn7.cn。页面来源须和登记的登录回调完全同源，包括端口。浏览器自动向 ID 发送专属 Cookie，应用 JavaScript 无需读取它。</p>
    <Example title="静默检查和小窗登录" value={`const id = DN7ID.create({
  container: document.querySelector('#dn7-login'),
  start: '/auth/dn7/start', complete: '/auth/dn7/complete',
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
  }
})
await id.init({silent: true})    // 公开页
// 受保护页面改用 await id.init({protected: true})
// 点击按钮时调用 id.login()、id.register() 或 id.logout()`}/>
    <p>应用后端给已登录页面设置 <code>data-csrf</code> 和 <code>data-logout-tag</code>。本站 <code>/auth/logout</code> 只接受 POST，拒绝 GET。核对来源、CSRF 和原登录标记，暂停原业务会话后才返回一次性确认地址。ID 返回应用的回调单独处理。</p>
    <p><code>setTheme()</code> 只影响 iframe。公开页可选用 saveWatch、checkWatch、isGuest 和 onWatchResult 同步登录状态。不要在同一页同时启动两条自动登录流程。</p>
    <details className="doc-more"><summary>整页返回后的会话同步</summary>
      <Example title="登录或退出回调完成后" value={`const client = DN7ID.init({
  start: '/auth/dn7/start', complete: '/auth/dn7/complete',
  sessionStatus: '/auth/dn7/status'
})
// 本站后端已核实回调并更新会话后执行
const result = await client.syncSession()
if (result.status === 'complete') renderStatus(client.getSnapshot())
else showRetry()`}/>
      <p>sessionStatus 使用同源 HTTPS POST，正文为 <code>{'{}'}</code>。后端按本站 Cookie 查询会话，返回字段 status，可选值为 signed_in、signed_out、pending、session_changed。等待退出时可附原始 logout_tag。接口必须只读，响应设置 Cache-Control: no-store。订阅回调仅更新界面，不能授予权限。</p>
      <p>complete 代表读取成功。网络错误、旧结果或实例销毁不会清除暂停标记。页面更新后使用新登录对应的 logoutTag，勿自动重启静默登录。</p>
    </details>
    <h3>应用自定义登录</h3>
    <p>调用 <code>DN7ID.custom()</code> 后保留一个专用空容器。现有 ID 会话有效时，SDK 直接交付回执。否则请等到 <code>ready</code> 再启用登录按钮。示例仅在访客页面挂载。</p>
    <details className="doc-more"><summary>原生 JavaScript · 密码和通行密钥</summary><Example title="原生登录表单" value={vanilla}/></details>
    <details className="doc-more"><summary>React · 登录和二次验证</summary><Example title="React 登录组件" value={react}/></details>
    <details className="doc-more"><summary>注册 · 邮箱、协议和设备验证</summary>
      <p>使用同一客户端切换到 <code>init('register')</code>。用户名和昵称由用户填写，密码框使用 new-password。用户主动勾选条款后传 accepted。若 <code>emailRequired</code> 为真或用户填写了邮箱，先发码再提交。更换邮箱需重新初始化。</p>
      <Example title="按用户操作分步调用" value={`await client.init('register')
// 用户阅读 client.links.terms 和 client.links.privacy
// 就绪后，点击发送验证码时调用
await client.sendEmail(email)
// email_sent 后收集邮箱验证码。无需邮箱时可直接在 ready 提交并省略两个邮箱字段
await client.register({username, nickname, password, confirm,
  email, email_code, accepted: agreed.checked, remember: keep.checked})`}/>
    </details>
    <p>应用 CSP 需要允许 ID 来源的 script-src 和 connect-src。小窗另需 frame-src。自定义验证使用内置样式、data: 图片和音频。启用严格样式策略时，给 SDK 脚本标签设置本次响应的随机 nonce，并在 style-src 中允许同一 nonce。请勿添加全局通配符。自定义入口在顶层页面运行。</p>
  </>
}

export function VerifyGuide(){
  return <>
    <p>所有新登录和注册请求均需经过官方验证。服务端决定验证方式，SDK 在页面原位显示，只接受 ID 下发的结果。请勿遮盖、替换或自行绘制组件。表单状态通过 <code>onChange</code> 通知。</p>
    <Definitions rows={[
      ['checking · verify','等待环境检查，按提示点击、移动滑块、旋转、依次点选或改用听音题。未通过时禁止提交。'],
      ['ready','开启登录或注册。hint 仅在用户曾主动勾选记住我时提供用户名，不包含密码。'],
      ['second · mail_check','分别显示验证器或邮箱输入框，调用 client.code(六位字符串)。错误可重试，失效后重新开始。'],
      ['email_sent','登记邮箱已发码，请把 email_code 与原邮箱一起传入 register。'],
      ['official_required','使用 client.official()。恢复码、账号恢复与安全设置由 ID 官方页处理。找回密码和申诉入口为 client.links.forgot 和 client.links.appeal。'],
      ['complete · access_denied','业务后端完成会话建立后再进入业务页。拒绝时停止登录，显示无权限，不重复跳转。'],
      ['failed · expired','显示 message，用户点击后调用 init() 重新开始。请勿缓存或自动重发密码、验证码。']
    ]}/>
    <h3>通行密钥与统一退出</h3>
    <p>登录名输入框声明 <code>autocomplete="username webauthn"</code> 以开启自动填充。按钮调用 <code>client.passkey()</code>。ID 通过 <code>/.well-known/webauthn</code> 发布已启用的正式应用来源，RP ID 保持 id.dn7.cn。浏览器不支持相关来源时可转官方页。管理员仍须动态验证，普通用户沿用每把密钥的设置。</p>
    <p>自定义表单和静默登录也可以使用 <a href="#logout">自定义全域退出</a>。调试应用仅退出本应用。</p>
  </>
}

export function BackendGuide({origin}:{origin:string}){
  return <>
    <RustInstall/>
    <h3>自研后端协议</h3>
    <ol className="doc-steps">
      <li><strong>申请浏览器请求</strong><p>对应用自己的两个接口校验来源和 CSRF。用 Basic 和表单向 <code>/api/v1/app/browser</code> 提交登录参数。自定义表单加 <code>ui=custom</code>，小窗和静默模式省略该项。后端为每次请求独立生成 state、nonce 和 PKCE S256，绑定到当前访客会话。请求有效 5 分钟。使用局域网调试地址时，请在 ID 确认页核对网络、设备和完整回调地址。</p></li>
      <li><strong>只交付请求描述</strong><p>自定义模式返回 action、ui、debug、origin、request 和 expires_in，小窗模式返回 action、origin、request 和 frame。密钥、verifier 和用户令牌仅留在后端。</p></li>
      <li><strong>一次性兑换</strong><p>SDK 只把 request 和 receipt 交给业务后端。原子取出对应的待处理请求，用同一客户端在 60 秒内向 <code>/api/v1/app/browser/result</code> 提交这两个字段。核对 action、state 和 iss。使用保存的 PKCE 校验值换码，验证 ID 令牌签名、签发方、受众、时间和 nonce。内省成功后原子替换访客会话，禁止覆盖已登录的账号。</p></li>
    </ol>
    <details className="doc-more"><summary>不使用后端 SDK 时的 Rust 登录示例</summary>
      <p>展示自定义登录的两个服务端方法。应用需自行接入路由、保管 Pending、处理并发和会话，并在每次受保护请求上核验当前权限。生产环境复用 HTTP 客户端，核对发现文档与固定端点，并为 JWKS 设置缓存时限。</p>
      <Example title="examples/dn7-internal.rs" value={rustExample}/>
    </details>
    <details id="flow" className="doc-more"><summary>顶层跳转与标准授权码交换</summary><CodeFlow type="internal" origin={origin}/></details>
  </>
}

export function AdvancedGuide({origin}:{origin:string}){
  return <>
    <details id="claims" className="doc-more"><summary>用户资料与权限范围</summary><ClaimsGuide type="internal"/></details>
    <details id="sessions" className="doc-more"><summary>身份组、实时鉴权、续期与退出</summary><SessionGuide type="internal" origin={origin}/></details>
    <Extensions/>
    <h3 id="endpoints">签发方与接口地址</h3><AddressList type="internal" origin={origin}/>
    <details id="errors" className="doc-more"><summary>错误处理</summary><ErrorGuide type="internal"/></details>
    <details id="standards" className="doc-more"><summary>协议规范</summary><Standards type="internal"/></details>
  </>
}
