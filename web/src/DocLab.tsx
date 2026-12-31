import {useEffect, useRef, useState} from 'react'
import {ArrowUpRight, Check, CircleDashed, CircleCheck, FileCode2, LogOut, Play, ShieldCheck, Terminal} from 'lucide-react'
import {Definitions} from './DocGuide'
import {Example} from './DocsDemo'
import {mockPath, runMock, type Scenario} from './docRequests'
import {initializer, validPath, snippet, cargoConfig, cargoDependency, type Setup} from './sdkExamples'
import {version} from '../../sdk/browser/protocol.ts'

const modes=[['silent','静默检查'],['frame','ID 小窗'],['custom','自定义表单']] as const
const flavors=[['js','JavaScript'],['react','React']] as const
const note={
  silent:'仅在访客页挂载。未登录时页面继续可用，不自动打开登录窗口。',
  frame:'在用户点击后打开官方小窗，登录凭据由 ID 页面收集。',
  custom:'为 DN7 Verify 留出空容器。SDK 返回 ready 后才启用凭据提交。'
}
export function Initializer(){
  const [setup,set]=useState<Setup>({mode:'silent',flavor:'js',path:'/auth/dn7'})
  const valid=validPath(setup.path)
  return <>
    <p>内部应用的浏览器操作统一使用官方 SDK。脚本跟随 ID 发布，仅提供当前版本。按顺序引用，避免异步加载顺序颠倒。</p>
    <Example title="HTML · 应用入口" value={snippet}/>
    <div className="sdk-builder">
      <div className="sdk-panel-title"><FileCode2 size={17}/><strong>生成初始化代码</strong><code>v{version}</code></div>
      <div className="sdk-choices">
        <div role="group" aria-label="登录方式">
          {modes.map(([mode,label])=><button key={mode} type="button" aria-pressed={mode===setup.mode} onClick={()=>set({...setup,mode})}>{label}</button>)}
        </div>
        <div role="group" aria-label="客户端框架">
          {flavors.map(([flavor,label])=><button key={flavor} type="button" aria-pressed={flavor===setup.flavor} onClick={()=>set({...setup,flavor})}>{label}</button>)}
        </div>
      </div>
      <label className="field">应用后端路径
        <input autoComplete="off" value={setup.path} maxLength={96} spellCheck={false} aria-invalid={!valid}
          onChange={e=>set({...setup,path:e.currentTarget.value})} aria-describedby="sdk-path-tip"/>
      </label>
      <p id="sdk-path-tip" role="status">{valid?note[setup.mode]:'请填写同源目录，如 /auth/dn7。仅支持字母、数字、短横线和下划线。'}</p>
      {valid&&<Example title={setup.flavor==='react'?'Account.jsx':'auth.js'} value={initializer(setup)}/>}
    </div>
    <p>请仅在访客界面运行初始化。示例中的 app:signed-in 事件由应用监听，用于重新读取本地会话。路径只用于生成示例。应用需实现 <code>start</code> 和 <code>complete</code>，并校验自身的会话、请求来源和 CSRF。浏览器不接收 Client Secret、授权码、访问令牌或刷新令牌。</p>
    <div className="sdk-links">
      <a href="/dn7-id.d.ts" download>TypeScript 类型声明 <ArrowUpRight/></a>
      <a href="/sdk/check-browser.mjs" download>CI 接入检查脚本 <ArrowUpRight/></a>
      <a href="#simulator">模拟交互 <ArrowUpRight/></a>
    </div>
    <details className="doc-more"><summary>脚本加载、React 与持续集成</summary>
      <p>下载当前 <code>dn7-id.d.ts</code> 并加入 TypeScript 的 include。使用 <code>DN7ID.react(React)</code> 提供的 useDN7ID、useCustomLogin 和 useSession。保持配置引用稳定，组件卸载时 Hook 自动清理实例。</p>
      <p>允许从 https://id.dn7.cn 加载脚本并连接服务。使用小窗时还需允许 frame-src。若样式受 CSP 限制，将页面生成的 nonce 放在 SDK 的 script 标签上。禁止自托管副本或锁定历史版本。旧标签页遇到 sdk_required 时刷新页面。</p>
      <Example title="CI · 在业务仓库检查前端源文件" value="node check-browser.mjs index.html src"/>
      <p>检查脚本会提示缺少在线入口、私有接口直调及前端密钥等常见问题。客户端的版本号和协议标记可被复制。服务端会独立核对应用、来源、一次性请求和会话。</p>
    </details>
  </>
}

const logoutCode=`const routes = {
  start: '/auth/dn7/start',
  complete: '/auth/dn7/complete',
  logoutTag: appSession.logout_tag,
  onLocalLogout: () => clearPrivateView()
}

async function signOut() {
  // 在打开弹窗前固定原会话，回调须明确返回 true
  const result = await DN7ID.logout({ ...routes, confirm: confirmSignOut })
  if (result.status === 'pending') return showRetry(result.message)
  if (result.status === 'session_changed') return showLoginButton()
  if (result.status === 'complete') return showSignedOut()
}

// 用户点击重试时调用
const retry = () => DN7ID.retryLogout(routes)`
export function SignoutGuide(){
  return <>
    <p>静默登录、ID 小窗、自定义登录和顶层登录产生的正式内部应用会话都可使用。用户在本应用确认一次即可，页面无需打开 iframe 或跳转。仅结束发起登录的浏览器会话，保留其他设备、记住的登录名和独立 API 密钥。</p>
    <Example title="应用确认 · 自定义全域退出" value={logoutCode}/>
    <p>渲染已登录页面时，把 <code>Stored::logout_tag()</code> 作为 <code>appSession.logout_tag</code> 交给页面。独立实现时为每次新登录生成一个随机 UUID v4，刷新令牌时保留。退出请求把原标记放在 <code>logout_tag</code> 中。应用必须先验证来源、CSRF 和本地会话，再比对标记。标记不匹配时返回 session_changed，保留新登录。禁止用标记查找会话或授权。</p>
    <p>上例的界面函数由应用实现。也可调用 <code>client.logout({'{logoutTag, confirmed: true}'})</code> 或表单实例的同名方法。传入 <code>confirm</code> 回调时须明确返回 true。单独的 <code>DN7ID.create().logout()</code> 仍使用官方确认小窗。</p>
    <Definitions rows={[
      ['complete','已退出或原会话早已结束。后端返回 status=complete 和 reason=signed_out 或 already_ended。'],
      ['session_changed','浏览器已切换账号。后端返回 status=complete 和 reason=session_changed。只清理原业务会话，保留新登录。'],
      ['pending','暂未确认全域退出。保持业务会话暂停，禁止自动登录。允许用户重试或主动选择官方确认页。'],
      ['local_only','调试凭据只退出当前应用。必须由 onLocalLogout 通知本地后端清理会话。失败时抛出错误或返回 false。'],
      ['configuration_required','正式应用需提供 logoutTag 和本地接口，调试环境需提供退出回调。'],
      ['sdk_required','若返回此 reason，先刷新页面更新 SDK。待确认的退出仍需手动重试。'],
      ['cancelled','用户取消或操作已被更新的会话取代。保留最新的登录状态。']
    ]}/>
    <p>同源标签页同步状态。可用 <code>subscribe</code> 配合 <code>getSnapshot</code> 更新界面。用户主动重新登录时使用 <code>client.login()</code> 或 <code>form.init('login', true)</code>。跨域应用通过退出通知和下一次鉴权同步。</p>
    <details className="doc-more"><summary>请求凭据、重试与旧回执</summary>
      <p>已暂停时用户可主动切换到官方确认页。应用先校验来源、CSRF 和原始标记，再调用 fallback_logout。此操作无需恢复会话或重新登录。回调和重试都只允许清理原业务会话。</p>
      <p>仅接受已登记的正式同源回调。应用后端用 Basic 向 <code>/api/v1/app/browser</code> 提交 action=logout、ui=custom、redirect_uri、token。可附带 id_token_hint 确认旧会话已结束。浏览器请求有效 60 秒，SDK 通过 <code>/api/v1/auth/direct/logout</code> 提交确认，后端再兑换一次性回执，回执有效 60 秒。</p>
      <p>发起时先原子暂停原会话，保留短时重试记录。重试只能关联同一条记录。确认旧会话结束后，即使旧回执迟到也不得清除新会话。若后端已完成但最终响应丢失，按该笔完成记录返回 already_ended。不能用一条未匹配的请求推断全域退出成功。</p>
    </details>
  </>
}

const rust=`use dn7_id_sdk::{Activity, Client, Screen, Stored, Ui};

// 启动时复用一个 Client。首次发出带凭据请求前也会校验发现文档。
let id = Client::new(&client_id, &secret, &callback)?;
id.discover().await?;

// start 路由。校验来源与 CSRF，用本站访客会话中的随机 32 字节绑定值。
let start = id.start_login(Ui::Frame, &[], Screen::Login, true).await?;
id.bind_login(&attempts, &browser_key, start.pending).await?;
// 仅返回 start.descriptor

// complete 路由。复核来源与 CSRF，由本站 Cookie 取得原访客会话。
let session = id.finish_bound_login(
    &attempts, &browser_key, &request, &receipt
).await?;
let check = id.request(&session, Activity::Passive);
check.identity().await?;
let stored = Stored::expiring(session, app_deadline);
// 核对原访客会话版本，原子换发新 Cookie，加密保存 stored。

// 每个受保护请求先读取本站会话，再实时鉴权
let session = id.managed(&store, &key).await?;
let check = id.request(&session, Activity::Passive);
let user = check.identity().await?;
let allowed = user.is_system_admin || user.in_group(configured_group_id);`

const preflight=`// 初始化或编辑配置时执行。调试凭据改用 Preflight::debug()
let mut settings = dn7_id_sdk::Preflight::production();
settings.post_logout_redirect_uri = Some(&registered_logout_callback);
settings.webhook = Some("https://drive.dn7.cn/hooks/dn7");
let report = id.preflight(settings).await?;
if !report.is_match() { return Err(dn7_id_sdk::Error::Configuration); }`

const fallback=`// 顶层登录。完成绑定后只将 flow.url 交给浏览器。
let flow = id.authorization_ticket(&[], Screen::Login).await?;
id.bind_login(&attempts, &browser_key, flow.pending).await?;
// 回调路由。传入不含问号的原始查询串，之后仍需实时鉴权。
let login = id.finish_bound_redirect(&attempts, &browser_key, raw_query).await?;

// 顶层退出。校验来源与 CSRF，先在本地暂停用户确认的那次登录。
let exit = id.end_session_ticket(&session, &registered_logout_callback).await?;
// 服务端将 exit.pending 绑定到原会话版本，浏览器前往 exit.url。
// 回调时一次性取出原记录。禁止删除不同版本的新会话。
pending.verify_query(raw_query)?;

// 已经通过 suspend_logout 暂停且用户主动选择官方确认时，改用下列流程。
let hosted = id.fallback_logout(&store, &key, logout_tag, &registered_logout_callback).await?;
// 绑定原浏览器，以 hosted.pending.state() 为索引，一次性保存至 expires_at()。
// 只把 hosted.url 发给浏览器。以下在回调中使用原子取出的 saved。
id.complete_fallback_logout(&store, &key, saved, raw_query).await?;`
export function RustInstall(){
  return <>
    <p>后端推荐使用 Rust SDK，也可按下方协议自行实现。SDK 与 DN7 ID 同版本，仅后端包保留历史版本。已有应用可继续使用满足需求的旧版。</p>
    <div className="sdk-install">
      <Example title=".cargo/config.toml" value={cargoConfig}/>
      <Example title="Cargo.toml · Axum 特性可选" value={cargoDependency}/>
    </div>
    <details className="doc-more"><summary>应用配置预检 · 无需用户登录</summary>
      <p>应用后端使用本应用的 HTTP Basic 凭据向 <code>POST /api/v1/app/preflight</code> 提交表单。正式与调试凭据分别检查，调试凭据只能比对自己的配置。应用被停用、调试凭据过期或外部应用调用时返回 401 invalid_client。</p>
      <Example title="Rust · 配置预检" value={preflight}/>
      <Definitions rows={[
        ['environment','必填。production 为正式凭据，debug 为调试凭据。'],
        ['redirect_uri','必填。精确匹配已登记的登录回调，SDK 使用 Client 构造参数。'],
        ['post_logout_redirect_uri · webhook · backchannel_logout_uri','按需提供。省略时跳过，传空字符串时检查该项未配置，传地址时逐字比对。']
      ]}/>
      <Example title="匹配结果示例" value={'{"environment_matches":true,"redirect_uri_matches":true,"post_logout_redirect_uri_matches":true,"webhook_matches":false}'}/>
      <p>200 代表凭据有效，所有请求项均为 true 才算通过。每个客户端每分钟最多 60 次。不创建登录事务、不返回原始地址、不测试实际网络投递。可在接口测试选择“应用配置预检”查看模拟结果。</p>
    </details>
    <Example title="Rust · 登录和实时准入片段" value={rust}/>
    <details className="doc-more"><summary>整页登录和退出回退</summary>
      <p>应用后端向固定端点 POST，校验 303 返回的票据地址。浏览器只打开 ID 的一次性链接。登录票据 10 分钟内有效，退出确认票据 5 分钟内有效。只允许正式内部应用发起全域退出，回调须预先登记。</p>
      <Example title="Rust · 通过原会话退出并校验回调" value={fallback}/>
      <p>在业务后端检查来源、CSRF 及用户确认的 logout_tag。回调参数从同一浏览器的待处理记录一次性取出。LogoutState、PendingReturn、PendingFallback 提供 state() 和 expires_at()（Unix 秒）。中途取消或回调出错保持暂停，迟到的回调不能覆盖新登录。</p>
    </details>
    <details className="doc-more"><summary>登录绑定、会话清理与错误处理</summary>
      <Definitions rows={[
        ['LoginStore','insert 仅在记录不存在时写入，有效期用 Pending::expires_at()。take 必须原子取出并删除。每个访客会话在服务端保留独立随机绑定值，不能由前端指定。登录成功后换发新的本站会话。'],
        ['401 · Inactive / Uncertain','登录失效或刷新结果不明且原访问令牌已过期，重新登录。刷新响应丢失后不要再用原刷新令牌。原访问令牌尚有效时，每个请求仍需实时内省。'],
        ['403 · AccessDenied','invalid_grant 同时带 dn7_reason=access_denied 时显示无权限。不要循环登录。'],
        ['503 · Unavailable','发现文档不匹配、无法取得公钥或 ID 暂不可用时，暂停受保护操作并保留会话。不要重发一次性请求。'],
        ['Stored::expiring','传入应用会话截止时间（Unix 秒）。存储层设置相同的到期时间，未访问的记录用 TTL 或定时调用 cleanup_expired 清理。'],
        ['发现文档与公钥','discover 只比对预设的内部签发方、端点和能力。发现文档与 JWKS 成功后分别缓存 5 分钟。紧急撤下公钥时在每个实例上调用 clear_jwks_cache().await。']
      ]}/>
    </details>
    <details className="doc-more"><summary>会话存储、事件处理与后端能力</summary>
      <Definitions rows={[
        ['Store','按 revision 原子替换。同一会话在所有节点串行刷新。managed 使用共享存储版本控制，刷新令牌重用会撤销整条令牌链。调用 suspend_logout(&store, key, logout_tag, retry) 暂停原会话，complete_logout 核销回执。主动重试传 retry=true。'],
        ['鉴权与资料','introspect 核验应用和用户。request 提供 profile、contact、nickname、avatar、account_link。修改资料前需用户明确确认。'],
        ['身份组与同步','groups 获取目录，access 核验离线准入，watch 查询观察票据。权限按 UUID 匹配。服务异常时暂拒依赖该判断的操作，保留已有数据。'],
        ['通知','Webhook::verify 验原始正文。events 补拉，profile.updated 对应 ProfileUpdated。process_event 通过 Inbox 持久去重后确认。backchannel 校验退出令牌，按 jti 去重并只更新匹配 sid。'],
        ['Axum','在应用中间件先提取自己的会话，再调用 axum::authorize，将 Authenticated 放在本次请求扩展中。未插入身份时提取器拒绝请求。']
      ]}/>
      <p>Rust 1.90 或更新版本。<a href="https://github.com/Digital-Network-7/DN7-ID/tree/main/sdk/rust">查看库源代码</a> · <a href="https://github.com/Digital-Network-7/DN7-ID/blob/main/sdk/contract/tests/service.rs">完整联调示例</a></p>
    </details>
  </>
}

const cases=[
  ['success','静默登录','ID 会话有效，后端兑换回执后才建立业务会话。'],
  ['login_required','未登录','保留访客页面，等待用户主动登录。'],
  ['verify','安全验证','等待 DN7 Verify 完成。只在 ready 时接收凭据。'],
  ['second','动态码','显示验证器输入框，提交给 form.code(...)。'],
  ['session_changed','账号切换','仅清理旧业务会话，当前 ID 登录继续有效。'],
  ['pending','退出重试','暂停静默登录，展示重试和官方确认入口。'],
  ['already_ended','已退出','清理本地记录，结束本次退出流程。'],
  ['local_only','本地调试','当前应用自行清除调试会话。']
] as const satisfies ReadonlyArray<readonly [Scenario,string,string]>
export function Simulator(){
  const [selected,set]=useState<number>(0)
  const [reply,show]=useState('')
  const [busy,wait]=useState(false)
  const [error,fail]=useState(false)
  const controller=useRef<AbortController|null>(null)
  useEffect(()=>()=>controller.current?.abort(),[])
  const [scenario,label,description]=cases[selected]
  const request=mockPath('internal','sdk',scenario,[])
  async function run(){
    if(busy)return
    show('');fail(false);wait(true)
    const c=new AbortController()
    controller.current=c
    try{
      const result=await runMock(request,(url,options)=>fetch(url,{...options,signal:c.signal}))
      if(result.status!==200)throw Error()
      if(!c.signal.aborted)show(result.text)
    }catch{if(!c.signal.aborted)fail(true)}
    finally{if(!c.signal.aborted)wait(false)}
  }
  return <>
    <p>选择场景，向本服务请求一份匿名模拟响应。所有请求都省略 Cookie 和凭据，不会登录、修改账号或真正退出。</p>
    <div className="sdk-lab">
      <div role="group" aria-label="选择交互场景">{cases.map(([key,title],index)=>{
        const Icon=index<4?ShieldCheck:LogOut
        return <button type="button" key={key} disabled={busy} aria-pressed={selected===index} onClick={()=>{set(index);show('');fail(false)}}><Icon/>{title}{selected===index&&<Check/>}</button>
      })}</div>
      <div className="sdk-console">
        <div><Terminal/><strong>{label}</strong><button type="button" className="primary" disabled={busy} onClick={()=>void run()}><Play/>{busy?'请求中':'运行模拟'}</button></div>
        <code>GET {request}</code>
        <div aria-live="polite">
          {error?<p role="alert">模拟请求没有成功，请稍后重试。</p>:reply?<pre>{reply}</pre>:<span><CircleDashed/>{busy?'等待服务响应':'等待运行'}</span>}
        </div>
        <p><CircleCheck/>{description}</p>
      </div>
    </div>
  </>
}
