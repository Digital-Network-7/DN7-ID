import {type ReactNode} from 'react'
import {ExternalLink} from 'lucide-react'
import {Clip} from './ui'
import {Example} from './DocsDemo'
import {discoveryPath} from './docRequests'
import {issuerFor, type AppType} from './rules'

type Context={type:AppType;origin:string}
function targets({type,origin}:Context){
  const issuer=issuerFor(origin,type)
  return {issuer,base:type==='internal'?origin+'/oauth':issuer,internal:type==='internal'}
}

export function AddressList(props:Context){
  const {issuer,base,internal}=targets(props)
  const rows=[
    ['签发方','ISS',issuer],
    ['发现文档','GET',props.origin+discoveryPath(props.type)],
    ['授权地址','GET / POST',base+'/authorize'],
    ['令牌地址','POST',base+'/token'],
    ['用户资料','GET / POST',base+'/userinfo'],
    ['公钥','GET',base+'/jwks'],
    ['令牌检查','POST',base+'/introspect'],
    ['令牌撤销','POST',base+'/revoke'],
    ...(internal?[['身份组目录','GET · Basic',issuer+'/api/v1/app/groups'],['离线准入核验','GET · Basic',issuer+'/api/v1/app/users/{id}/access'],['退出登录','GET / POST',issuer+'/logout']]:[])
  ]
  return <>
    <p>支持自动发现的客户端可通过签发方获取端点列表。手动配置时，从下表复制当前环境对应的地址。</p>
    <dl className="doc-addresses">{rows.map(([label,method,value])=>
      <div key={label}>
        <dt>{label}</dt><dd><span className="doc-method">{method}</span>
          {method==='GET'?<a href={value} rel="noopener noreferrer" target="_blank"><code>{value}</code><ExternalLink size={13}/></a>:<code>{value}</code>}
          <Clip text={value} label="复制" subject={label}/>
        </dd>
      </div>)}
    </dl>
    <p>{internal?'内部应用在 DN7 ID 确认后统一退出。':'授权应用退出时清理本站的会话，插件的联动退出地址留空。'}两个签发方共用公钥轮换，必须分别验证 <code>iss</code> 与 <code>aud</code>，不可混用凭据或令牌。</p>
  </>
}

export function SetupGuide({type}:{type:AppType}){
  const internal=type==='internal'
  return <>
    <ol className="doc-steps">
      <li><strong>登记应用</strong><p>由 DN7 ID 管理员登记类型、环境、应用首页、登录回调和准入规则。开发、测试、正式环境分开登记。回调需完整匹配，仅本地开发允许回环地址使用 HTTP。</p></li>
      <li><strong>配置网站后端</strong><p>使用能保管密钥的后端和支持 OIDC 的客户端库。配置签发方、Client ID、Client Secret、Authorization Code 和 PKCE S256。密钥仅创建或轮换时显示一次，请存入后端的密钥配置。</p></li>
      <li><strong>{internal?'接入自动登录和统一退出':'配置登录按钮和本站退出'}</strong>
        <p>{internal?'进入网站时通过顶层跳转发现已有登录。管理后台可单独登记，只准入指定身份组。每次受保护操作都要实时鉴权。':'关闭插件的自动跳转、静默登录、后台续期和联动退出。仅在用户点击登录后发起请求。首次登录确认授权，后续只询问新申请的资料。'}</p></li>
    </ol>
    {internal?<p>以永久数字 ID 关联业务数据。前台与后台使用独立凭据时分别鉴权。用户登录前台后仍须符合后台的准入规则。</p>:
    <details className="doc-more"><summary>多域回调与已有账号关联</summary>
      <p>用户关联键为 <code>(iss, sub)</code>。默认以回调主机名划分标识域，同域客户端共用同一用户的站点标识，但各自保存授权。撤销后重新授权沿用原标识。请由用户验证原账号，不能仅按邮箱或昵称合并。</p>
      <p>回调跨主机时，登记 <code>sector_identifier_uri</code>。使用公网 HTTPS 443 地址，文件主机名为固定标识域。文件大小上限 128 KiB，使用 JSON 字符串数组精确列出全部回调。服务不跟随跳转。</p>
      <Example title="sector.json" value={'[\n  "https://app.example.org/callback",\n  "https://staff.example.org/callback"\n]'}/>
    </details>}
    <p>类型创建后锁定。迁移时另建暂停的目标接入，核对用户映射、准入策略与业务数据后再切换。原应用凭据和授权不会复制。</p>
  </>
}

export function CodeFlow(props:Context){
  const {base,internal}=targets(props)
  const query='?response_type=code&client_id=CLIENT_ID&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback'+
    '&scope=openid'+(internal?'':'%20profile')+'&state=STATE&nonce=NONCE&code_challenge=CHALLENGE&code_challenge_method=S256'
  const form='grant_type=authorization_code&code=CODE&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&code_verifier=VERIFIER'
  return <>
    <h3>1. 发起授权</h3>
    <p>DN7 ID 托管密码和通行密钥（Passkey）登录，并按账号设置和登录风险处理二次验证。两种登录方式共用授权码流程。应用只需处理回调，无需接收密码、动态码或通行密钥凭据。</p>
    <p>后端为每次登录独立生成随机 <code>state</code>、<code>nonce</code> 和 <code>code_verifier</code>，将它们与当前会话、原页面绑定。用 PKCE S256 计算 <code>code_challenge</code>。下例中的大写变量和示例回调需替换。</p>
    <Example title="浏览器顶层跳转 · GET 或表单 POST" value={base+'/authorize'+query}/>
    <p>verifier 使用 43 至 128 个 URL 非保留字符。对其 ASCII 字节做 SHA-256，再以无填充的 Base64URL 编码得到 challenge。授权请求有效 10 分钟。{internal?'内部应用必须提供 state。需要直接打开注册页时添加 screen_hint=signup。':'请求必须包含管理员指定的全部必需范围。请始终发送并核对 state。'}</p>
    <h3>2. 处理回调并换码</h3>
    <p>先核对返回的 <code>iss</code> 与一次性 <code>state</code>。若带 <code>error</code>，停止换码。成功时从查询串取出 <code>code</code>，在 90 秒内由后端使用一次，回调地址与上一步完全一致。</p>
    <Example title="后端请求 · 换取令牌" value={'POST '+base+'/token\nContent-Type: application/x-www-form-urlencoded\nAuthorization: Basic BASE64_CREDENTIALS\n\n'+form}/>
    <p>使用 <code>client_secret_basic</code> 时分别对应用 ID 和密钥做表单编码，用英文冒号连接后再做 Base64 编码。也可选择 <code>client_secret_post</code>，在表单提交 <code>client_id</code> 与 <code>client_secret</code>。两种方式只能选一种。</p>
    <h3>3. 验证身份并建立本站会话</h3>
    <p>按预先配置的签发方获取 JWKS，按 <code>kid</code> 选择公钥并验证 RS256 签名。核对 <code>iss</code>、<code>aud</code>、<code>sub</code>、<code>iat</code>、<code>exp</code> 和 <code>nonce</code>。指定 <code>max_age</code> 时检查 <code>auth_time</code>。ID 令牌最长有效 5 分钟。</p>
    <Example title="后端请求 · 读取用户资料" value={'GET '+base+'/userinfo\nAuthorization: Bearer ACCESS_TOKEN'}/>
    <p>确认 UserInfo 的 <code>sub</code> 与 ID 令牌一致，再建立网站自己的登录会话。凭据和令牌只保存在后端。回到登录前的站内路径，清除一次性参数，避免在日志中记录密钥、令牌和回调完整地址。</p>
    <details className="doc-more"><summary>重新验证、切换账号和静默检查</summary>
      <p><code>prompt=login</code> 或 <code>max_age=0</code> 要求重新验证。<code>max_age</code> 的单位为秒。<code>prompt=select_account</code> 允许确认后切换账号。切换会结束当前浏览器的统一登录。</p>
      <p><code>prompt=none</code> 只能单独使用。{internal?'没有可用登录时会返回 login_required。跨站 POST 可能先通过一次顶层 GET 读取已有会话。':'授权应用不会通过该参数取得授权码。重新询问本次申请的资料可使用 prompt=consent，多个交互选项以空格分隔。'}</p>
    </details>
  </>
}

function Definitions({rows}:{rows:[string,ReactNode][]}){
  return <dl className="doc-definitions">{rows.map(([name,value])=>
    <div key={name}><dt><code>{name}</code></dt><dd>{value}</dd></div>)}</dl>
}

export function ClaimsGuide({type}:{type:AppType}){
  return type==='internal'?<>
    <p>内部应用通过准入后按请求自动获准。默认范围为 <code>openid profile groups logout</code>。请只请求业务实际需要的资料。</p>
    <Definitions rows={[
      ['openid','sub 是十进制数字 ID 字符串，id 是对应数值。另有 preferred_username、nickname、picture、email_verified 和 mfa_enabled。数字 ID 请使用 64 位整数或十进制字符串保存。'],
      ['groups','当前用户全部有效身份组，包含未用于准入的组。以后新建的组也会在用户加入后自动出现。按 code 排序，每项仅含 id（UUID）、code 和 name。无组时返回 []。已过期的资格在查询时排除，不返回到期时间。'],
      ['email','完整已验证邮箱 email，未绑定时为 null。'],
      ['registered','返回注册时间 registered_at。'],
      ['profile.write','申请后可修改统一昵称和头像，保存前仍须用户确认。'],
      ['contacts.read','仅可查询与本应用有关联的用户的公开资料。'],
      ['logout','允许发起当前浏览器的统一退出，由 DN7 ID 提示确认。']
    ]}/>
    <p>管理后台应用配置中的 <code>groups</code> 只控制登录准入。所有新旧内部应用都能在 UserInfo 成功响应和令牌内省的 <code>active=true</code> 响应中读取 <code>groups</code>。失效或拒绝响应及 ID 令牌均不含该字段。</p>
    <p>在「接口测试」中选择内部应用，用户资料和令牌检查两个成功场景返回相同的示例身份组。</p>
  </>:<>
    <p>请求的范围以空格分隔。使用令牌响应中的实际 <code>scope</code>，避免假定所有可选项都已获准。缺少可选资料时仍应允许登录。</p>
    <Definitions rows={[
      ['openid','必需。UserInfo 只返回站点标识 sub。不会返回全域数字 ID、用户名、身份组、会话编号或安全设置。'],
      ['profile','返回昵称 nickname 及已设置的头像 picture。头像链接随当前访问权限失效。'],
      ['email','返回邮箱验证状态 email_verified，已绑定时同时返回 email。'],
      ['registered','DN7 扩展。申请并获准后提供注册时间 registered_at。']
    ]}/>
    <p>缺少必需邮箱时，由 DN7 ID 先引导验证。拒绝必需资料或取消会终止本次登录，已有的 DN7 ID 登录仍保留。可选资料的同意和拒绝都会记住，用户可在「关联应用」撤销单项或全部授权。</p>
  </>
}

export function SessionGuide(props:Context){
  const {base,issuer,internal}=targets(props)
  return <>
    <p>在后端发送表单 POST，使用与换码相同的客户端认证方式。访问令牌最长有效 15 分钟，且受 DN7 ID 登录状态、授权和准入规则约束。</p>
    <Example title="实时鉴权" value={'POST '+base+'/introspect\nContent-Type: application/x-www-form-urlencoded\nAuthorization: Basic BASE64_CREDENTIALS\n\ntoken=ACCESS_TOKEN'}/>
    <p>仅在 <code>active=true</code> 时校验 <code>iss</code>、<code>client_id</code>、<code>sub</code>、<code>exp</code>、<code>scope</code>{internal?' 和 sid':''}，再判断本站业务权限。检查失败或服务不可达时暂停受保护操作，不能用旧 ID 令牌证明当前权限。</p>
    {internal?<>
    <h3>获取全部身份组</h3>
    <p>仅已启用的内部应用可在后端使用现有 Client ID 和 Client Secret 发起 HTTP Basic 认证。无需用户登录、用户令牌或额外授权。请勿在浏览器提交应用密钥。</p>
    <Example title="查询身份组目录" value={'GET '+issuer+'/api/v1/app/groups\nAuthorization: Basic BASE64_CREDENTIALS'}/>
    <Example title="响应示例（节选）" value={JSON.stringify({items:[{id:'b80462c8-3027-48d9-a417-5fb104bd194f',code:'admin',name:'管理员'},{id:'ddbacdf0-7b0a-44c5-922c-46c04d13d601',code:'tester',name:'内测用户'}]},null,2)}/>
    <p><code>items</code> 按 <code>code</code> 升序列出全部组，包括内置组、自定义组和空组。没有组时返回空数组。每项仅有 UUID、标识和名称。凭据缺失或错误、应用停用、授权应用调用均返回 <code>401 invalid_client</code>。</p>
    <p>在安装向导和设置中加载目录，首次可按 <code>code=admin</code> 预选，保存选定组的 UUID。改名不影响关联。原组删除后应停用对应规则，要求重新选择，避免同名新组继承旧权限。</p>
    <h3>DN7 Drive 如何区分普通功能和管理操作</h3>
      <p>只登记一个内部应用，选择「所有登录用户」（<code>policy=open</code>）。每次管理操作前，Drive 后端从本次内省结果的 <code>groups</code> 中精确匹配已保存的管理员组 UUID（<code>groups[].id</code>），无需再请求 UserInfo。</p>
      <p>仅判断 <code>groups.length &gt; 0</code> 会误放行其他组的成员。用户失去管理员组资格后，拒绝管理操作，保留普通登录。</p>
      <h3>无在线会话时核验准入</h3>
      <Example title="用实际用户的数字 ID 替换 10001" value={'GET '+issuer+'/api/v1/app/users/10001/access\nAuthorization: Basic BASE64_CREDENTIALS'}/>
      <p>收到 <code>access.changed</code> 后，应用后端可以只用自身凭据复核。成功只返回 <code>{'{"allowed":true}'}</code> 或 <code>{'{"allowed":false}'}</code>。未知用户、非本应用有效授权、封禁中、注销中、已注销或不符合准入条件均为 false。该接口不签发令牌，不能用来登录或判断管理员权限。</p>
      <p>结合最新结果处理个人 API 密钥，保留用户主动禁用或撤销的决定。应用凭据无效、应用暂停或授权应用调用返回 401。服务异常或认证失败时暂停依赖核验的请求，保留重试，避免永久停用用户密钥。</p>
      <h3>续期和登录同步</h3>
      <p>真实交互可在检查表单中附加 <code>activity=true</code>。未记住时最多 12 小时、空闲 30 分钟，记住后最多 30 天、空闲 7 天，先到者生效。轮询和续期不计入交互。</p>
      <p>在令牌地址提交 <code>grant_type=refresh_token</code> 和 <code>refresh_token</code>。合并并发请求，成功后一次替换两枚令牌。重复换码或重用旧刷新令牌会使该链失效。响应丢失时重新授权。</p>
      <p>访客页可在静默请求中附加 <code>dn7_watch=true</code>。收到观察票据后由后端保管，使用 Basic 认证，每 20 至 30 秒向 <code>/oauth/watch</code> POST 表单字段 <code>watch</code>。若 <code>changed=true</code>，停止轮询并重新发起授权。票据有效 12 小时，不能证明用户身份。</p>
      <h3>统一退出</h3>
      <p>引导浏览器 GET 或表单 POST 到 <code>{issuer}/logout</code>。推荐传 <code>id_token_hint</code>、<code>client_id</code>、已登记的 <code>post_logout_redirect_uri</code> 和一次性 <code>state</code>。回调时再次校验 state。有效的旧会话提示不会结束新登录。</p>
      <p>也可携带 Bearer 令牌向 <code>/api/v1/app/logout</code> POST 空 JSON 对象，收到 <code>status=confirm</code> 后在顶层打开 <code>url</code>。确认链接有效 5 分钟。确认后退出当前浏览器内的 DN7 ID 和内部应用，其他设备不受影响。</p>
    </>:<>
      <p>授权应用不发刷新令牌，调用检查接口不会延长 DN7 ID 登录。DN7 ID 检查身份组准入，授权应用的 UserInfo 和令牌内省均不返回 <code>groups</code>。用户失去准入后检查结果为 <code>{'{"active":false}'}</code>。敏感操作应逐次检查，无法实时检查的网站只在下次认证时确认准入。</p>
      <h3>网站独立退出</h3>
      <p>退出时清除本站会话和保存的令牌，保持 DN7 ID 登录。再次登录由用户点击发起。若 DN7 ID 有效且所需资料均已决定，通常会直接返回网站。</p>
      <p>DN7 ID 退出或过期后访问令牌失效，已建的本站会话由网站自行管理。用户整体撤销后相关令牌和待换授权码失效，下一次登录须重新授权。</p>
    </>}
    <h3>令牌撤销</h3>
    <p>在撤销地址使用客户端认证，POST 表单字段 <code>token</code>。成功或令牌未知均返回 HTTP 200，响应体为空。缺少参数返回 HTTP 400。该操作仅针对令牌。</p>
  </>
}

export function Extensions(){
  return <>
    <p>以下 DN7 扩展仅适用于内部应用。资料和账号接口使用 Bearer 令牌，事件拉取与回执使用应用凭据。</p>
    <details className="doc-more"><summary>修改资料、查询用户与账号中心</summary>
      <p>修改统一资料前先取得本人确认，说明内部应用和获得对应授权的网站会在下次读取时取得新资料。账号安全设置由 DN7 ID 处理。</p>
      <Definitions rows={[
        ['POST /api/v1/app/profile','需 profile.write。JSON 提交 nickname 和 confirmed=true。昵称去除首尾空白后须为 1 至 40 个 Unicode 码点，不能包含控制字符。'],
        ['POST /api/v1/app/avatar','需 profile.write。发送图片原始字节，最大 2 MiB，附带 X-DN7-Confirmed: 1。发送空内容恢复默认头像。'],
        ['GET /api/v1/app/users/{id}','需 contacts.read。仅返回关联用户的 id、nickname 和 picture。'],
        ['POST /api/v1/app/account-link','JSON 提交 section、已登记的 return_uri 和一次性 state。顶层打开响应 url，有效 30 分钟。section 可选 overview、profile、security、devices、grants、history、delete。overview 与 profile 都打开个人资料，可修改昵称和头像。修改用户名请传 security。返回时检查 state 和 dn7_result（done 或 cancelled），然后重新鉴权。']
      ]}/>
    </details>
    <details className="doc-more"><summary>后端退出通知与业务事件</summary>
      <p>后端退出通知使用已登记的公网 HTTPS 443 接口，接收表单 <code>logout_token</code>。按 JWKS 验证 RS256 签名、类型 logout+jwt、iss、aud、iat、exp 及 events 中的 <code>http://schemas.openid.net/event/backchannel-logout</code>。拒绝含 nonce 的通知，以 jti 去重，按 sid 和 sub 清理会话。完成或重复收到时返回 200。自然到期不投递通知。</p>
      <p>业务事件单独向已登记的 HTTPS 443 地址投递。以通知签名密钥对时间戳、英文句点和原始请求体依次做 HMAC-SHA256，按十六进制恒定时间比对 <code>X-DN7-Signature</code>，检查 <code>X-DN7-Time</code> 的时间差。按事件 id 去重，持久接收后返回 2xx。最多尝试 8 次。</p>
      <p>事件包含 id、type、user_id、at 和 data。按事件 id 去重。下面两种变化通知的 data 都是 <code>{'{}'}</code>，可能乱序到达。</p>
      <Definitions rows={[
        ['groups.changed','用户加入、退出、被移出、资格到期、所属组改名或删除时刷新业务权限。不直接退出登录或暂停个人 API 密钥。只通知与用户有有效授权的已启用内部应用。'],
        ['access.changed','组变化实际影响准入时，两种事件都发。调整准入规则、暂停或恢复应用、封禁或解封、申请或取消注销时重新核验准入。暂停期间的通知须在恢复后补拉。'],
        ['其他事件','profile.updated 刷新资料，grant.changed 更新资料范围，session.revoked 只清理对应 sid，account.removed 处理最终注销。']
      ]}/>
      <p>开放应用的普通改组、组改名不会触发准入通知。仍有其他组满足「任一」规则时也不会。只改应用名称、图标、组顺序或续期但当前资格不变时，两种事件都不发。到期即时生效，通知可能稍后送达。</p>
      <p>升级前让消费端先识别两种事件。旧队列保留原类型。收到旧的 access.changed 也要按实时结果处理。</p>
      <p>使用 Basic 认证调用 <code>GET /oauth/events</code>，每批最多 100 条。处理后向同一地址 POST 表单 <code>event_id</code>。注销即使已成功推送，也须提交 <code>result</code>，取值为 deleted、anonymized、no_data、retained_by_law 或 failed。</p>
    </details>
  </>
}

export function ErrorGuide({type}:{type:AppType}){
  const internal=type==='internal'
  return <>
    <p>无法确认应用或回调时，服务直接拒绝请求。回调可信时，先核对 state 与 iss，再看查询参数中的 error。后端接口按 HTTP 状态与 error 判断，error_description 和 message 仅用于说明。真实接口的 401 响应还会通过 <code>WWW-Authenticate</code> 提示 Basic 或 Bearer 认证方式。</p>
    <Definitions rows={[
      ['invalid_request','检查缺少或重复的字段、回调匹配以及 PKCE S256 参数。'],
      ['invalid_scope',internal?'检查所请求的内部资料范围。':'检查 openid 与管理员设定的必需范围，移除不支持的范围。'],
      ['login_required','当前需要登录或重新验证。保留访客页面，提供登录按钮。'],
      ...(internal?[]:[['consent_required / interaction_required','等待用户主动发起可交互的登录。'] as [string,string]]),
      ['access_denied','用户取消或未通过准入。保留其他应用的登录，避免循环跳转。'],
      ['401 · invalid_client','核对当前环境、应用类型、客户端凭据和认证方式。'],
      ['400 · invalid_grant',internal?'若 dn7_reason=access_denied 则显示无权限。其他情况停止重用原凭据，重新发起授权。':'授权码过期、已使用或准入失效。停止重试原授权码。'],
      ['401 · invalid_token','停止使用失效的访问令牌。'],
      ['403 · insufficient_scope','核对实际授权范围和当前准入资格，停止受限操作。']
    ]}/>
    {internal&&<p>令牌检查返回 <code>active=false</code> 且 <code>error=access_denied</code> 时显示无权限，保留其他应用和 DN7 ID 登录。</p>}
  </>
}

export function Standards({type}:{type:AppType}){
  const specs=[
    ['OIDC Core 1.0','身份令牌与用户资料','https://openid.net/specs/openid-connect-core-1_0.html'],
    ['OIDC Discovery 1.0','签发方与发现文档','https://openid.net/specs/openid-connect-discovery-1_0.html'],
    ['RFC 6749','OAuth 2.0 授权码流程','https://www.rfc-editor.org/rfc/rfc6749.html'],
    ['RFC 7636','PKCE 校验','https://www.rfc-editor.org/rfc/rfc7636.html'],
    ['RFC 9207','授权响应中的 iss','https://www.rfc-editor.org/rfc/rfc9207.html'],
    ['RFC 6750','Bearer 令牌','https://www.rfc-editor.org/rfc/rfc6750.html'],
    ['RFC 7662','令牌检查','https://www.rfc-editor.org/rfc/rfc7662.html'],
    ['RFC 7009','令牌撤销','https://www.rfc-editor.org/rfc/rfc7009.html'],
    ['RFC 9700','OAuth 安全实践','https://www.rfc-editor.org/rfc/rfc9700.html'],
    ...(type==='internal'?[
      ['RP-Initiated Logout','应用发起退出','https://openid.net/specs/openid-connect-rpinitiated-1_0.html'],
      ['Back-Channel Logout','后端退出通知','https://openid.net/specs/openid-connect-backchannel-1_0.html']
    ]:[])
  ]
  return <>
    <p>以下为协议原文。当前接入支持的端点、范围、授权类型和签名算法以对应签发方的发现文档为准。</p>
    <div className="doc-specs">{specs.map(([label,topic,href])=><a key={label} href={href} target="_blank" rel="noopener noreferrer">
      <span><strong>{label}</strong><small>{topic}</small></span><ExternalLink size={15}/>
    </a>)}</div>
  </>
}
