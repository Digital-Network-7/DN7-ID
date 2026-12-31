import {tr} from './locale'
import {Select} from './Select'
import {useState, type FormEvent} from 'react'
import {ArrowUpRight, Play, Terminal} from 'lucide-react'
import {Clip, Notice, Spinner} from './ui'
import {appTypes, grantLabels, personalScopes, type AppType} from './rules'
import {endpoints, mockPath, outcomes, runMock, scenarios, type Endpoint, type Reply, type Scenario} from './docRequests'

const descriptions:Record<Endpoint,string>={
  sdk:'查看 SDK 交给应用界面的状态。只模拟交互，不读取登录状态，也不会改变应用或 ID 会话。',
  signout:'查看应用后端兑换退出回执的结果。当前账号已切换时保留新登录，只清理原业务会话。',
  browser:'模拟后端申请自定义登录请求。比较正式与调试来源、是否需确认和有效期。示例请求不可登录。',
  direct:'模拟单步响应。选择安全验证、动态码、邮箱码或转到 ID 官方页。SDK 在内部保存票据，表单只按状态切换。',
  receipt:'模拟后端一次性兑换结果。仅用于检查字段，模拟授权码不能用于换码。',
  userinfo:'检查按授权范围返回的资料。试试只保留 openid，或模拟失去访问权限。',
  callback:'用 JSON 展示真实回调的查询参数。此测试不会打开回调地址，也不会签发授权码。',
  token:'查看令牌响应格式。以 mock_ 开头的值都是占位符，无法用于换码、认证或续期。',
  id_token:'只返回解码后的示例声明。没有签名，不能用于验签或建立会话。',
  introspect:'检查 active 标志与失效分支。仅在 active 为 true 且身份和权限均匹配时继续。',
  revoke:'成功返回 HTTP 200 和空响应体。不会撤销任何真实令牌。',
  preflight:'模拟内部应用后端 POST /api/v1/app/preflight。仅返回比对结果。无需提供应用凭据，测试不会访问真实配置或创建会话。',
  groups:'模拟 GET /api/v1/app/groups，按系统管理员、DN7-ID 管理员、自定义组的顺序返回全部身份组，包括示例用户未加入的组。每项仅含 id 和 name，请按 id 绑定。无需用户授权范围。',
  access:'模拟 GET /api/v1/app/users/{id}/access。允许和拒绝均返回 HTTP 200，请按 allowed 布尔值判断。无需提交用户 ID 或令牌。',
  events:'模拟 GET /oauth/events，返回 groups.changed 和 access.changed 两条固定事件。不会读取或确认真实事件。'
}

export function Example({title,value}:{title:string;value:string}){
  return <div className="doc-example">
    <div><span>{title}</span><Clip text={value} label="复制" subject={title}/></div>
    <pre><code>{value}</code></pre>
  </div>
}

export function Demo({origin,type}:{origin:string;type:AppType}){
  const [endpoint,choose]=useState<Endpoint>('userinfo')
  const [scenario,select]=useState<Scenario>('success')
  const [extra,mark]=useState<string[]>(type==='internal'?[]:['profile'])
  const [reply,set]=useState<Reply>()
  const [busy,wait]=useState(false)
  const [error,fail]=useState('')
  const cases=scenarios(type,endpoint)
  const hasScopes=['success','operator','system_admin'].includes(scenario)&&['token','userinfo','introspect'].includes(endpoint)
  const optional=type==='authorized'?personalScopes:
    endpoint==='userinfo'?['email','registered']:['email','registered','profile.write','contacts.read']
  const path=mockPath(type,endpoint,scenario,hasScopes?optional.filter(k=>extra.includes(k)):[])
  const url=origin+path
  const other=type==='internal'?'authorized':'internal'
  function clear(){set(undefined);fail('')}
  async function submit(event:FormEvent){
    event.preventDefault()
    if(busy)return
    clear()
    wait(true)
    try{set(await runMock(path))}
    catch{fail('未收到有效的模拟响应，请检查服务状态后重试。')}
    finally{wait(false)}
  }
  return <>
    <p>直接请求本服务的 <code>GET /api/v1/mock</code>，使用虚构账号。无需登录或配置应用，请勿提交密钥、令牌或个人信息。</p>
    <form className="doc-tester" onSubmit={submit}>
      <div className="doc-tester-head"><strong><Terminal size={17}/>{appTypes[type]} · 模拟数据</strong>
        <a href={'/docs?type='+other+'#test'}>切换到{appTypes[other]}<ArrowUpRight size={15}/></a>
      </div>
      <div className="doc-fields">
        <label className="field">模拟接口
          <Select value={endpoint} disabled={busy} onChange={e=>{choose(e.target.value as Endpoint);select('success');clear()}}>
            {(Object.keys(endpoints) as Endpoint[]).filter(key=>scenarios(type,key).length>0)
              .map(key=><option value={key} key={key}>{endpoints[key]} · {key}</option>)}
          </Select>
        </label>
        <label className="field">响应场景
          <Select value={scenario} disabled={busy||cases.length===1} onChange={e=>{select(e.target.value as Scenario);clear()}}>
            {cases.map(k=><option key={k} value={k}>{tr(outcomes[k])} · {k}</option>)}
          </Select>
        </label>
      </div>
      {hasScopes&&<fieldset disabled={busy}>
        <legend>授权范围</legend>
        <div className="doc-checks">
          <label className="check"><input type="checkbox" checked disabled/>openid</label>
          {optional.map(k=><label className="check" key={k} title={grantLabels[k]}>
            <input type="checkbox" checked={extra.includes(k)} onChange={e=>{
              mark(e.target.checked?[...extra,k]:extra.filter(item=>item!==k));clear()
            }}/>{k}</label>)}
        </div>
        {type==='internal'&&<small>正式凭据自动包含 profile、groups 和 logout。</small>}
      </fieldset>}
      {scenario==='debug'&&<p>调试凭据只允许 <code>openid profile groups</code>，退出时撤销本端令牌并清除本地会话。</p>}
      {type==='internal'&&['userinfo','introspect'].includes(endpoint)&&hasScopes&&
        <p>选择普通用户、DN7-ID 管理员或系统管理员，比较 <code>is_system_admin</code> 和 <code>groups</code>。各应用按业务规则核验身份组 UUID。</p>}
      <p>{descriptions[endpoint]}</p>
      <Example title="可直接运行的请求" value={"curl -i '"+url+"'"}/>
      <div className="doc-run"><button disabled={busy} type="submit" className="primary">{busy?<Spinner/>:<Play/>}{busy?'请求中…':'发送测试请求'}</button>
        <Clip text={url} label="复制测试地址"/>
      </div>
      <div aria-live="polite" aria-busy={busy}>
        <Notice>{error}</Notice>
        {reply&&<div className="doc-response">
          <div><strong className={reply.status>=400?'doc-http-error':''}>HTTP {reply.status}</strong>
            <code>X-DN7-Mock: true</code>{reply.text&&<Clip text={reply.text} label="复制响应"/>}</div>
          {reply.text?<pre><code>{reply.text}</code></pre>:<p>成功，响应体为空。</p>}
        </div>}
      </div>
    </form>
    <details className="doc-more"><summary>在自己的程序中调用测试接口</summary>
      <p>匿名 GET 请求可跨域读取。只传下表参数，响应头始终标记 <code>X-DN7-Mock: true</code>。请勿携带 Authorization。模拟 401 省略 <code>WWW-Authenticate</code>，避免弹出密码框。按 HTTP 状态与 JSON 字段处理错误。示例中的签发方使用保留域名 <code>id.example.invalid</code>。</p>
      <dl>
        <dt>app_type</dt><dd>选择 internal 或 authorized，默认 authorized。</dd>
        <dt>endpoint</dt><dd>默认 userinfo。也可选 callback、token、id_token、introspect 或 revoke。{type==='internal'&&'内部应用还可选 preflight、browser、direct、receipt、groups、access 和 events。'}</dd>
        <dt>scenario</dt><dd>默认 success。{type==='internal'&&'userinfo 和 introspect 支持 operator、system_admin 场景。这两个接口和 token 还支持 debug 场景。'}可选值随上方接口变化，选择场景后即可复制准确请求。</dd>
        <dt>scope</dt><dd>{type==='internal'&&'preflight、browser、direct、receipt、groups、access 和 events 无需此参数。其余接口的范围'}用空格分隔。默认 openid profile，必须包含 openid。参数重复、超出范围或组合不支持时返回 HTTP 400。</dd>
      </dl>
      <p>模拟接口只用于调试响应解析和页面分支。{type==='internal'?'使用本地调试凭据测试浏览器跳转、PKCE 交换和 JWT 验签。统一退出与通知需正式凭据。':'验证真实登录流程时，请单独登记授权应用。'}</p>
    </details>
  </>
}
