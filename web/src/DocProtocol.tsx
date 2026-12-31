import {useState} from 'react'
import {Example} from './DocsDemo'

const files=[
 ['openapi.json','OpenAPI 3.1'],['application-identity.md','应用身份'],['user-delegation.md','用户委托'],
 ['application-events.md','事件与恢复'],['service-discovery.md','服务发现'],['examples.json','脱敏样例'],['migration-0.1.14.md','升级清单'],
] as const
const options=[['Service','目录'],['TokenClaims','令牌声明'],['Delegated','委托成功'],['Error','撤销与异常'],['Events','事件']] as const
type Sample={schema:string;status?:number;body:unknown}
export function ProtocolGuide({origin}:{origin:string}){
 const [samples,set]=useState<Sample[]>([])
 const [focus,show]=useState('Service')
 const [error,fail]=useState(false)
 const [busy,wait]=useState(false)
 async function display(schema:string){
   if(busy)return
   show(schema)
   if(samples.length)return
   wait(true)
   try{
     const res=await fetch('/protocol/v1/examples.json',{credentials:'omit',redirect:'error'})
     if(!res.ok)throw Error()
     const items:Sample[]=await res.json()
     if(!Array.isArray(items)||!items.some(x=>x.schema===schema))throw Error()
     set(items);fail(false)
   }catch{fail(true)}finally{wait(false)}
 }
 return <>
    <p>应用凭据仅供内部应用后端使用。由目标服务决定可以操作哪些资源。浏览器只接收当前操作需要的公开配置。</p>
    <div className="doc-protocol-links">{files.map(([name,label])=><a key={name} target="_blank" rel="noopener noreferrer" href={'/protocol/v1/'+name}>{label}</a>)}</div>
    <h3>先找到服务</h3>
    <p>后台分别设置用户登录、调用服务和提供服务。新建内部应用填写永久服务标识，例如 <code>drive</code> 或 <code>dist</code>。正式后端启动时读取目录，未命中时按标识或应用 ID 查询。</p>
    <Example title="正式应用后端 · HTTP Basic" value={'GET '+origin+'/api/v1/app/applications/by-key/drive\nGET '+origin+'/api/v1/app/state\nGET '+origin+'/api/v1/app/state/snapshot'}/>
    <h3>应用调用与用户委托</h3>
    <p><b>应用自身调用</b>　通过 <code>POST /api/v1/app/token</code> 使用 Basic 和实例 DPoP 申请单一目标令牌。最长 24 小时，剩余 1 小时续领。每次调用验证目标、实例、版本和持有证明。调试环境不回退至生产。</p>
    <p><b>应用代表用户</b>　目标先接收真实请求。没有有效委托时，来源创建短期凭据，目标一次兑换并设置自己的 Cookie。每次受保护请求由目标后端实时内省。用户撤销后必须主动在官方页面重新授权。来源暂时不可用时暂停操作，保留委托。</p>
    <p><b>同步与恢复</b>　区分应用和用户事件。每 5 分钟核对安全版本及游标，断档时先恢复快照。机器身份的离线有效期不适用于用户委托。</p>
    <h3>查看协议样例</h3>
    <p>读取当前版本的脱敏样例，不发送登录凭据或创建会话。</p>
    <div className="actions">{options.map(([schema,label])=><button className={focus===schema&&samples.length?'primary':'secondary'} key={schema}
      disabled={busy} aria-pressed={focus===schema&&!!samples.length} onClick={()=>void display(schema)}>{label}</button>)}</div>
    {error&&<p role="alert">样例暂时不可用，请稍后再试。</p>}
    {samples.length>0&&<Example title={focus} value={JSON.stringify(focus==='Error'?samples.filter(x=>x.schema===focus):samples.find(x=>x.schema===focus)?.body,null,2)}/>}
 </>
}
