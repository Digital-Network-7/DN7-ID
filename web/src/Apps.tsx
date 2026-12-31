import { defaults, servicePayload, Identification, Endpoints, Instances } from './AppServices'
import {AppCredentials,debugStatus} from './AppCredentials'
import {formatNumber,UserFeedback,labels as uiLabels,separator,tr} from './locale.ts'
import {Select} from './Select'
import { useId, useRef, useState, type FormEvent } from 'react'
import { AppWindow, ArrowLeft, ArrowRight, Check, Ellipsis, KeyRound, Laptop, Pause, Pencil, Play, Plus, Route, ShieldCheck, Trash2, UsersRound } from 'lucide-react'
import { api, type Row, useData, useDN7 } from './api'
import { useAdminAction } from './AdminVerification'
import {appTypes,grantLabels,personalScopes,type AppType} from './rules'
import { AppTypes, Clip, Confirm, Dialog, Field, Loading, Notice, Setting, Submit } from './ui'
const policies:Record<string,string>=uiLabels({closed:'暂不开放',open:'所有登录用户',any:'满足任一身份组',all:'满足全部身份组'})
const primarySteps=uiLabels(['基本信息','回调地址','确认配置'])
const consentSteps=uiLabels(['基本信息','回调地址','准入规则','确认配置'])
const actions:Record<string,string>=uiLabels({pause:'暂停应用',resume:'恢复应用',rotate:'轮换密钥',revoke:'吊销旧密钥',delete:'永久删除应用',emergency:'紧急撤销'})
export function canEnable(policy:string,groups:string[]){
 return policy==='open'||(['any','all'].includes(policy)&&groups.length>0)
}

export function AppForm({initial,save,close}:{initial:Row;save:(r:Row)=>void;close:()=>void}){
 const [data,set]=useState<Row>({app_type:'authorized',required_scopes:[],sector_identifier_uri:'',...defaults,name:'',home:'',callbacks:[],icon:'',accent:'blue',webhook:'',description:'',policy:'closed',enabled:false,logout_callbacks:[],backchannel_logout_uri:'',groups:[],...initial})
 const mode:AppType=data.app_type
 const external=mode==='authorized'
 const steps=external?consentSteps:primarySteps
 const previewAt=steps.length-2
 const [urls,lines]=useState((data.callbacks as string[]).join('\n'))
 const [logoutUrls,changeLogoutUrls]=useState((data.logout_callbacks as string[]).join('\n'))
 const [step,next]=useState(0)
 const [review,preview]=useState<Row>()
 const groups=useData(external&&step===2&&['any','all'].includes(data.policy)?'admin/groups':null)
 const task=useAdminAction()
 function patch(key:string,val:unknown){
   set(old=>{
     const n={...old,[key]:val}
     if(key==='app_type'||(n.app_type==='authorized'&&!canEnable(n.policy,n.groups)))n.enabled=false
     return n
   })
   preview(undefined)
 }
 const props=(key:string)=>({value:data[key],onChange:(e:React.ChangeEvent<HTMLInputElement|HTMLSelectElement|HTMLTextAreaElement>)=>patch(key,e.target.value)})
 function toggle(k:string,v:string){patch(k,data[k].includes(v)?data[k].filter((a:string)=>a!==v):[...data[k],v])}
 function submit(e:FormEvent){
   e.preventDefault()
   const callbacks=urls.split('\n').map(s=>s.trim()).filter(Boolean)
   if(step<previewAt){next(step+1);return}
   const logout_callbacks=logoutUrls.split('\n').map(s=>s.trim()).filter(Boolean)
   // The app list also carries read-only counters and debug metadata.
   // Only send editable fields for the selected client type.
   const {id,app_type,name,home,icon,accent,description,enabled,
     policy,groups,required_scopes,sector_identifier_uri,webhook,backchannel_logout_uri}=data
   const payload={id,app_type,name,home,icon,accent,description,enabled,callbacks,
     ...(external?{policy,groups,required_scopes,sector_identifier_uri}:{logout_callbacks,webhook,backchannel_logout_uri,...servicePayload(data)})}
   void task.run(async()=>{
     if(!review){preview(await api('admin/apps/preview',payload));next(previewAt+1);return}
     const result=await task.post('admin/apps',{...payload,preview:review.preview})
     if(result)save(result)
   })
 }
 return <Dialog title={initial.id?tr('编辑应用'):tr('创建应用')} close={()=>{if(!task.busy)close()}} wide>
  <form className="stack" onSubmit={submit}>
    <div className="steps">{steps.map((n,i)=><span className={i===step?'active':i<step?'done':''} key={n}><b>{i<step?<Check size={14}/>:i+1}</b>{n}</span>)}</div>
    {step===0&&<>
      <label className="field">{tr("应用类型")}
       <Select {...props('app_type')} disabled={!!initial.id}>
        <option value="authorized">{tr("授权应用")}</option><option value="internal">{tr("内部应用")}</option>
       </Select>
       <small>{external?tr('用户确认资料范围，应用自行退出登录。'):tr('仅限可信的自有服务。应用会获得当前用户的全部有效身份组。退出会影响本浏览器的所有内部应用。')}{tr("创建后类型不可更改。")}</small>
      </label>
      <Field label={tr("应用名称")} {...props('name')} placeholder="DN7-Drive" required maxLength={64}/>
      {!external&&<Identification data={data} patch={patch}/>}
      <Field label={tr("应用首页")} {...props('home')} placeholder="https://…" type="url" required/>
      <div className="columns">
        <Field label={tr("应用图标地址（选填）")} {...props('icon')} type="url"/>
        <label className="field">{tr("认证页配色")}<Select {...props('accent')}><option value="blue">{tr("第七网络蓝")}</option><option value="violet">{tr("蓝紫")}</option><option value="teal">{tr("青蓝")}</option></Select></label>
      </div>
      <label className="field">{tr("授权用途说明")}<textarea {...props('description')} placeholder={tr("向用户说明应用如何使用账号资料")} maxLength={400} rows={3}/></label>
    </>}
    {step===1&&<>
      <label className="field">{tr("登录回调地址")}<textarea rows={4} value={urls} required={external||data.login_enabled} onChange={e=>{lines(e.target.value);preview(undefined)}} placeholder={tr("每行一个完整 HTTPS 地址")}/><small>{tr("最多 32 项，要求精确匹配，不支持通配符。")}</small></label>
      {external?<><Field label={tr("标识域配置文件地址（选填）")} {...props('sector_identifier_uri')} type="url"
          placeholder="https://example.org/sector.json" hint={tr("回调涉及多个域名时必填。HTTPS 文件应列出全部登录回调地址，使用 JSON 数组。")}/>
        {initial.sector&&<p>{tr("已锁定站点标识域")} <code>{initial.sector}</code></p>}
        <p className="callout">{tr("只支持有后端的网站和 PKCE S256。请关闭自动登录跳转，并在网站本地处理退出。")}</p></>:<>
      <Endpoints data={data} patch={patch}/>
      {data.login_enabled&&<p className="callout">{tr('登记的 DN7 站点可自定义登录表单，能读取用户输入的密码和验证码。仅添加完全受控的回调地址。')}</p>}
      <label className="field">{tr("退出回调地址（选填）")}<textarea rows={2} value={logoutUrls} onChange={e=>{changeLogoutUrls(e.target.value);preview(undefined)}} placeholder={tr("每行一个完整地址")}/><small>{tr("全域退出完成后可返回的地址，每行一项，最多 32 项。")}</small></label>
      <Field label={tr("后端退出通知地址（选填）")} {...props('backchannel_logout_uri')} type="url" hint={tr("用独立的 HTTPS 接口接收 OIDC 退出通知（logout_token）。")}/>
      <Field label={tr("事件通知地址（选填）")} {...props('webhook')} type="url" hint={tr("通过公网 HTTPS 接收签名通知。留空时，可由应用后端主动拉取。")}/>
      </>}
    </>}
    {step===2&&external&&<>
      <label className="field">{tr("允许哪些用户进入")}<Select {...props('policy')}>{Object.entries(policies).map(([k,n])=><option value={k} key={k}>{n}</option>)}</Select></label>
      {['any','all'].includes(data.policy)&&<div className="options">
       {groups.data?groups.data.items.map(g=><label className="check" key={g.id}><input type="checkbox" checked={data.groups.includes(g.id)} onChange={()=>toggle('groups',g.id)}/>{g.name} <small>{g.members} {tr("人")}</small></label>):<Loading error={groups.error} retry={groups.reload}/>}
      </div>}
       {['any','all'].includes(data.policy)&&<p className="callout">{tr("登录时由 DN7 ID 检查身份组。网站要及时停止已登录用户的访问，需在受保护请求上实时检查令牌。敏感服务必须接入实时检查。")}</p>}
       <div className="scope-settings">
        <strong>{tr("登录必需资料")}</strong>
        <small>{tr("勾选后，网站必须申请此项，用户同意后才能登录。未勾选的资料按需申请，由用户选择。")}</small>
        {personalScopes.map(k=><label className="check" key={k}><input type="checkbox" checked={data.required_scopes.includes(k)} onChange={()=>toggle('required_scopes',k)}/>{grantLabels[k]} <code>{k}</code></label>)}
       </div>
    </>}
    {step===previewAt&&<>
      <label className="check"><input type="checkbox" checked={data.enabled} disabled={external&&!canEnable(data.policy,data.groups)} onChange={e=>patch('enabled',e.target.checked)}/>{tr("启用应用")}</label>
      <small>{external?tr('未配置有效准入规则时，所有账号都无法进入，包括系统管理员。'):data.login_enabled?tr('所有正常账号均可登录，应用负责检查业务权限。'):tr('未开启用户登录。')}</small>
    </>}
    {review&&<div className="card inset">
      <Setting icon={<AppWindow/>} title={data.name} description={data.enabled?(external?policies[data.policy]:tr('已启用')):tr('未启用')}/>
      <Setting title={tr("应用类型")} description={appTypes[mode]}/>
      {!external&&<>
        <Setting title={tr('服务标识')} description={data.service_key}/>
        <Setting title={tr('服务配置')} description={[[data.login_enabled,tr('用户登录')],[data.can_call,tr('调用服务')],[data.can_provide,tr('提供服务')]].filter(([on])=>on).map(([,name])=>name).join(separator())||tr('未启用')}/>
        {data.login_enabled&&<Setting title={tr("身份组")} description={tr("全部有效身份组")}/>}
        {data.can_provide&&<Setting title={tr('服务 API 地址')} description={data.api_url||data.home}/>}
        {(data.can_provide||data.can_call)&&<Setting title={tr('协议版本')} description={data.min_protocol_version+' – '+data.protocol_version}/>}
        {data.source_verify_url&&<Setting title={tr('来源会话核验地址')} description={data.source_verify_url}/>}
      </>}
      {external&&<Setting title={tr("登录必需资料")} description={data.required_scopes.map((k:string)=>grantLabels[k]).join(separator())||tr('仅站点标识')}/>}
      {external&&data.sector_identifier_uri&&<Setting title={tr("标识域配置文件")} description={data.sector_identifier_uri}/>}
      {external&&<><Setting title={tr("预计可访问用户")} action={String(review.eligible)+tr(' 人')}/>
      <Setting title={tr("新增准入 / 失去准入")} action={review.gained+' / '+review.lost+tr(' 人')}/></>}
      <Setting title={tr("登录回调地址")} description={urls}/>
      {!external&&logoutUrls.trim()&&<Setting title={tr("退出回调地址")} description={logoutUrls}/>}
      {!external&&data.backchannel_logout_uri&&<Setting title={tr("后端退出通知地址")} description={data.backchannel_logout_uri}/>}
      {!external&&data.webhook&&<Setting title={tr("事件通知地址")} description={data.webhook}/>}
    </div>}
    <Notice>{task.error}</Notice>
    <div className="between">
     <button type="button" className="secondary" disabled={task.busy} onClick={()=>{task.clear();preview(undefined);if(step)next(step-1);else close()}}><ArrowLeft/>{step?tr('上一步'):tr('取消')}</button>
     <Submit busy={task.busy}>{review?tr('确认保存'):external&&step===previewAt?tr('预览影响'):tr('下一步')}<ArrowRight/></Submit>
    </div>
  </form>
  {task.verification}
 </Dialog>
}
function AppCard({app,edit,credentials,ask}:{
 app:Row;edit:()=>void;credentials:()=>void;ask:(action:string)=>void
}){
 const name=useId()
 const popup=useRef<HTMLDetailsElement>(null)
 const menuButton=useRef<HTMLElement>(null)
 const [failed,setFailed]=useState('')
 const internal=app.app_type==='internal'
 const icon=app.icon&&failed!==app.icon
 const id=String(app.id)
 function dismiss(){
   if(!popup.current)return
   popup.current.open=false
   menuButton.current?.focus()
 }
 function action(key:string){dismiss();ask(key)}
 return <article className="card app-card" aria-labelledby={name}>
   <div className="app-card-heading">
     <span className={'app-tile'+(icon?' app-logo':'')} aria-hidden>
       {icon?<img src={app.icon} alt="" loading="lazy" referrerPolicy="no-referrer" onError={()=>setFailed(app.icon)}/>:[...app.name][0]}
     </span>
     <div className="grow">
       <h2 id={name} title={app.name}><bdi>{app.name}</bdi></h2>
       <small><bdi>{internal?app.service_key:app.sector}</bdi></small>
     </div>
     <span className={'badge '+(app.enabled?'success':'')}>{app.enabled?tr('已启用'):tr('已暂停')}</span>
     <details className="popup app-menu" ref={popup} onKeyDown={e=>{if(e.key==='Escape'){e.preventDefault();dismiss()}}}
       onBlur={e=>{if(e.relatedTarget&&e.relatedTarget instanceof Node&&!e.currentTarget.contains(e.relatedTarget))e.currentTarget.open=false}}>
       <summary ref={menuButton} aria-label={tr('更多操作')} aria-describedby={name}><Ellipsis size={18}/></summary>
       <div className="dropdown">
         {internal&&!app.builtin&&<button onClick={()=>action('instances')}><Laptop/>{tr('管理实例')}</button>}
         {internal&&<button className="negative" onClick={()=>action('emergency')}><ShieldCheck/>{tr('紧急撤销')}</button>}
         {!app.builtin&&<><button onClick={()=>action(app.enabled?'pause':'resume')}>{app.enabled?<Pause/>:<Play/>}{app.enabled?tr('暂停应用'):tr('启用应用')}</button>
         <button className="negative" onClick={()=>action('delete')}><Trash2/>{tr('永久删除')}</button></>}
       </div>
     </details>
   </div>
   <div className="app-client-id">
      <span>Client ID</span>
      <code title={id} aria-label={id}>{id.length>23?<><span>{id.slice(0,12)}</span><span>…{id.slice(-7)}</span></>:id}</code>
      <Clip text={id} subject="Client ID"/>
   </div>
   <div className="app-meta">
     {app.builtin?<span><ShieldCheck/>{tr("系统托管")}</span>:<><span><UsersRound/>{formatNumber(app.users)} {tr('名用户')}</span>
     <span><Route/>{formatNumber(app.callbacks.length)} {tr('个回调')}</span>
     {internal?<span><Laptop/>{tr('本地调试')} · {debugStatus(app.debug)}</span>:<span><ShieldCheck/>{policies[app.policy]}</span>}</>}
   </div>
   <div className="app-card-actions">
     {app.builtin?<button className="secondary" aria-describedby={name} onClick={()=>ask('instances')}><Laptop/>{tr('管理实例')}</button>:<><button className="secondary" aria-describedby={name} onClick={edit}><Pencil/>{tr('编辑')}</button>
     <button className="secondary" aria-describedby={name} onClick={credentials}><KeyRound/>{tr('管理凭据')}</button></>}
   </div>
 </article>
}
export default function Applications(){
 const apps=useData<{items:Row[]}>('admin/apps')
 const [type,select]=useState<AppType>('internal')
 const visible=apps.data?.items.filter(app=>app.app_type===type)??[]
 const [edit,setEdit]=useState<Row>()
 const [instances,showInstances]=useState<Row>()
 const [credentials,manage]=useState<string>()
 const selected=credentials&&apps.data?.items.find(app=>app.id===credentials)
 const [secret,showSecret]=useState<Row>()
 const [change,setChange]=useState<{app:Row;action:string}>()
 const [name,setName]=useState('')
 const {toast}=useDN7()
 const task=useAdminAction()
 function done(result:Row){
    if(result.app_type)select(result.app_type)
    setEdit(undefined);setChange(undefined);manage(undefined);apps.reload()
    if(result.secret||result.webhook_secret)showSecret(result)
    else toast(tr('应用设置已更新'))
 }
 function ask(app:Row,action:string){if(action==='instances'){showInstances(app);return}task.clear();setChange({app,action});setName('')}
 return <>
  <div className="section-heading between"><div><h1>{tr("应用管理")}</h1><p>{type==='internal'?tr('分别配置登录、调用服务和提供服务。业务权限由各应用管理。'):tr("按应用类型管理登录凭据、准入规则和资料范围。")}</p></div>
    <button className="primary" onClick={()=>setEdit({app_type:type})}><Plus/>{tr("创建应用")}</button>
  </div>
  <AppTypes value={type} change={select}/>
  {!apps.data?<Loading error={apps.error} retry={apps.reload}/>:!visible.length?<div className="card empty"><AppWindow/>{tr("暂无")}{appTypes[type]}{tr("。创建应用后会在这里显示。")}</div>:
   <div className="app-grid">{visible.map(app=><AppCard app={app} key={app.id} edit={()=>setEdit(app)}
      credentials={()=>manage(app.id)} ask={action=>ask(app,action)}/>)}</div>}
   {instances&&<Instances app={instances} close={()=>showInstances(undefined)}/>}
   {selected&&<AppCredentials key={selected.id} app={selected} close={()=>manage(undefined)} reload={apps.reload}
      ask={action=>ask(selected,action)}/>}
   {edit&&<AppForm initial={edit} save={done} close={()=>setEdit(undefined)}/>}
   {secret&&<Dialog title={tr("保存应用凭据")} close={()=>showSecret(undefined)}>
     <div className="stack"><p>{tr("密钥仅在本次显示。请保存到应用后端的安全配置中。")}</p>
     {['id','secret','webhook_secret'].filter(k=>secret[k]).map(k=><div key={k}>
       <label>{k==='id'?'Client ID':k==='secret'?'Client Secret':tr('通知签名密钥')}</label>
       <div className="client-code"><code>{secret[k]}</code><Clip text={secret[k]}/></div></div>)}
       <button className="primary" onClick={()=>showSecret(undefined)}>{tr("已安全保存")}</button></div>
   </Dialog>}
   {change&&<Confirm title={actions[change.action]} close={()=>{if(!task.busy)setChange(undefined)}} label={actions[change.action]} danger={['delete','pause','revoke','emergency'].includes(change.action)} busy={task.busy} error={task.error}
     accept={()=>task.run(async()=>{
       if(['delete','emergency'].includes(change.action)&&name!==change.app.name)throw new UserFeedback(tr('请输入完整应用名称'))
       const result=await task.post('admin/apps/change',{id:change.app.id,action:change.action,confirm:true,name})
       if(result)done(result)
     })}>
      <p>{change.app.name} · {({emergency:change.app.builtin?tr('立即使已签发的应用令牌失效。'):tr('立即更换凭据、停用调试并撤销现有令牌和授权。此操作无法撤销。'),pause:tr('将立即停止本应用的登录与授权。'),resume:change.app.app_type==='internal'?tr('所有正常账号均可登录，应用负责检查业务权限。'):tr('将按保存的准入规则重新鉴权。'),delete:tr('永久删除接入配置，无法恢复。应用本身的业务数据由应用管理。'),revoke:tr('旧密钥将立即失效。'),rotate:tr('新密钥只显示一次。旧密钥最多再保留一小时。')} as Record<string,string>)[change.action]}</p>
      {['delete','emergency'].includes(change.action)&&<Field label={tr("再次输入应用名称")} value={name} onChange={e=>setName(e.target.value)}/>}
   </Confirm>}
   {task.verification}
 </>
}
