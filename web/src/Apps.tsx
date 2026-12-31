import {UserFeedback,labels as uiLabels,separator,tr} from './locale.ts'
import {Select} from './Select'
import { useState, type FormEvent } from 'react'
import { AppWindow, ArrowLeft, ArrowRight, Check, KeyRound, Pause, Pencil, Play, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { api, type Row, useAction, useData, useDN7 } from './api'
import {appTypes,applicationDraft,grantLabels,personalScopes,type AppType} from './rules'
import { AppTypes, Clip, Confirm, Dialog, Field, Loading, Notice, Setting, Submit } from './ui'
const policies:Record<string,string>=uiLabels({closed:'暂不开放',open:'所有登录用户',any:'满足任一身份组',all:'满足全部身份组'})
const envs:Record<string,string>=uiLabels({production:'正式',development:'开发',test:'测试'})
const steps=uiLabels(['基本信息','环境配置','准入规则','确认配置'])
const actions:Record<string,string>=uiLabels({pause:'暂停应用',resume:'恢复应用',rotate:'轮换密钥',revoke:'吊销旧密钥',delete:'永久删除应用'})
export function canEnable(policy:string,groups:string[]){
 return policy==='open'||(['any','all'].includes(policy)&&groups.length>0)
}

export function AppForm({initial,save,close}:{initial:Row;save:(r:Row)=>void;close:()=>void}){
 const [data,set]=useState<Row>({app_type:'authorized',required_scopes:[],sector_identifier_uri:'',product:'',name:'',environment:'production',home:'',callbacks:[],icon:'',accent:'blue',webhook:'',description:'',policy:'closed',enabled:false,logout_callbacks:[],backchannel_logout_uri:'',groups:[],...initial})
 const mode:AppType=data.app_type
 const external=mode==='authorized'
 const migrating=!!initial.migration_from
 const [urls,lines]=useState((data.callbacks as string[]).join('\n'))
 const [logoutUrls,changeLogoutUrls]=useState((data.logout_callbacks as string[]).join('\n'))
 const [step,next]=useState(0)
 const [review,preview]=useState<Row>()
 const groups=useData('admin/groups')
 const task=useAction()
 function patch(key:string,val:unknown){
   set(old=>{
     const n={...old,[key]:val}
     if(!canEnable(n.policy,n.groups))n.enabled=false
     return n
   })
   preview(undefined)
 }
 const props=(key:string)=>({value:data[key],onChange:(e:React.ChangeEvent<HTMLInputElement|HTMLSelectElement|HTMLTextAreaElement>)=>patch(key,e.target.value)})
 function toggle(k:string,v:string){patch(k,data[k].includes(v)?data[k].filter((a:string)=>a!==v):[...data[k],v])}
 function submit(e:FormEvent){
   e.preventDefault()
   const callbacks=urls.split('\n').map(s=>s.trim()).filter(Boolean)
   if(step<2){next(step+1);return}
   const logout_callbacks=logoutUrls.split('\n').map(s=>s.trim()).filter(Boolean)
   const payload={...data,callbacks,...(external?{logout_callbacks:[],backchannel_logout_uri:'',webhook:''}:{logout_callbacks,sector_identifier_uri:'',required_scopes:[]})}
   void task.run(async()=>{
     if(!review){preview(await api('admin/apps/preview',payload));next(3);return}
     save(await api('admin/apps',{...payload,preview:review.preview}))
   })
 }
 return <Dialog title={migrating?tr('创建迁移目标'):initial.id?tr('编辑应用'):tr('创建应用')} close={close} wide>
  <form className="stack" onSubmit={submit}>
    <div className="steps">{steps.map((n,i)=><span className={i===step?'active':i<step?'done':''} key={n}><b>{i<step?<Check size={14}/>:i+1}</b>{n}</span>)}</div>
    {step===0&&<>
      <label className="field">{tr("应用类型")}
       <Select {...props('app_type')} disabled={!!initial.id||migrating}>
        <option value="authorized">{tr("授权应用")}</option><option value="internal">{tr("内部应用")}</option>
       </Select>
       <small>{external?tr('用户确认资料范围，应用自行退出登录。'):tr('仅限可信的自有服务。应用会获得当前用户的全部有效身份组。退出会影响本浏览器的所有内部应用。')}{tr("创建后类型不可更改。")}</small>
      </label>
      {migrating&&<p className="callout">{tr("将创建独立凭据并默认暂停。原接入保持不变。启用前请核对用户映射与业务数据，原有授权不会复制。")}</p>}
      <div className="columns"><Field label={tr("所属产品")} {...props('product')} placeholder={tr("例如 DN7 Distribution")} required maxLength={64}/>
      <Field label={tr("应用名称")} {...props('name')} placeholder={tr("例如 管理后台")} required maxLength={64}/></div>
      <Field label={tr("应用首页")} {...props('home')} placeholder="https://…" type="url" required/>
      <div className="columns">
        <Field label={tr("应用图标地址（选填）")} {...props('icon')} type="url"/>
        <label className="field">{tr("认证页配色")}<Select {...props('accent')}><option value="blue">{tr("第七网络蓝")}</option><option value="violet">{tr("蓝紫")}</option><option value="teal">{tr("青蓝")}</option></Select></label>
      </div>
      <label className="field">{tr("授权用途说明")}<textarea {...props('description')} placeholder={tr("向用户说明应用如何使用账号资料")} maxLength={400} rows={3}/></label>
    </>}
    {step===1&&<>
      <label className="field">{tr("接入环境")}<Select {...props('environment')} disabled={!!initial.id||migrating}>{Object.entries(envs).map(([k,n])=><option key={k} value={k}>{n}{tr("环境")}</option>)}</Select></label>
      <label className="field">{tr("登录回调地址")}<textarea rows={4} value={urls} required onChange={e=>{lines(e.target.value);preview(undefined)}} placeholder={tr("每行一个完整 HTTPS 地址")}/><small>{tr("最多 32 项，要求精确匹配，不支持通配符。不同环境请单独登记。")}</small></label>
      {external?<><Field label={tr("标识域配置文件地址（选填）")} {...props('sector_identifier_uri')} type="url"
          placeholder="https://example.org/sector.json" hint={tr("回调涉及多个域名时必填。HTTPS 文件应列出全部登录回调地址，使用 JSON 数组。")}/>
        {initial.sector&&<p>{tr("已锁定站点标识域")} <code>{initial.sector}</code></p>}
        <p className="callout">{tr("只支持有后端的网站和 PKCE S256。请关闭自动登录跳转，并在网站本地处理退出。")}</p></>:<>
      <label className="field">{tr("退出回调地址（选填）")}<textarea rows={2} value={logoutUrls} onChange={e=>{changeLogoutUrls(e.target.value);preview(undefined)}} placeholder={tr("每行一个完整地址")}/><small>{tr("全域退出完成后可返回的地址，每行一项，最多 32 项。")}</small></label>
      <Field label={tr("后端退出通知地址（选填）")} {...props('backchannel_logout_uri')} type="url" hint={tr("用独立的 HTTPS 接口接收 OIDC 退出通知（logout_token）。")}/>
      <Field label={tr("事件通知地址（选填）")} {...props('webhook')} type="url" hint={tr("通过公网 HTTPS 接收签名通知。留空时，可由应用后端主动拉取。")}/>
      </>}
    </>}
    {step===2&&<>
      <label className="field">{tr("允许哪些用户进入")}<Select {...props('policy')}>{Object.entries(policies).map(([k,n])=><option value={k} key={k}>{n}</option>)}</Select></label>
      {['any','all'].includes(data.policy)&&<div className="options">
       {groups.data?groups.data.items.map(g=><label className="check" key={g.id}><input type="checkbox" checked={data.groups.includes(g.id)} onChange={()=>toggle('groups',g.id)}/>{g.name} <small>{g.members} {tr("人")}</small></label>):<Loading error={groups.error} retry={groups.reload}/>}
      </div>}
      {!external&&<p className="callout">{tr("准入规则只决定谁能登录。应用可读取当前用户的全部有效身份组，按组的 code 或 UUID 判断业务权限。")}</p>}
      {external&&<>
       {['any','all'].includes(data.policy)&&<p className="callout">{tr("登录时由 DN7 ID 检查身份组。网站要及时停止已登录用户的访问，需在受保护请求上实时检查令牌。敏感服务必须接入实时检查。")}</p>}
       <div className="scope-settings">
        <strong>{tr("登录必需资料")}</strong>
        <small>{tr("勾选后，网站必须申请此项，用户同意后才能登录。未勾选的资料按需申请，由用户选择。")}</small>
        {personalScopes.map(k=><label className="check" key={k}><input type="checkbox" checked={data.required_scopes.includes(k)} onChange={()=>toggle('required_scopes',k)}/>{grantLabels[k]} <code>{k}</code></label>)}
       </div>
      </>}
      <label className="check"><input type="checkbox" checked={data.enabled} disabled={migrating||!canEnable(data.policy,data.groups)} onChange={e=>patch('enabled',e.target.checked)}/>{tr("启用应用")}</label>
      <small>{migrating?tr('迁移目标将保持暂停。请完成账号映射核对后再启用。'):tr('未配置有效准入规则时，所有账号都无法进入，包括超级管理员。')}</small>
    </>}
    {review&&<div className="card inset">
      <Setting icon={<AppWindow/>} title={data.product+' · '+data.name} description={envs[data.environment]+tr('环境 · ')+(data.enabled?policies[data.policy]:tr('未启用'))}/>
      <Setting title={tr("应用类型")} description={appTypes[mode]}/>
      {!external&&<Setting title={tr("身份组")} description={tr("全部有效身份组")}/>}
      {external&&<Setting title={tr("登录必需资料")} description={data.required_scopes.map((k:string)=>grantLabels[k]).join(separator())||tr('仅站点标识')}/>}
      {external&&data.sector_identifier_uri&&<Setting title={tr("标识域配置文件")} description={data.sector_identifier_uri}/>}
      <Setting title={tr("预计可访问用户")} action={String(review.eligible)+tr(' 人')}/>
      <Setting title={tr("新增准入 / 失去准入")} action={review.gained+' / '+review.lost+tr(' 人')}/>
      <Setting title={tr("登录回调地址")} description={urls}/>
      {!external&&logoutUrls.trim()&&<Setting title={tr("退出回调地址")} description={logoutUrls}/>}
      {!external&&data.backchannel_logout_uri&&<Setting title={tr("后端退出通知地址")} description={data.backchannel_logout_uri}/>}
      {!external&&data.webhook&&<Setting title={tr("事件通知地址")} description={data.webhook}/>}
    </div>}
    <Notice>{task.error}</Notice>
    <div className="between">
     <button type="button" className="secondary" disabled={task.busy} onClick={()=>{task.clear();preview(undefined);if(step)next(step-1);else close()}}><ArrowLeft/>{step?tr('上一步'):tr('取消')}</button>
     <Submit busy={task.busy}>{review?tr('确认保存'):step===2?tr('预览影响'):tr('下一步')}<ArrowRight/></Submit>
    </div>
  </form>
 </Dialog>
}
export default function Applications(){
 const apps=useData<{items:Row[]}>('admin/apps')
 const [type,select]=useState<AppType>('internal')
 const visible=apps.data?.items.filter(app=>app.app_type===type)??[]
 const [edit,setEdit]=useState<Row>()
 const [secret,showSecret]=useState<Row>()
 const [change,setChange]=useState<{app:Row;action:string}>()
 const [name,setName]=useState('')
 const {toast}=useDN7()
 const task=useAction()
 function done(result:Row){
    if(result.app_type)select(result.app_type)
    setEdit(undefined);setChange(undefined);apps.reload()
    if(result.secret||result.webhook_secret)showSecret(result)
    else toast(tr('应用设置已更新'))
 }
 function ask(app:Row,action:string){task.clear();setChange({app,action});setName('')}
 return <>
  <div className="section-heading between"><div><h1>{tr("应用管理")}</h1><p>{tr("按应用类型管理登录凭据、准入规则和资料范围。")}</p></div>
    <button className="primary" onClick={()=>setEdit({})}><Plus/>{tr("创建应用")}</button>
  </div>
  <AppTypes value={type} change={select}/>
  {!apps.data?<Loading error={apps.error} retry={apps.reload}/>:!visible.length?<div className="card empty"><AppWindow/>{tr("暂无")}{appTypes[type]}{tr("。创建应用后会在这里显示。")}</div>:
   <div className="app-grid">{visible.map(a=><article className="card app-card" key={a.id}>
     <div className="between"><div className="app-id"><span className="app-tile">{a.name.slice(0,1)}</span><div><strong>{a.name}</strong>
       <small>{a.product} · {envs[a.environment]}</small></div></div><span className={'badge '+(a.enabled?'success':'')}>{a.enabled?tr('已启用'):tr('已暂停')}</span></div>
     <div className="client-code"><code>{a.id}</code><Clip text={a.id}/></div>
     <div className="app-meta"><span>{policies[a.policy]}</span><span>{a.users} {tr("名用户")}</span><span>{a.callbacks.length} {tr("个回调")}</span></div>
     {type==='internal'&&<small className="site-scope">{tr("全部有效身份组")}</small>}
     {type==='authorized'&&<small className="site-scope">{a.sector} · {a.required_scopes.length?tr('必需 ')+a.required_scopes.map((k:string)=>grantLabels[k]).join(separator()):tr('仅要求站点标识')}</small>}
     <div className="actions">
      <button className="secondary" onClick={()=>setEdit(a)}><Pencil/>{tr("编辑")}</button>
      <button className="secondary" onClick={()=>ask(a,a.enabled?'pause':'resume')}>{a.enabled?<Pause/>:<Play/>}{a.enabled?tr('暂停'):tr('启用')}</button>
      <button className="text-btn" onClick={()=>setEdit(applicationDraft(a))}>{tr("迁移")}</button>
      <button className="icon" title={tr("轮换密钥")} onClick={()=>ask(a,'rotate')}><RefreshCw/></button>
      {a.previous_until&&<button className="icon" title={tr("吊销旧密钥")} onClick={()=>ask(a,'revoke')}><KeyRound/></button>}
      <button className="icon negative" title={tr("永久删除")} onClick={()=>ask(a,'delete')}><Trash2/></button>
     </div>
   </article>)}</div>}
   {edit&&<AppForm initial={edit} save={done} close={()=>setEdit(undefined)}/>}
   {secret&&<Dialog title={tr("保存应用凭据")} close={()=>showSecret(undefined)}>
     <div className="stack"><p>{tr("密钥仅在本次显示。请保存到应用后端的安全配置中。")}</p>
     {['id','secret','webhook_secret'].filter(k=>secret[k]).map(k=><div key={k}>
       <label>{k==='id'?'Client ID':k==='secret'?'Client Secret':tr('通知签名密钥')}</label>
       <div className="client-code"><code>{secret[k]}</code><Clip text={secret[k]}/></div></div>)}
       <button className="primary" onClick={()=>showSecret(undefined)}>{tr("已安全保存")}</button></div>
   </Dialog>}
   {change&&<Confirm title={actions[change.action]} close={()=>setChange(undefined)} label={actions[change.action]} danger={['delete','pause','revoke'].includes(change.action)} busy={task.busy} error={task.error}
     accept={()=>task.run(async()=>{
       if(change.action==='delete'&&name!==change.app.name)throw new UserFeedback(tr('请输入完整应用名称'))
       done(await api('admin/apps/change',{id:change.app.id,action:change.action,confirm:true,name}))
     })}>
      <p>{change.app.name} · {({pause:tr('将立即停止本应用的登录与授权。'),resume:tr('将按保存的准入规则重新鉴权。'),delete:tr('永久删除接入配置，无法恢复。应用本身的业务数据由应用管理。'),revoke:tr('旧密钥将立即失效。'),rotate:tr('新密钥只显示一次。旧密钥最多再保留一小时。')} as Record<string,string>)[change.action]}</p>
      {change.action==='delete'&&<Field label={tr("再次输入应用名称")} value={name} onChange={e=>setName(e.target.value)}/>}
   </Confirm>}
 </>
}
