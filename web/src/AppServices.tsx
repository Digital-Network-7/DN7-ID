import { useState } from 'react'
import { date, type Row, useDN7, useData } from './api'
import { tr } from './locale'
import { useAdminAction } from './AdminVerification'
import { Confirm, Dialog, Field, Loading, Setting } from './ui'
import { Layers, Server } from 'lucide-react'

export const defaults={
  service_key:'',login_enabled:true,can_call:false,can_provide:false,api_url:'',debug_api_url:'',
  source_verify_url:'',debug_verify_url:'',manual_origins:[],capabilities:[],protocol_version:1,min_protocol_version:1,
}

const words=(input:string[]|string)=>Array.from(new Set((Array.isArray(input)?input.join('\n'):input).split(/[\n,]+/).map(s=>s.trim()).filter(Boolean)))
export function servicePayload(form:Row){
  const {service_key,login_enabled,can_call,can_provide,api_url,debug_api_url,source_verify_url,debug_verify_url,
    manual_origins,capabilities,protocol_version,min_protocol_version}=form
  return {service_key,login_enabled,can_call,can_provide,api_url,debug_api_url,source_verify_url,debug_verify_url,
    manual_origins:words(manual_origins),capabilities:words(capabilities),protocol_version:Number(protocol_version),min_protocol_version:Number(min_protocol_version)}
}
type Fields={data:Row;patch:(field:string,value:unknown)=>void}
export function Identification({data,patch}:Fields){
  return <>
    <Field label={tr('服务标识')} value={data.service_key} required disabled={!!data.id}
      pattern="[a-z][a-z0-9\-]{2,31}" minLength={3} maxLength={32} autoComplete="off" spellCheck={false}
      placeholder="drive" onChange={e=>patch('service_key',e.target.value)}
      hint={tr('以小写字母开头，可用数字和短横线，共 3 至 32 位。保存后不可更改或复用。')}/>
    <div className="service-flags">
      {([['login_enabled',tr('用户登录')],['can_call',tr('调用服务')],['can_provide',tr('提供服务')]] as const).map(([key,label])=>
        <label className="check" key={key}><input type="checkbox" checked={data[key]} onChange={e=>patch(key,e.target.checked)}/>{label}</label>)}
    </div>
  </>
}
export function Endpoints({data,patch}:Fields){
 const value=(key:string)=>({value:data[key],onChange:(e:React.ChangeEvent<HTMLInputElement>)=>patch(key,e.target.value)})
 const multi=(key:string)=>({value:Array.isArray(data[key])?data[key].join('\n'):data[key],onChange:(e:React.ChangeEvent<HTMLTextAreaElement>)=>patch(key,e.target.value)})
 return <details className="service-fields" open={data.can_provide||data.can_call}>
   <summary><Server size={16}/>{tr('服务配置')}</summary>
   <div className="stack">
     <Field label={tr('服务 API 地址')} {...value('api_url')} placeholder="https://drive.dn7.cn/api" type="url" hint={tr('留空时使用应用首页的来源地址。')}/>
     <label className="field">{tr('服务能力')}<textarea {...multi('capabilities')} placeholder={'storage.read\nstorage.write'} rows={2} spellCheck={false}/></label>
     <div className="columns">
       <Field label={tr('协议版本')} type="number" {...value('protocol_version')} min={1} max={65535} required/>
       <Field label={tr('最低兼容版本')} type="number" {...value('min_protocol_version')} min={1} max={data.protocol_version} required/>
     </div>
     <label className="field">{tr('额外可信来源')}<textarea {...multi('manual_origins')} placeholder="https://desk.dn7.cn" rows={2} spellCheck={false}/>
       <small>{tr('每行一个 DN7 HTTPS 来源。已登记的登录回调来源自动参与核验。')}</small></label>
     <Field label={tr('来源会话核验地址')} type="url" {...value('source_verify_url')} placeholder="https://desk.dn7.cn/api/dn7/session/verify"
       hint={tr('应用独立维护登录会话时必填。')}/>
     <Field label={tr('调试服务地址')} type="url" {...value('debug_api_url')} placeholder="https://drive-test.dn7.cn/api"/>
     <Field label={tr('调试会话核验地址')} type="url" {...value('debug_verify_url')} placeholder="https://desk-test.dn7.cn/api/dn7/session/verify"
       hint={tr('真实联调需要 ID 可访问的隔离服务。未配置时不会回退到正式服务。')}/>
   </div>
 </details>
}

export function Instances({app,close}:{app:Row;close:()=>void}){
 const {data,error,reload}=useData('admin/apps/'+encodeURIComponent(app.id)+'/instances')
 const [target,set]=useState<Row>()
 const task=useAdminAction()
 const {toast}=useDN7()
 return <>{!target?<Dialog title={tr('管理实例')} close={close}>
   <div className="stack">
     <Setting icon={<Server/>} title={app.name} description={app.service_key}/>
     {!data?<Loading error={error} retry={reload}/>:data.items.length===0?<p className="empty">{tr('暂无实例')}</p>:
       data.items.map(item=><Setting key={item.instance_id} icon={<Layers/>} title={item.label||item.instance_id}
         description={<>{item.label&&<><bdi>{item.instance_id}</bdi><br/></>}{item.debug?tr('本地调试'):tr('正式凭据')} · {date(item.last_seen,true)}
           {item.status==='offline'&&' · '+tr('长期离线')}</>}
         action={item.revoked_at?tr('已撤销'):tr('撤销实例')} negative={!item.revoked_at}
         go={item.revoked_at?undefined:()=>{task.clear();set(item)}}/>)}
   </div>
 </Dialog>:<Confirm title={tr('撤销实例')} danger busy={task.busy} error={task.error} label={tr('确认撤销')}
   close={()=>{if(!task.busy)set(undefined)}} accept={()=>task.run(async()=>{
     if(await task.post('admin/apps/instances/revoke',{id:app.id,instance_id:target.instance_id})){
       set(undefined);reload();toast(tr('已撤销'))
     }
   })}><p>{tr('仅撤销此实例，其他实例继续运行。')}</p><code>{target.instance_id}</code></Confirm>}
   {task.verification}
 </>
}
