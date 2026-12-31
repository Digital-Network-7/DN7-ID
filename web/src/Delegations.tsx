import { useState } from 'react'
import { api, date, type Row, useDN7, useData, useAction } from './api'
import { tr } from './locale'
import { Brand, Confirm, Loading, Notice, Setting } from './ui'
import { ShieldCheck } from 'lucide-react'

export function Delegations(){
 const {data,error,reload}=useData('account/delegations')
 const [target,set]=useState<Row>()
 const {toast}=useDN7()
 const action=useAction()
 if(!data)return <Loading error={error} retry={reload}/>
 if(!data.items.length)return null
 return <section className="stack">
    <h2>{tr('跨应用委托')}</h2>
    <div className="card">{data.items.map(row=><Setting key={row.id} icon={<ShieldCheck/>}
      title={row.source+' → '+row.target} description={(row.debug?tr('本地调试')+' · ':'')+date(row.changed_at,true)}
      go={row.blocked?undefined:()=>{action.clear();set(row)}} negative={!row.blocked} action={row.blocked?tr('已撤销'):tr('撤销委托')}/>)}</div>
    {target&&<Confirm title={tr('撤销委托')} label={tr('确认撤销')} danger busy={action.busy} error={action.error}
      close={()=>{if(!action.busy)set(undefined)}} accept={()=>action.run(async()=>{
         await api('account/delegations/revoke',{id:target.id});set(undefined);reload();toast(tr('已撤销'))
      })}><p>{target.source} → {target.target}</p><p>{tr('所有设备上的这项委托都会停止。需要恢复时，请在来源应用中主动发起重新授权。')}</p></Confirm>}
 </section>
}

export default function DelegationConfirmation(){
 const {session}=useDN7()
 const request=new URLSearchParams(location.search).get('request')??''
 const valid=/^[A-Za-z0-9_-]{43}$/.test(request)&&!!session.user
 const path='account/delegations/confirmation'
 const {data,error,reload}=useData<Row>(valid?path+'?request='+encodeURIComponent(request):null)
 const [finished,done]=useState<boolean>()
 const task=useAction()
 const decide=(confirm:boolean)=>task.run(async()=>{
    const result=await api<Row>(path,{request,confirm})
    done(result.confirmed)
    if(window.opener&&result.origin===data?.origin){
      window.opener.postMessage({type:'dn7.delegation.confirmed',confirmed:result.confirmed,request},result.origin)
      window.close()
    }
 })
 return <div className="auth-shell"><header className="auth-head"><Brand/></header>
   <main className="card stack local-confirm">
    <h1>{tr('重新授权')}</h1>
    {!valid?<p>{tr('请回到来源应用重新发起授权。')}</p>:finished!==undefined?<p role="status">{finished?tr('已重新授权，请返回来源应用。'):tr('已取消')}</p>:
     !data?<Loading error={error} retry={reload}/>:<>
      {data.debug&&<strong className="debug-warning">{tr('本地调试')}</strong>}
      <Setting icon={<ShieldCheck/>} title={data.source+' → '+data.target} description={<bdi>{data.origin}</bdi>}/>
      <p>{tr('允许来源应用再次以你的身份访问目标服务。具体权限由目标服务决定。')}</p>
      <Notice>{task.error}</Notice>
      <button className="primary" disabled={task.busy} onClick={()=>void decide(true)}>{tr('确认授权')}</button>
      <button className="ghost" disabled={task.busy} onClick={()=>void decide(false)}>{tr('取消')}</button>
     </>}
   </main></div>
}
