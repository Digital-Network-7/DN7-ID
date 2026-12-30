import {Fragment, memo, useEffect, useReducer, useRef, useState, type FormEvent, type ReactNode} from 'react'
import { ArrowRight, AtSign, CalendarDays, ChevronRight, Fingerprint, History, KeyRound, LayoutGrid, Laptop, Mail, MonitorSmartphone, Pencil, Search, ShieldAlert, ShieldCheck, Smartphone, Tablet, Trash2, UserRound } from 'lucide-react'
import {api, date, formObject, message, proof, registerKey, type Items, type Row, type User, useAction, useData, useDN7} from './api'
import {AppTypes, Clip, Confirm, Dialog, Field, formatDN7Id, Loading, Notice, OTP, Pager, QR, Setting, Spinner, Submit, Verify} from './ui'
import {allDevicesNotice,profileNotice,grantLabels,safeNext,signupReturn,type AppType} from './rules'
import {historyPath, historyReducer, initialHistory, watchHistoryEnd} from './history'
import {useRoute} from './router'

import {AvatarPicker} from './AvatarEditor'
import {AppealAlert} from './Appeal'
import {CodeSheet,RecoverySetting} from './RecoveryCodes'

const base='/account/'
function useAppReturn(){
 const {search}=useRoute()
 const ticket=new URLSearchParams(search).get('from')
 const available=!!ticket&&/^[a-zA-Z0-9_-]{43}$/.test(ticket)
 const mounted=useRef(true)
 useEffect(()=>{mounted.current=true;return ()=>{mounted.current=false}},[])
 async function backToApp(cancel=false){
   if(!available||!mounted.current)return false
   try{
     const {url}=await api<{url:string}>('account/return',{ticket,cancel})
     if(!mounted.current)return false
     location.replace(url)
     return true
   }catch{return false}
 }
 return {available,backToApp}
}
function ReturnLink(){
 const {available,backToApp}=useAppReturn()
 const {toast}=useDN7()
 const task=useAction()
 if(!available)return null
 return <button className="secondary return-link" disabled={task.busy} onClick={()=>task.run(async()=>{
   if(!await backToApp(true))toast('返回链接已失效，请直接打开原应用')
 })}>返回来源应用 <ArrowRight/></button>
}
const pages=[
  ['overview','个人资料',UserRound],['security','账号安全',ShieldCheck],
  ['devices','登录设备',MonitorSmartphone],['grants','关联应用',Fingerprint],['history','安全记录',History],
] as const
const devices:Record<string,string>={desktop_web:'电脑网页端',phone_web:'手机网页端',tablet_web:'平板网页端'}

export default function Account({user,section}:{user:User;section:string}){
 const {revision}=useRoute()
 const views: Record<string,ReactNode>={
  overview:<Profile key={user.id} user={user}/>,security:<Security key={user.id} user={user}/>,
  devices:<Devices/>,grants:<Grants/>,history:<Records key={user.id}/>,delete:<Delete user={user}/>
 }
 // Older application links can still target /account/profile.
 const key=section==='profile'||!Object.hasOwn(views,section)?'overview':section
 return <main className="account-main" data-workspace="" tabIndex={-1}>
   <nav className="tabs" aria-label="账号中心">{pages.map(([k,n,Icon])=><a key={k} href={base+(k==='overview'?'':k)} aria-current={k===key?'page':undefined}><Icon/>{n}</a>)}</nav>
   <Fragment key={revision}>
     <ReturnLink/>
     <AppealAlert/>
     {views[key]}
   </Fragment>
   <footer><span>第七网络 · 账号中心</span><div><a href="/docs" target="_blank" rel="noopener noreferrer">技术文档</a><a href="/terms">用户协议</a><a href="/privacy">隐私政策</a></div></footer>
 </main>
}
function Profile({user:u}:{user:User}){
 const {backToApp}=useAppReturn()
 const {data}=useData('account/devices')
 const {data:grants}=useData('account/grants')
 const recent=useData('account/history?view=recent')
 const [edit,setEdit]=useState(false)
 const {refresh,toast}=useDN7()
 const safe=u.keys>0||u.totp_enabled
 return <div className="stack section-stack">
   <div className="profile-hero">
     <div className="hero-decoration"><div className="hero-circles"/></div>
     <AvatarPicker user={u} updated={async()=>{
       if(await backToApp())return
       await refresh();recent.reload();toast('头像已更新')
     }}/>
     <div className="grow">
       <div className="profile-name">
         <h1 title={u.nickname}>{u.nickname}</h1>
         <button type="button" className="edit-nickname" aria-label="修改昵称" title="修改昵称" onClick={()=>setEdit(true)}><Pencil size={13}/></button>
       </div>
       <div className="inline">{formatDN7Id(u.id)} <Clip text={String(u.id)} subject="数字 ID"/></div>
       <div className="inline registered"><CalendarDays/>注册时间 <time dateTime={u.created_at}>{date(u.created_at)}</time></div>
     </div>
   </div>
   <div className="quick-grid">
     <a className="card quick-link" href="/account/security"><ShieldCheck/><span>账号安全</span><strong>{safe?'二次验证已开启':'设置二次验证'}</strong><ChevronRight/></a>
     <a className="card quick-link" href="/account/devices"><MonitorSmartphone/><span>登录设备</span><strong>{data?data.items.length+' 台在线':'查看在线设备'}</strong><ChevronRight/></a>
     <a className="card quick-link" href="/account/grants"><LayoutGrid/><span>关联应用</span><strong>{grants?(grants.more?'30+':grants.items.length)+' 个已关联':'管理应用资料'}</strong><ChevronRight/></a>
   </div>
   <RecentActivity data={recent.data} error={recent.error} retry={recent.reload}/>
   {edit&&<ProfileEditor user={u} close={()=>setEdit(false)} updated={recent.reload}/>}
 </div>
}
export function RecentActivity({data,error,retry}:{data?:Items;error?:string;retry:()=>void}){
 return <div className="card">
   <div className="card-title"><h2>近期账号活动</h2><a href="/account/history">全部记录 <ArrowRight/></a></div>
   {data?data.items.slice(0,3).map((r,i)=><RecordRow key={i} item={r}/>):<Loading error={error} retry={retry}/>}
   {data?.items.length===0&&<div className="empty">暂无安全记录</div>}
 </div>
}
function RecordRow({item:r}:{item:Row}){
 return <Setting icon={<History/>} title={r.label||r.action} description={[r.detail?.os,r.detail?.browser,r.ip].filter(Boolean).join(' · ')} action={<small>{date(r.at)}</small>}/>
}

function Heading({title,children}:{title:string;children:ReactNode}){
 return <div className="section-heading"><h1>{title}</h1><p>{children}</p></div>
}

export function ProfileEditor({user,close,updated}:{user:User;close:()=>void;updated:()=>void}){
 const {backToApp}=useAppReturn()
 const {refresh,toast,broadcast}=useDN7()
 const action=useAction()
 const save=(e:FormEvent<HTMLFormElement>)=>{
   e.preventDefault()
   const values=formObject(e.currentTarget)
   void action.run(async()=>{
     await api('account/profile',values)
     broadcast('profile')
     if(await backToApp())return
     close()
     await refresh()
     updated()
     toast('资料已更新')
   })
 }
 return <Dialog title="修改昵称" close={close}>
   <form className="stack" onSubmit={save}>
    <Field label="昵称" name="nickname" defaultValue={user.nickname} required maxLength={40}/>
    <p className="callout">{profileNotice}</p>
    <Notice>{action.error}</Notice><Submit busy={action.busy}>保存并同步</Submit>
   </form>
 </Dialog>
}
function Security({user:u}:{user:User}){
 const {backToApp}=useAppReturn()
 const {session,refresh,toast,broadcast}=useDN7()
 const nextRename=u.renamed_at?Date.parse(u.renamed_at)+30*86400000:0
 const locked=nextRename>Date.now()
 const keys=useData('account/keys')
 const [codes,setCodes]=useState<string[]>()
 const {search}=useRoute()
 const params=new URLSearchParams(search)
 const nextApp=signupReturn(search)
 function clearEmailStep(){
   try{sessionStorage.removeItem('dn7-pending-email')}catch{/* private storage is optional */}
 }
 const later=nextApp&&!u.email?<button type="button" className="text-btn" onClick={()=>{
   clearEmailStep()
   location.replace(nextApp)
 }}>稍后验证邮箱，继续访问应用 <ArrowRight/></button>:null
 const pending=useState<Row|undefined>(()=> {
   if(params.get('verify')!=='1'||u.email)return
   try{return JSON.parse(sessionStorage.getItem('dn7-pending-email')||'null')}catch{return}
 })[0]
 const promptBind=!u.email&&session.mail&&params.get('bind')==='1'
 const [dialog,set]=useState(pending?.ticket?'email/finish':promptBind?'email/start':'')
 const [step,setStep]=useState<Row>(pending||{})
 const action=useAction()
 function open(d:string,data:Row={}){set(d);setStep(data);action.clear()}
 function submit(e:FormEvent<HTMLFormElement>){
   e.preventDefault(); const values=formObject(e.currentTarget)
   void action.run(async()=>{
      let reply:Row|undefined
      if(dialog==='key'){reply=await registerKey(await proof(u,values))}
      else if(dialog.endsWith('/start')){
        const res=await api('account/'+dialog,await proof(u,values))
        open(dialog.replace('start','finish'),res);return
      }else if(dialog.endsWith('/finish')){
        reply=await api('account/'+dialog,{...values,ticket:step.ticket})
        if(dialog==='email/finish'){
          clearEmailStep()
          if(nextApp){location.replace(nextApp);return}
          if(pending?.next){location.replace(safeNext(pending.next));return}
        }
      }else if(dialog==='username'){
        await api('account/username',await proof(u,values))
      }else if(dialog==='password'){
        await api('account/password',await proof(u,values))
        broadcast('logout');if(!await backToApp())location.replace('/');return
      }else if(dialog==='remove'){
        await api('account/factors/remove',await proof(u,{...values,id:step.id}))
      }
      open('')
      broadcast('profile')
      if(reply?.codes){setCodes(reply.codes);await refresh();keys.reload();return}
      if(await backToApp())return
      await refresh()
      if(dialog!=='username')keys.reload()
      toast('账号安全设置已更新')
   })
 }
 const title:Record<string,string>={username:'修改用户名','email/start':u.email?'更换邮箱':'绑定邮箱','email/finish':'验证邮箱',
   'totp/start':'设置动态验证','totp/finish':'绑定验证器',key:'添加安全密钥',remove:'移除验证方式',password:'修改密码'}
 return <div className="stack section-stack">
   <Heading title="账号安全">管理登录凭据和身份验证方式。</Heading>
   {!promptBind&&params.get('pending')==='1'&&!u.email&&<p className="callout">注册成功，邮箱暂未绑定。请检查地址并在这里重新验证。</p>}
   {!dialog&&later}
   {!session.mail&&<p className="callout">邮件服务尚未配置，暂时无法发送验证码和重置链接。</p>}
   <div className="card">
    <Setting icon={<AtSign/>} title="用户名" description={u.username} go={locked?undefined:()=>open('username')}
      action={locked?<small>{date(new Date(nextRename))} 后可修改</small>:'修改'}/>
    <Setting icon={<Mail/>} title="绑定邮箱" description={u.email||'未绑定，可用于登录和找回密码'} go={session.mail?()=>open('email/start'):undefined} action={u.email?'更换':'绑定'}/>
    <Setting icon={<KeyRound/>} title="登录密码" description="修改后 DN7 ID 将在所有设备上退出，保留应用授权" go={()=>open('password')} action="修改"/>
   </div>
   <div className="card">
     <Setting title="验证器" icon={<Fingerprint/>} description={u.totp_enabled?'使用验证器的动态验证码':'通过验证器应用生成 6 位验证码'}
       go={()=>open('totp/start')} action={u.totp_enabled?'更换':'设置'}
       onRemove={u.totp_enabled&&(!u.owner||u.keys>0)?()=>open('remove',{id:'totp'}):undefined}/>
     <Setting title="安全密钥" icon={<ShieldCheck/>} description="使用支持 WebAuthn 的安全密钥" go={()=>open('key')} action="添加"/>
     {keys.data?.items.map(k=><Setting key={k.id} title={k.label} description={'添加于 '+date(k.created_at)}
       action={(!u.owner||u.totp_enabled||u.keys>1)&&<button className="text-btn negative" onClick={()=>open('remove',k)}>移除</button>}/>)}
     {(u.keys>0||u.totp_enabled)&&<RecoverySetting key={codes?'new':'saved'} user={u}/>}
     <Notice>{keys.error}</Notice>
   </div>
   <div className="card">
     <Setting title="账号被盗" description="退出全部设备并撤销所有授权应用的权限" icon={<ShieldAlert/>} negative action="紧急处理" go={()=>open('compromised')}/>
     <Setting title="注销账号" description="了解注销影响及 15 天撤销期" icon={<Trash2/>} negative href="/account/delete"/></div>
   {codes&&<CodeSheet codes={codes} done={()=>{setCodes(undefined);void backToApp()}}/>}
   {dialog==='compromised'&&<Confirm title="确认账号被盗？" label="退出并撤销授权" danger busy={action.busy} error={action.error} close={()=>open('')} accept={()=>action.run(async()=>{
      await api('account/exit',{target:'compromised',confirm:true})
      broadcast('logout')
      location.replace(session.mail&&u.email?'/forgot':'/')
   })}>
     <p>全部设备上的 DN7 ID 与内部应用将退出，所有授权应用的授权会被撤销。授权网站可能仍保持本地登录，请到各站检查。此操作会记入安全记录。</p>
     <p>原密码仍然有效。{session.mail&&u.email?'退出后请立即通过已验证邮箱重置密码。':'请在可信设备上重新登录并修改密码。无法登录时，请提交账号申诉。'}</p>
   </Confirm>}
   {dialog&&dialog!=='compromised'&&<Dialog title={title[dialog]} close={()=>open('')}>
     <form className="stack" key={dialog} onSubmit={submit}>
       {dialog==='username'&&<>
         <Field label="新用户名" name="username" required minLength={3} maxLength={20} hint="每 30 天可修改一次。旧名立即停用，并为你保留 90 天。"/>
         <p className="callout">新用户名会用于登录 DN7 ID 和识别你在内部应用中的账号。授权网站无法读取用户名。</p>
       </>}
       {dialog==='key'&&<Field label="密钥名称" name="label" required maxLength={48} placeholder="例如，随身安全密钥"/>}
       {dialog==='email/start'&&<Field label="新邮箱" name="email" type="email" required autoComplete="email" hint={u.email?'需要同时验证原邮箱与新邮箱。':'验证后即可通过邮箱登录。'}/>}
       {dialog==='email/finish'&&<><p>验证码已加入发送队列，10 分钟内有效。</p>{step.old_required&&<OTP name="old_code" label="原邮箱验证码"/>}<OTP name="code" label="新邮箱验证码"/></>}
       {dialog==='email/finish'&&later}
       {dialog==='totp/finish'&&<><QR data={step}/><OTP/></>}
       {dialog==='remove'&&<p>请确认移除 {step.label||'验证器'}。移除后无法再用该方式登录。</p>}
       {!dialog.endsWith('finish')&&<Verify user={u}/>}
       {dialog==='password'&&<>
         <Field label="新密码" type="password" name="new_password" autoComplete="new-password" required/>
         <Field label="确认新密码" type="password" name="confirm" autoComplete="new-password" required/>
         <small>{allDevicesNotice}此前的授权选择会保留。</small>
       </>}
       <Notice>{action.error}</Notice>
       <Submit busy={action.busy} kind={dialog==='remove'?'danger':'primary'}>{dialog.endsWith('start')?'下一步':dialog==='remove'?'确认移除':'验证并保存'}</Submit>
     </form>
   </Dialog>}
 </div>
}

export function DeviceItem({item:r,exit}:{item:Row;exit:()=>void}){
 const Icon=r.device==='phone_web'?Smartphone:r.device==='tablet_web'?Tablet:Laptop
 return <Setting icon={<Icon/>} title={r.os+' · '+r.browser} description={<>{devices[r.device]||r.device} · {r.ip} {r.region}<br/>最近活动 {date(r.last_seen)}</>}
   action={r.current?<span className="badge success">当前设备</span>:<button className="secondary" onClick={exit}>退出此设备</button>}/>
}
function Devices(){
 const {backToApp}=useAppReturn()
 const {data,error,reload}=useData('account/devices')
 const [target,set]=useState('')
 const {broadcast,toast}=useDN7()
 const action=useAction()
 return <><Heading title="登录设备">查看当前在线的设备和浏览器，可单独退出任一会话。</Heading>
 <div className="card">{data?data.items.map(r=><DeviceItem key={r.id} item={r} exit={()=>set(r.id)}/>):<Loading error={error} retry={reload}/>}</div>
 <div className="end section-actions"><button className="secondary" disabled={(data?.items.length||0)<2} onClick={()=>set('others')}>退出其他设备</button>
 <button className="secondary negative" onClick={()=>set('all')}>退出全部设备</button></div>
 {target&&<Confirm title="确认退出设备" close={()=>set('')} danger busy={action.busy} error={action.error} label="确认退出" accept={()=>action.run(async()=>{
   await api('account/exit',{target});if(target==='all'){broadcast('logout');if(!await backToApp())location.replace('/');return}
   set('');if(await backToApp())return;reload();toast('所选设备已退出')
 })}>{target==='all'?'包括当前设备在内，所有设备':target==='others'?'除当前设备外，其他设备':'该设备'}上的 DN7 ID 和内部应用将退出，授权网站可能仍保持登录。</Confirm>}
 </>
}

export function Association({app,revoke}:{app:Row;revoke:(scope:string)=>void}){
 const internal=app.app_type==='internal'
 const approved:string[]=app.approved.filter((k:string)=>Object.hasOwn(grantLabels,k))
 return <div className="card association">
   <Setting icon={<LayoutGrid/>} title={app.product+' · '+app.name} description={'关联于 '+date(app.since,true)}
     action={<span className={'badge '+(app.active?'success':'')}>{app.active?'已关联':'已暂停'}</span>}/>
   {internal?<Setting title="基础账号信息" description="数字 ID、用户名、昵称、头像、邮箱验证状态、二次验证状态及相关身份组" action="统一提供"/>:
    <Setting title="站点标识" description="用于识别本网站的账号" action="登录必需"/>}
   {approved.map(k=><Setting key={k} title={grantLabels[k]} action={internal?'按需提供':app.required_scopes?.includes(k)?'登录必需':
     <button className="text-btn negative" onClick={()=>revoke(k)}>撤销此项</button>}/>)}
   {!internal&&<div className="end"><button className="secondary negative" onClick={()=>revoke('all')}>撤销全部授权</button></div>}
 </div>
}
function Grants(){
 const {backToApp}=useAppReturn()
 const [type,change]=useState<AppType>('authorized')
 const [page,setPage]=useState(1)
 const {data,error,reload}=useData('account/grants?view='+type+'&page='+page)
 const {toast}=useDN7()
 const action=useAction()
 const [target,set]=useState<Row>()
 const whole=target?.scope==='all'
 return <div className="stack section-stack">
  <Heading title="关联应用">查看已登录的内部应用，管理其他网站的资料授权。</Heading>
  <AppTypes value={type} change={v=>{setPage(1);change(v)}}/>
  <p>{type==='internal'?'内部应用与 DN7 ID 统一登录和退出。此处可查看应用使用过的资料，修改昵称和头像仍需本人确认。':'你可以撤销可选资料或整个应用的授权。登录必需的资料只能随整个应用一同撤销。'}</p>
  {!data?<Loading error={error} retry={reload}/>:!data.items.length?
    <div className="card empty"><LayoutGrid/>{type==='internal'?'暂无关联的内部应用':'暂无已授权的应用'}</div>:
    data.items.map(app=><Association key={app.id} app={app} revoke={scope=>{action.clear();set({scope,client_id:app.id,name:app.name})}}/>)}
  <Pager page={page} more={data?.more} set={setPage}/>
  {target&&<Confirm title={whole?'撤销此应用的全部授权？':'撤销资料授权？'} danger label="确认撤销" close={()=>set(undefined)} busy={action.busy} error={action.error}
    accept={()=>action.run(async()=>{
      await api('account/revoke',{client_id:target.client_id,scope:target.scope,confirm:true})
      set(undefined)
      if(await backToApp())return
      if(whole&&data?.items.length===1&&page>1)setPage(page-1)
      else reload()
      toast('已撤销授权')
    })}>
    <p>{whole?target.name+' 在全部设备上的访问令牌将失效。下次登录需要重新授权。':
      target.name+' 将不能继续读取「'+grantLabels[target.scope]+'」，你仍可登录该应用。'}</p>
    <p>该网站已保存的资料和本地登录可能仍然保留。</p>
  </Confirm>}
 </div>
}
const HistoryRow=memo(RecordRow)
function Records(){
 const [draft,setDraft]=useState('')
 const [query,setQuery]=useState('')
 const search=(e:FormEvent<HTMLFormElement>)=>{
   e.preventDefault()
   const term=draft.trim()
   setDraft(term)
   setQuery(term)
 }
 return <>
   <div className="between history-heading">
     <Heading title="安全记录">查看最近 90 天的登录与账号安全操作。</Heading>
     <form className="search" role="search" aria-label="搜索安全记录" onSubmit={search}>
       <Search/>
       <input type="search" name="q" aria-label="搜索安全记录" placeholder="操作、系统、浏览器或 IP"
         maxLength={64} autoComplete="off" value={draft} onChange={e=>{
           setDraft(e.target.value)
           if(!e.target.value)setQuery('')
         }}/>
       <button type="submit">搜索</button>
     </form>
   </div>
   {query&&<div className="between history-filter">
     <span>搜索结果 · <bdi>{query}</bdi></span>
     <button className="text-btn" type="button" onClick={()=>{setDraft('');setQuery('')}}>清除搜索</button>
   </div>}
   <HistoryList key={query} query={query}/>
 </>
}
function HistoryList({query}:{query:string}){
 const [{items,page,phase,error},dispatch]=useReducer(historyReducer,initialHistory)
 const end=useRef<HTMLDivElement>(null)
 useEffect(()=>{
   if(phase==='ready' && end.current){
     return watchHistoryEnd(end.current,()=>dispatch({type:'load'}))
   }
   if(phase!=='loading') return
   const read=new AbortController()
   api<Items>(historyPath(page,query),undefined,read.signal).then(
     data=>{if(!read.signal.aborted) dispatch({type:'success',data})},
     err=>{if(!read.signal.aborted) dispatch({type:'failure',error:message(err)})}
   )
   return ()=>read.abort()
 },[page,phase,query])

 return <>
   <div className="card" aria-busy={phase==='loading'}>
     {items.map((r,i)=><HistoryRow item={r} key={i}/>)}
     {phase==='done' && !items.length && <div className="empty" role="status">{query?'没有匹配的安全记录':'暂无安全记录'}</div>}
     {phase==='loading' && !items.length && <Loading/>}
     {phase==='error' && <Loading error={error} retry={()=>dispatch({type:'load'})}/>}
   </div>
   <div ref={end} className="history-end" role="status">
     {items.length>0 && phase==='loading' && <Spinner/>}
     {items.length>0 && phase==='done' && <small>{query?'已显示全部搜索结果':'已显示全部记录'}</small>}
   </div>
 </>
}
function Delete({user:u}:{user:User}){
 const {backToApp}=useAppReturn()
 const {broadcast}=useDN7()
 const action=useAction()
 return <><Heading title="注销账号">该操作会影响所有使用此 DN7 ID 的应用。</Heading>
 <div className="card padded stack">
   <p>提交后，{allDevicesNotice}你有 15 天时间重新验证身份并撤销申请，期间账号暂停使用。</p>
   <p>期满后账号资料会被清理。内部应用会收到注销通知，授权应用由管理员跟进处理。数字 ID 永不回收，原用户名保留 90 天。邮箱解除绑定后可重新注册。</p>
   {u.owner?<Notice>你是唯一的超级管理员，请先在管理后台移交权限或办理服务关闭。</Notice>:
   <form className="stack" onSubmit={e=>{e.preventDefault();const v=formObject(e.currentTarget)
     void action.run(async()=>{await api('account/delete',await proof(u,{...v,confirm:true}));broadcast('logout');if(!await backToApp())location.replace('/')})}}>
     <Verify user={u}/><label className="check"><input type="checkbox" required/>我已了解注销对所有关联应用的影响</label>
     <Notice>{action.error}</Notice><Submit busy={action.busy} kind="danger">申请注销</Submit>
   </form>}
   <a href="/account/security">返回账号安全</a>
 </div></>
}
