import { Delegations } from './Delegations'
import {language,labels as uiLabels,snapshot,tr,UserFeedback} from './locale.ts'
import {RegistrationMark} from './ui'
import {Fragment, memo, useEffect, useReducer, useRef, useState, type FormEvent, type ReactNode} from 'react'
import { ArrowRight, AtSign, CalendarDays, ChevronRight, Fingerprint, History, KeyRound, LayoutGrid, Laptop, Mail, MonitorSmartphone, Pencil, Search, ShieldAlert, ShieldCheck, Smartphone, Tablet, Trash2, UserRound } from 'lucide-react'
import {api, date, formObject, message, RequestError, type Items, type Row, type User, useAction, useData, useDN7} from './api'
import {AppTypes, Clip, Confirm, Dialog, Field, NicknameField, formatDN7Id, Loading, Notice, OTP, Pager, QR, Setting, Spinner, Submit, UsernameHint} from './ui'
import {EmailCodeForm} from './EmailCodeForm'
import {allDevicesNotice,profileNotice,grantLabels,safeNext,signupReturn,type AppType} from './rules'
import {historyPath, historyReducer, initialHistory, watchHistoryEnd} from './history'
import {useRoute} from './router'

import {PasskeyManager,Passkeys} from './Passkeys'
import {useStepUp} from './StepUp'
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
   if(!await backToApp(true))toast(tr('返回链接已失效，请直接打开原应用'),'error')
 })}>{tr("返回来源应用")} <ArrowRight/></button>
}
const pages=uiLabels([
  ['overview','个人资料',UserRound,'资料'],['security','账号安全',ShieldCheck,'安全'],
  ['devices','登录设备',MonitorSmartphone,'设备'],['grants','关联应用',Fingerprint,'应用'],['history','安全记录',History,'记录'],
] as const)
const devices:Record<string,string>=uiLabels({desktop_web:'电脑网页端',phone_web:'手机网页端',tablet_web:'平板网页端'})

export default function Account({user,section}:{user:User;section:string}){
 const {revision,path}=useRoute()
 const views: Record<string,ReactNode>={
  overview:<Profile key={user.id} user={user}/>,
  security:path==='/account/security/passkeys'?<PasskeyManager user={user}/>:<Security key={user.id} user={user}/>,
  devices:<Devices/>,grants:<Grants/>,history:<Records key={user.id}/>,delete:<Delete user={user}/>
 }
 // Older application links can still target /account/profile.
 const key=section==='profile'||!Object.hasOwn(views,section)?'overview':section
 const compactLabels=!language.startsWith('zh')
 return <main className="account-main" data-workspace="" tabIndex={-1}>
   <nav className="tabs" aria-label={tr("账号中心")}>
    {pages.map(([k,name,Icon,short])=><a key={k} href={base+(k==='overview'?'':k)} aria-current={k===key?'page':undefined}
      aria-label={compactLabels?name:undefined}>
      <Icon aria-hidden/>
      {compactLabels?<><span className="tab-long">{name}</span><span className="tab-compact" aria-hidden="true">{short}</span></>:name}
    </a>)}
   </nav>
   <div className="account-body">
     <Fragment key={revision}>
       <ReturnLink/>
       <AppealAlert/>
       {views[key]}
     </Fragment>
     <footer><span>{tr("第七网络 · 账号中心")}</span><div><a href="/terms">{tr("用户协议")}</a><a href="/privacy">{tr("隐私政策")}</a><RegistrationMark/></div></footer>
   </div>
 </main>
}
function Profile({user:u}:{user:User}){
 const {backToApp}=useAppReturn()
 const {data}=useData('account/devices')
 const {data:grants}=useData('account/grants')
 const recent=useData('account/history?view=recent')
 const [edit,setEdit]=useState(false)
 const {refresh,toast}=useDN7()
 const safe=u.totp_enabled
 return <div className="stack section-stack">
   <div className="profile-hero">
     <div className="hero-decoration"><div className="hero-circles"/></div>
     <AvatarPicker user={u} updated={async()=>{
       if(await backToApp())return
       await refresh();recent.reload();toast(tr('头像已更新'))
     }}/>
     <div className="grow">
       <div className="profile-name">
         <h1 title={u.nickname}>{u.nickname}</h1>
         <button type="button" className="edit-nickname" aria-label={tr("修改昵称")} title={tr("修改昵称")} onClick={()=>setEdit(true)}><Pencil size={13}/></button>
       </div>
       <div className="inline">{formatDN7Id(u.id)} <Clip text={String(u.id)} subject={tr("数字 ID")}/></div>
       <div className="inline registered"><CalendarDays/>{tr("注册时间")} <time dateTime={u.created_at}>{date(u.created_at)}</time></div>
     </div>
   </div>
   <div className="quick-grid">
     <a className="card quick-link" href="/account/security"><ShieldCheck/><span>{tr("账号安全")}</span><strong>{safe?tr('二次验证已开启'):tr('设置二次验证')}</strong><ChevronRight/></a>
     <a className="card quick-link" href="/account/devices"><MonitorSmartphone/><span>{tr("登录设备")}</span><strong>{data?data.items.length+tr(' 台在线'):tr('查看在线设备')}</strong><ChevronRight/></a>
     <a className="card quick-link" href="/account/grants"><LayoutGrid/><span>{tr("关联应用")}</span><strong>{grants?(grants.more?'30+':grants.items.length)+tr(' 个已关联'):tr('管理应用资料')}</strong><ChevronRight/></a>
   </div>
   <RecentActivity data={recent.data} error={recent.error} retry={recent.reload}/>
   {edit&&<ProfileEditor user={u} close={()=>setEdit(false)} updated={recent.reload}/>}
 </div>
}
export function RecentActivity({data,error,retry}:{data?:Items;error?:string;retry:()=>void}){
 return <div className="card">
   <div className="card-title"><h2>{tr("近期账号活动")}</h2><a href="/account/history">{tr("全部记录")} <ArrowRight/></a></div>
   {data?data.items.slice(0,3).map((r,i)=><RecordRow key={i} item={r}/>):<Loading error={error} retry={retry}/>}
   {data?.items.length===0&&<div className="empty">{tr("暂无安全记录")}</div>}
 </div>
}
function RecordRow({item:r}:{item:Row}){
 return <Setting icon={<History/>} title={tr(r.label||r.action)} description={[r.detail?.origin,r.detail?.os,r.detail?.browser,r.ip].filter(Boolean).join(' · ')} action={<small>{date(r.at)}</small>}/>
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
     toast(tr('资料已更新'))
   })
 }
 return <Dialog title={tr("修改昵称")} close={close}>
   <form className="stack" onSubmit={save}>
    <NicknameField defaultValue={user.nickname}/>
    <p className="callout">{tr(profileNotice)}</p>
    <Notice>{action.error}</Notice><Submit busy={action.busy}>{tr("保存并同步")}</Submit>
   </form>
 </Dialog>
}
function Security({user:u}:{user:User}){
 const {backToApp}=useAppReturn()
 const {session,refresh,toast,broadcast}=useDN7()
 const nextRename=u.renamed_at?Date.parse(u.renamed_at)+30*86400000:0
 const locked=nextRename>Date.now()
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
 }}>{tr("稍后验证邮箱，继续访问应用")} <ArrowRight/></button>:null
 const pending=useState<Row|undefined>(()=> {
   if(params.get('verify')!=='1'||u.email)return
   try{return JSON.parse(sessionStorage.getItem('dn7-pending-email')||'null')}catch{return}
 })[0]
 const promptBind=!u.email&&session.mail&&params.get('bind')==='1'
 const [dialog,set]=useState(pending?.ticket?'email/finish':promptBind?'email/start':'')
 const [step,setStep]=useState<Row>(pending||{})
 const action=useAction()
 const {verify,verification}=useStepUp()
 function open(d:string,data:Row={}){set(d);setStep(data);action.clear()}
 function commit(values:Record<string,string>){
   void action.run(async()=>{
      let reply:Row|undefined
      if(dialog==='email/start'||dialog==='totp/start'){
        const proof=dialog==='email/start'?await verify('email',values.email):await verify('totp')
        if(!proof)return
        const res=await api('account/'+dialog,dialog==='email/start'?{email:values.email,...proof}:proof)
        if(dialog==='email/start')toast(tr('验证码已加入发送队列'),'info')
        open(dialog.replace('start','finish'),dialog==='email/start'?{...res,destination:values.email}:res);return
      }else if(dialog.endsWith('/finish')){
        try{
          reply=await api('account/'+dialog,{...values,ticket:step.ticket})
        }catch(e){
          if(e instanceof RequestError&&['email_expired','email_limit','otp_setup_limit','verification_expired'].includes(e.reason||'')){
            if(dialog==='email/finish')clearEmailStep()
            open(dialog.replace('finish','start'))
          }
          throw e
        }
        if(dialog==='email/finish'){
          clearEmailStep()
          if(nextApp){location.replace(nextApp);return}
          if(pending?.next){location.replace(safeNext(pending.next));return}
        }
      }else if(dialog==='username'){
        const proof=await verify('username',values.username)
        if(!proof)return
        await api('account/username',{username:values.username,...proof})
      }else if(dialog==='password'){
        const length=[...values.new_password].length
        if(length<6||length>128||!values.new_password.trim())throw new UserFeedback(tr('密码需为 6 至 128 个字符'))
        if(values.new_password!==values.confirm)throw new UserFeedback(tr('两次输入的密码不一致'))
        const proof=await verify('password')
        if(!proof)return
        await api('account/password',{new_password:values.new_password,confirm:values.confirm,...proof})
        broadcast('logout');if(!await backToApp())location.replace('/');return
      }else if(dialog==='remove'){
        const proof=await verify('totp_remove')
        if(!proof)return
        reply=await api('account/factors/remove',{id:step.id,...proof})
      }
      open('')
      if(reply?.signed_out){broadcast('logout');location.replace('/');return}
      broadcast('profile')
      if(reply?.codes){setCodes(reply.codes);await refresh();return}
      if(await backToApp())return
      await refresh()
      toast(tr('账号安全设置已更新'))
   })
 }
 const title:Record<string,string>={username:tr('修改用户名'),'email/start':u.email?tr('更换邮箱'):tr('绑定邮箱'),'email/finish':tr('验证邮箱'),
   'totp/start':tr('设置动态验证'),'totp/finish':tr('绑定验证器'),remove:tr('移除验证方式'),password:tr('修改密码')}
 return <div className="stack section-stack">
   <Heading title={tr("账号安全")}>{tr("管理登录凭据和身份验证方式。")}</Heading>
   {!promptBind&&params.get('pending')==='1'&&!u.email&&<p className="callout">{tr("注册成功，邮箱暂未绑定。请检查地址并在这里重新验证。")}</p>}
   {!dialog&&later}
   {!session.mail&&<p className="callout">{tr("邮件服务尚未配置，暂时无法发送验证码和重置链接。")}</p>}
   <div className="card">
    <Setting icon={<AtSign/>} title={tr("用户名")} description={u.username} go={locked?undefined:()=>open('username')}
      action={locked?<small>{date(new Date(nextRename))} {tr("后可修改")}</small>:tr('修改')}/>
    <Setting icon={<Mail/>} title={tr("绑定邮箱")} description={u.email||tr('未绑定，可用于登录和找回密码')} go={session.mail?()=>open('email/start'):undefined} action={u.email?tr('更换'):tr('绑定')}/>
    <Setting icon={<KeyRound/>} title={tr("登录密码")} description={tr("修改后 DN7 ID 将在所有设备上退出，保留应用授权")} go={()=>open('password')} action={tr("修改")}/>
   </div>
   <div className="card">
     <Setting title={tr("验证器")} icon={<Fingerprint/>} description={u.totp_enabled?tr('使用验证器的动态验证码'):tr('通过验证器应用生成 6 位验证码')}
       go={()=>open('totp/start')} action={u.totp_enabled?tr('更换'):tr('设置')}
       onRemove={u.totp_enabled&&!u.system_admin&&!u.operator?()=>open('remove',{id:'totp'}):undefined}/>
     <Passkeys key={String(u.totp_enabled)+'-'+String(!!codes)} user={u}/>
     {u.totp_enabled&&<RecoverySetting key={codes?'new':'saved'}/>}
   </div>
   <div className="card">
     <Setting title={tr("账号被盗")} description={tr("退出全部设备并撤销所有授权应用的权限")} icon={<ShieldAlert/>} negative action={tr("紧急处理")} go={()=>open('compromised')}/>
     <Setting title={tr("注销账号")} description={tr("了解注销影响及 15 天撤销期")} icon={<Trash2/>} negative href="/account/delete"/></div>
   {codes&&<CodeSheet codes={codes} done={()=>{setCodes(undefined);void backToApp()}}/>}
   {dialog==='compromised'&&!verification&&<Confirm title={tr("确认账号被盗？")} label={tr("退出并撤销授权")} danger busy={action.busy} error={action.error} close={()=>{if(!action.busy)open('')}} accept={()=>action.run(async()=>{
      const proof=await verify('compromised')
      if(!proof)return
      await api('account/exit',{target:'compromised',confirm:true,...proof})
      broadcast('logout')
      location.replace(session.mail&&u.email?'/forgot':'/')
   })}>
     <p>{tr('可立即退出全部设备并保留凭据。继续撤销授权需验证身份，并会清除用于申诉的历史密码记录。')}</p>
     <button type="button" className="secondary" disabled={action.busy} onClick={()=>action.run(async()=>{
       await api('account/exit',{target:'all'})
       broadcast('logout')
       location.replace('/')
     })}>{tr("退出全部设备")}</button>
     <p>{tr("全部设备上的 DN7 ID 与内部应用将退出，所有授权应用的授权会被撤销。所有通行密钥和恢复码将立即失效。授权网站可能仍保持本地登录，请到各站检查。此操作会记入安全记录。")}</p>
     <p>{tr("原密码仍然有效。")}{session.mail&&u.email?tr('退出后请立即通过已验证邮箱重置密码。'):tr('请在可信设备上重新登录并修改密码。无法登录时，请提交账号申诉。')}</p>
   </Confirm>}
   {dialog&&dialog!=='compromised'&&<Dialog title={title[dialog]} close={()=>{if(!action.busy)open('')}}>
     {dialog==='email/finish'?<EmailCodeForm both={!!step.old_required} current={u.email} destination={step.destination}
       submit={commit} label={tr('验证并保存')} busy={action.busy} error={action.error} clear={action.clear}>
       <button type="button" className="text-btn" disabled={action.busy} onClick={()=>{clearEmailStep();open('email/start')}}>{tr("重新获取验证码")}</button>{later}
     </EmailCodeForm>:<form className="stack" key={dialog} onSubmit={e=>{e.preventDefault();commit(formObject(e.currentTarget))}} inert={action.busy}>
       {dialog==='username'&&<>
         <Field id="change-username" label={tr("新用户名")} name="username" autoComplete="off" required minLength={3} maxLength={20} hint={tr("每 30 天可修改一次。旧名立即停用，并为你保留 90 天。")}/>
         <p className="callout">{tr("新用户名会用于登录 DN7 ID 和识别你在内部应用中的账号。授权网站无法读取用户名。")}</p>
       </>}
       {dialog==='email/start'&&<Field id="change-email" label={tr("新邮箱")} name="email" type="email" required autoComplete="email" hint={u.email?tr('需要同时验证原邮箱与新邮箱。'):tr('验证后即可通过邮箱登录。')}/>}
       {dialog==='totp/start'&&<p>{tr('使用验证器应用扫描二维码并输入动态验证码。')}</p>}
       {dialog==='totp/finish'&&<><QR data={step}/><OTP/></>}
       {dialog==='remove'&&<p>{tr("请确认移除")} {step.label||tr('验证器')}{tr("。移除后无法再用该方式登录。")}</p>}
       {dialog==='password'&&<>
         <UsernameHint username={u.username} id="change-password-username"/>
         <Field id="change-password-new" label={tr("新密码")} type="password" name="new_password" autoComplete="new-password" required/>
         <Field id="change-password-confirm" label={tr("确认新密码")} type="password" name="confirm" autoComplete="new-password" required/>
         <small>{tr(allDevicesNotice)}{tr("此前的授权选择会保留。")}</small>
       </>}
       <Notice>{action.error}</Notice>
       <Submit busy={action.busy} kind={dialog==='remove'?'danger':'primary'}>{dialog.endsWith('start')?tr('下一步'):dialog==='remove'?tr('确认移除'):dialog.endsWith('finish')?tr('验证并保存'):tr('确认保存')}</Submit>
     </form>}
   </Dialog>}
   {verification}
 </div>
}

export function DeviceItem({item:r,exit}:{item:Row;exit:()=>void}){
 const Icon=r.device==='phone_web'?Smartphone:r.device==='tablet_web'?Tablet:Laptop
 return <Setting icon={<Icon/>} title={r.os+' · '+r.browser} description={<>{devices[r.device]||r.device} · {r.ip} {r.region}<br/>{tr("最近活动")} {date(r.last_seen)}</>}
   action={r.current?<span className="badge success">{tr("当前设备")}</span>:<button className="secondary" onClick={exit}>{tr("退出此设备")}</button>}/>
}
function Devices(){
 const {backToApp}=useAppReturn()
 const {data,error,reload}=useData('account/devices')
 const [target,set]=useState('')
 const {broadcast,toast}=useDN7()
 const action=useAction()
 return <><Heading title={tr("登录设备")}>{tr("查看当前在线的设备和浏览器，可单独退出任一会话。")}</Heading>
 <div className="card">{data?data.items.map(r=><DeviceItem key={r.id} item={r} exit={()=>set(r.id)}/>):<Loading error={error} retry={reload}/>}</div>
 <div className="end section-actions"><button className="secondary" disabled={(data?.items.length||0)<2} onClick={()=>set('others')}>{tr("退出其他设备")}</button>
 <button className="secondary negative" onClick={()=>set('all')}>{tr("退出全部设备")}</button></div>
 {target&&<Confirm title={tr("确认退出设备")} close={()=>set('')} danger busy={action.busy} error={action.error} label={tr("确认退出")} accept={()=>action.run(async()=>{
   await api('account/exit',{target});if(target==='all'){broadcast('logout');if(!await backToApp())location.replace('/');return}
   set('');if(await backToApp())return;reload();toast(tr('所选设备已退出'))
 })}>{target==='all'?tr('包括当前设备在内，所有设备'):target==='others'?tr('除当前设备外，其他设备'):tr('该设备')}{tr("上的 DN7 ID 和内部应用将退出，授权网站可能仍保持登录。")}</Confirm>}
 </>
}

export function Association({app,revoke}:{app:Row;revoke:(scope:string)=>void}){
 const internal=app.app_type==='internal'
 const approved:string[]=app.approved.filter((k:string)=>Object.hasOwn(grantLabels,k))
 return <div className="card association">
   <Setting icon={<LayoutGrid/>} title={app.name} description={tr('关联于 ')+date(app.since,true)}
     action={<span className={'badge '+(app.active?'success':'')}>{app.active?tr('已关联'):tr('已暂停')}</span>}/>
   {internal?<Setting title={tr("基础账号信息")} description={tr("数字 ID、用户名、昵称、头像、邮箱验证状态、二次验证状态、全部有效身份组，以及是否为系统管理员")} action={tr("统一提供")}/>:
    <Setting title={tr("站点标识")} description={tr("用于识别本网站的账号")} action={tr("登录必需")}/>}
   {approved.map(k=><Setting key={k} title={grantLabels[k]} action={internal?tr('按需提供'):app.required_scopes?.includes(k)?tr('登录必需'):
     <button className="text-btn negative" onClick={()=>revoke(k)}>{tr("撤销此项")}</button>}/>)}
   {!internal&&<div className="end"><button className="secondary negative" onClick={()=>revoke('all')}>{tr("撤销全部授权")}</button></div>}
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
  <Heading title={tr("关联应用")}>{tr("查看已登录的内部应用，管理其他网站的资料授权。")}</Heading>
  <AppTypes value={type} change={v=>{setPage(1);change(v)}}/>
  <p>{type==='internal'?<>{tr('内部应用与 DN7 ID 统一登录和退出。此处可查看应用使用过的资料，修改昵称和头像仍需本人确认。')} {tr('本地调试仅使用基础账号信息。退出调试应用不会退出 DN7 ID 或其他应用。')}</>:tr('你可以撤销可选资料或整个应用的授权。登录必需的资料只能随整个应用一同撤销。')}</p>
  {!data?<Loading error={error} retry={reload}/>:!data.items.length?
    <div className="card empty"><LayoutGrid/>{type==='internal'?tr('暂无关联的内部应用'):tr('暂无已授权的应用')}</div>:
    data.items.map(app=><Association key={app.id} app={app} revoke={scope=>{action.clear();set({scope,client_id:app.id,name:app.name})}}/>)}
  <Pager page={page} more={data?.more} set={setPage}/>
  {type==='internal'&&<Delegations/>}
  {target&&<Confirm title={whole?tr('撤销此应用的全部授权？'):tr('撤销资料授权？')} danger label={tr("确认撤销")} close={()=>set(undefined)} busy={action.busy} error={action.error}
    accept={()=>action.run(async()=>{
      await api('account/revoke',{client_id:target.client_id,scope:target.scope,confirm:true})
      set(undefined)
      if(await backToApp())return
      if(whole&&data?.items.length===1&&page>1)setPage(page-1)
      else reload()
      toast(tr('已撤销授权'))
    })}>
    <p>{whole?target.name+tr(' 在全部设备上的访问令牌将失效。下次登录需要重新授权。'):
      target.name+tr(' 将不能继续读取「')+grantLabels[target.scope]+tr('」，你仍可登录该应用。')}</p>
    <p>{tr("该网站已保存的资料和本地登录可能仍然保留。")}</p>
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
     <Heading title={tr("安全记录")}>{tr("查看最近 90 天的登录与账号安全操作。")}</Heading>
     <form className="search" role="search" aria-label={tr("搜索安全记录")} onSubmit={search}>
       <Search/>
       <input type="search" name="q" aria-label={tr("搜索安全记录")} placeholder={tr("操作、系统、浏览器或 IP")}
         maxLength={64} autoComplete="off" value={draft} onChange={e=>{
           setDraft(e.target.value)
           if(!e.target.value)setQuery('')
         }}/>
       <button type="submit">{tr("搜索")}</button>
     </form>
   </div>
   {query&&<div className="between history-filter">
     <span>{tr("搜索结果 ·")} <bdi>{query}</bdi></span>
     <button className="text-btn" type="button" onClick={()=>{setDraft('');setQuery('')}}>{tr("清除搜索")}</button>
   </div>}
   <HistoryList key={language+query} query={query}/>
 </>
}
function HistoryList({query}:{query:string}){
 const [{items,page,cursor,phase,error},dispatch]=useReducer(historyReducer,initialHistory)
 const end=useRef<HTMLDivElement>(null)
 useEffect(()=>{
   if(phase==='ready' && end.current){
     return watchHistoryEnd(end.current,()=>dispatch({type:'load'}))
   }
   if(phase!=='loading') return
   const read=new AbortController()
   api<Items>(historyPath(page,query,cursor),undefined,read.signal).then(
     data=>{if(!read.signal.aborted) dispatch({type:'success',data})},
     err=>{if(!read.signal.aborted) dispatch({type:'failure',error:message(err)})}
   )
   return ()=>read.abort()
 },[page,cursor,phase,query])

 return <>
   <div className="card" aria-busy={phase==='loading'}>
     {items.map((r,i)=><HistoryRow item={r} key={snapshot()+i}/>)}
     {phase==='done' && !items.length && <div className="empty" role="status">{query?tr('没有匹配的安全记录'):tr('暂无安全记录')}</div>}
     {phase==='loading' && !items.length && <Loading/>}
     {phase==='error' && <Loading error={error} retry={()=>dispatch({type:'load'})}/>}
   </div>
   <div ref={end} className="history-end" role="status">
     {items.length>0 && phase==='loading' && <Spinner/>}
     {items.length>0 && phase==='done' && <small>{query?tr('已显示全部搜索结果'):tr('已显示全部记录')}</small>}
   </div>
 </>
}
function Delete({user:u}:{user:User}){
 const {backToApp}=useAppReturn()
 const {broadcast}=useDN7()
 const action=useAction()
 const {verify,verification}=useStepUp()
 return <><Heading title={tr("注销账号")}>{tr("该操作会影响所有使用此 DN7 ID 的应用。")}</Heading>
 <div className="card padded stack">
   <p>{tr("提交后，")}{tr(allDevicesNotice)}{tr("你有 15 天时间重新验证身份并撤销申请，期间账号暂停使用。")}</p>
   <p>{tr("期满后账号资料会被清理。内部应用会收到注销通知，授权应用由管理员跟进处理。数字 ID 永不回收，原用户名保留 90 天。邮箱解除绑定后可重新注册。")}</p>
   {u.system_admin||u.operator?<Notice>{tr("请先解除管理员身份")}</Notice>:
   <form className="stack" onSubmit={e=>{e.preventDefault()
     void action.run(async()=>{
       const proof=await verify('delete')
       if(!proof)return
       await api('account/delete',{confirm:true,...proof})
       broadcast('logout');if(!await backToApp())location.replace('/')
     })}}>
     <label className="check"><input type="checkbox" required disabled={action.busy}/>{tr("我已了解注销对所有关联应用的影响")}</label>
     <Notice>{action.error}</Notice><Submit busy={action.busy} kind="danger">{tr("申请注销")}</Submit>
   </form>}
   <a href="/account/security">{tr("返回账号安全")}</a>
 </div>{verification}</>
}
