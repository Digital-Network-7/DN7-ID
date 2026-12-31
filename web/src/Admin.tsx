import {formatNumber,labels as uiLabels,language,separator,tr,trendDay,timeZone,chosenInstant} from './locale.ts'
import {useInitialWait} from './launch'
import {Deadline} from './Deadline'
import {AdminList,useAdminSource} from './AdminList'
import {Select} from './Select'
import {Fragment, useEffect, useLayoutEffect, useState, type FormEvent} from 'react'
import {Activity, AppWindow, ArrowLeft, ArrowRight, BookOpen, CalendarClock, ChevronRight, Copy, Database, ExternalLink, Eye, FileClock, Group, LayoutDashboard, LockKeyhole, Mail, Menu, MonitorSmartphone, PanelLeftClose, PanelLeftOpen, Plus, RefreshCw, Search, Settings2, Shield, ShieldAlert, ShieldCheck, Trash2, UserRoundPlus, UsersRound, X} from 'lucide-react'
import {api, copy, preference, date, formObject, type Items, type Row, type User, useData, useDN7} from './api'
import {useAdminAction} from './AdminVerification'
import {ActionReason, Avatar, Brand, Clip, Dialog, Field, NicknameField, Loading, Notice, Pager, Setting, Submit, UserMenu, Verify, searchForm} from './ui'
import {adminPerson,securityTab} from './navigation'
import {publicGuidePath} from './docRequests'
import {useRoute} from './router'
import Applications from './Apps'
import {AppealAdmin} from './AppealAdmin'
import {RiskAdmin} from './RiskAdmin'
import {AvatarPicker} from './AvatarEditor'
import {allDevicesNotice,canOpenSection,profileNotice} from './rules'

const pages=uiLabels([
 ['overview','总览',LayoutDashboard],['users','用户管理',UsersRound],['groups','身份组',Group],['docs','技术文档',BookOpen],['apps','应用管理',AppWindow],
 ['records','认证记录',FileClock],['security','安全中心',ShieldCheck],['risk','风险控制',ShieldAlert],['audit','操作日志',Activity],['settings','系统设置',Settings2],
] as const)
const events:Record<string,string>=uiLabels({
 login:'登录成功',register:'新账号注册','login.failed':'登录失败','authorization':'应用登录','authorization.denied':'应用登录未完成','authorization.switch':'切换登录账号','account.cleanup_report':'注销处理结果',
 'grant.revoked':'撤销授权','admin.group':'保存身份组','admin.membership':'调整组成员','admin.group.deleted':'删除身份组','admin.group.skipped':'跳过冲突的预设身份组',
 'profile.nickname':'更新昵称','profile.username':'修改用户名','admin.settings':'修改系统设置','admin.client':'保存应用',
 'admin.client.rotate':'轮换凭据','admin.client.revoke':'吊销旧密钥','admin.client.pause':'暂停应用','admin.client.resume':'启用应用','admin.client.delete':'删除应用',
 'admin.client.debug.enable':'启用调试','admin.client.debug.disable':'关闭调试','admin.client.debug.renew':'续期调试凭据',
 'admin.client.debug.reveal':'查看调试密钥','admin.client.debug.rotate':'轮换调试密钥','admin.client.debug.save':'保存调试回调',
 'admin.verify':'验证管理员身份','admin.reveal':'查看敏感资料','admin.reset':'发起密码重置','admin.user.transfer':'移交系统管理员权限','admin.user.ban':'封禁用户',
 'admin.user.reset_nickname':'重置昵称','admin.user.reset_avatar':'恢复默认头像','admin.user.unban':'解封用户','admin.user.rename':'修改用户昵称','admin.user.exit':'退出用户会话','admin.avatar':'修改用户头像',
 'admin.risk.policy':'修改风险策略','admin.risk.release':'解除风险限制','admin.appeal.unlock':'验证审核身份',
 'maintenance.system_admin_requested':'申请恢复系统管理员账号','maintenance.system_admin_failed':'系统管理员账号恢复验证失败',
 // Preserve the meaning of immutable audit records from earlier releases.
 'maintenance.owner_requested':'申请恢复系统管理员账号','maintenance.owner_failed':'系统管理员账号恢复验证失败',
 'security.verification_failed':'验证失败',
 'security.appeal_failed':'申诉动态码核验未通过',
 'security.code_used':'使用恢复码','security.codes_changed':'重新生成恢复码','security.appeal_objected':'对账号申诉提出异议',
 'admin.appeal.view':'查看申诉','admin.appeal.decide':'处理申诉','admin.maintenance':'清理到期数据','account.pending':'申请注销',
 'account.restored':'取消注销','account.removed':'账号已注销','session.exit':'退出设备','security.totp':'设置验证器',
 'security.passkey_added':'添加通行密钥','security.passkey_removed':'移除通行密钥','security.passkey_renamed':'重命名通行密钥',
 'security.passkey_enabled':'开启通行密钥免二次验证','security.passkey_disabled':'关闭通行密钥免二次验证',
 'security.compromised':'报告账号被盗','security.login_check':'异常登录验证','security.removed':'移除二次验证','email.changed':'更新邮箱','password.changed':'修改密码','security.recovered':'恢复账号'
})
const adminUrl=(key:string)=>'/admin/'+(key==='overview'?'':key)

export default function Admin({user,section}:{user:User;section:string}){
 const {signOut}=useDN7()
 const [collapsed,toggle]=useState(()=>preference('dn7-nav')==='small')
 const [mobile,show]=useState(false)
 const visible=pages.filter(([k])=>canOpenSection(k,user.system_admin,user.operator))
 const key=visible.find(([k])=>k===section)
 const route=useRoute()
 const detail=adminPerson(route.path)
 useLayoutEffect(()=>show(false),[route.revision])
 if(!key)return null
 const content:Record<string,React.ReactNode>={
   overview:<Dashboard key={timeZone} system={user.system_admin}/>,users:detail?<Person id={detail} admin={user}/>:<People system={user.system_admin}/>,
   groups:<Groups admin={user}/>,docs:<AdminDocs/>,apps:<Applications/>,records:<Records system={user.system_admin} view="auth" title={tr("认证记录")}/>,
   security:<Security admin={user}/>,risk:<RiskAdmin admin={user}/>,audit:<Records system={user.system_admin} view="admin" title={tr("操作日志")}/>,settings:<Settings/>
 }
 return <div className={'admin '+(collapsed?'fold ':'')+(mobile?'mobile-open':'')}>
   {mobile&&<button className="backdrop" aria-label={tr("关闭导航")} onClick={()=>show(false)}/>}
   <aside className="sidebar" onClick={e=>{if(mobile&&e.target instanceof Element&&e.target.closest('a'))show(false)}}>
     <div className="sidebar-top"><Brand admin/><button className="icon mobile-only" onClick={()=>show(false)} aria-label={tr("关闭")}><X/></button></div>
     <nav aria-label={tr("管理菜单")}>{visible.map(([k,n,Icon])=><div key={k} className={k==='records'?'nav-break':undefined}>
       {k==='overview'&&<div className="nav-category">{tr("工作区")}</div>}{k==='records'&&<div className="nav-category">{tr("安全与运维")}</div>}
       <a title={n} href={adminUrl(k)} aria-current={k===key[0]?'page':undefined}><Icon/><span>{n}</span></a></div>)}
     </nav>
     <div className="side-bottom">
       <a href="/account/" title={tr("账号中心")}><ExternalLink/><span>{tr("账号中心")}</span></a>
       <button onClick={()=>{preference('dn7-nav',collapsed?'wide':'small');toggle(!collapsed)}} aria-label={tr("切换侧栏")}>
       {collapsed?<PanelLeftOpen/>:<PanelLeftClose/>}<span>{tr("收起侧栏")}</span></button>
     </div>
   </aside>
   <div className={key[0]==='docs'?'admin-shell admin-guide':'admin-shell'}>
    <header className="admin-top"><div className="inline"><button className="icon mobile-only" aria-label={tr("打开导航")} onClick={()=>show(true)}><Menu/></button>
      <span className="crumb">{tr("管理后台")}</span><ChevronRight className="crumb" size={14}/><strong>{key[1]}</strong></div>
      <div className="actions"><UserMenu user={user} logout={signOut}/></div>
    </header>
    <main className="admin-content" data-workspace="" tabIndex={-1}>
      <Fragment key={detail??key[0]}>{content[key[0]]}</Fragment>
    </main>
   </div>
 </div>
}
function AdminDocs(){
 const {toast}=useDN7()
 const [path,setPath]=useState('/docs')
 const [waiting,setWaiting]=useState(true)
 useInitialWait(waiting)
 useEffect(()=>{
   if(!waiting)return
   const timer=setTimeout(()=>setWaiting(false),8000)
   return ()=>clearTimeout(timer)
 },[waiting])
 const url=(globalThis.location?.origin??'')+path
 async function copyLink(){
   try{
     await copy(url)
     toast(tr('技术文档链接已复制'))
   }catch{toast(tr('无法复制，请手动复制。'),'error')}
 }
 return <section className="guide-view" aria-label={tr("技术文档")}>
   <button type="button" className="guide-link" onClick={copyLink} aria-label={tr("复制技术文档链接")} title={tr("点击复制技术文档链接")}>
     <code>{url}</code><Copy size={16} aria-hidden="true"/>
   </button>
   <iframe title={tr("DN7 ID 技术文档")} src="/docs" referrerPolicy="no-referrer" onError={()=>setWaiting(false)} onLoad={event=>{
     setWaiting(false)
     setPath(publicGuidePath(event.currentTarget.contentDocument?.URL))
   }}/>
 </section>
}
function Dashboard({system}:{system:boolean}){
 const [registrations,setRegistrations]=useState(false)
 const {data:d,error,reload}=useData<Row>('admin/overview')
 const [point,hover]=useState<number>()
 if(!d)return <Loading error={error} retry={reload}/>
 const series:Row[]=(d.trend||[]).map((item:Row)=>({count:registrations?item.registered:item.count,day:item.date?trendDay(item.date):item.day}))
 const trendLabel=registrations?tr('注册趋势'):tr('登录趋势')
 const peak=Math.max(...series.map(r=>r.count),1)
 const metric=system?[
  [tr('注册用户'),d.users,UsersRound,'users'],[tr('启用应用'),d.apps,AppWindow,'apps'],
  [tr('未到期会话'),d.sessions,MonitorSmartphone,'records'],[tr('24 小时登录失败'),d.alerts,ShieldAlert,'security']
 ] as const:[
  [tr('注册用户'),d.users,UsersRound,'users'],[tr('今日注册'),d.today,UserRoundPlus,'users'],
  [tr('今日活跃'),d.active,Activity,'records'],[tr('已封禁'),d.banned,ShieldAlert,'users']
 ] as const
 return <div className="stack dashboard">
  <div className="section-heading between"><div><h1>{system?tr("系统总览"):tr("用户总览")}</h1>{system&&<p>{tr("第七网络统一账号与应用的运行概况")}</p>}</div>
  <button className="secondary" onClick={reload}><RefreshCw/>{tr("刷新")}</button></div>
  <div className="metrics">{metric.map(([n,v,Icon,k])=><a key={n} className="card metric" href={adminUrl(k)}>
   <div className="between"><span>{n}</span><span className="setting-icon"><Icon/></span></div>
   <div className="between"><strong>{Number(v).toLocaleString(language)}</strong><ArrowRight size={14}/></div>
  </a>)}</div>
  <div className="dashboard-row">
    <section className="card chart-card">
     <div className="card-title"><div><h2>{trendLabel}</h2>
       <small>{point===undefined?(system?tr('近 14 天 · 登录次数'):tr('近 14 天')):series[point].day+' · '+formatNumber(series[point].count)+tr(' 次')}</small></div>
       {system?<span className="badge"><CalendarClock/>{tr("近 14 天")}</span>:
        <button className="secondary" onClick={()=>setRegistrations(!registrations)}>{registrations?tr('登录趋势'):tr('注册趋势')}</button>}</div>
     <div className="chart" onMouseLeave={()=>hover(undefined)}>
       {series.map(({day,count},i)=><button key={day} onMouseEnter={()=>hover(i)} onFocus={()=>hover(i)} onBlur={()=>hover(undefined)}
        title={day+' · '+count+tr(' 次')} aria-label={day+' · '+trendLabel+' · '+count+tr(' 次')}>
        <i style={{height:Math.max(count?3:0,count/peak*86)+'%'}}/><small>{day}</small></button>)}
     </div>
    </section>
    <section className="card"><div className="card-title"><h2>{tr("待处理事项")}</h2></div>
     <Setting icon={<Shield/>} title={tr("账号申诉")} description={tr("待人工审核")} action={String(d.pending)} href="/admin/security?tab=appeals"/>
     {system&&<><Setting icon={<Trash2/>} title={tr("注销处理")} description={tr("授权应用待人工确认")} action={String(d.manual_jobs)} href="/admin/security?tab=manual"/>
     <Setting icon={<Mail/>} title={tr("投递失败")} description={tr("查看事件及邮件状态")} action={String(d.failed_jobs)} href="/admin/security?tab=jobs"/>
     <Setting icon={<AppWindow/>} title={tr("接入应用")} description={tr("管理应用权限和凭据")} href="/admin/apps"/></>}
    </section>
  </div>
  <section className="card"><div className="card-title"><h2>{tr("近期事件")}</h2><a href={system?'/admin/audit':'/admin/security'}>{system?tr("操作日志"):tr("安全中心")} <ArrowRight/></a></div>
   {!d.recent?.length?<div className="empty">{tr("暂无事件")}</div>:d.recent.slice(0,1).map((r:Row)=><Setting key={r.id} icon={<Activity/>} title={events[r.action]||r.action} description={r.user_id?tr('用户 ')+r.user_id:tr('系统')} action={<small>{date(r.at)}</small>}/>)}
  </section>
 </div>
}

function SearchBox({onSearch,placeholder}:{onSearch:(v:string)=>void;placeholder:string}){
 return <form className="search" onSubmit={e=>searchForm(e,onSearch)}><Search/><input name="q" placeholder={placeholder} aria-label={tr("查询")}/><button>{tr("查询")}</button></form>
}
function People({system}:{system:boolean}){
 const {source,search}=useAdminSource('users')
 return <>
  <div className="section-heading between"><h1>{tr("用户管理")}</h1><SearchBox onSearch={search} placeholder={system?tr("ID、用户名、昵称或完整邮箱"):tr("ID、用户名或昵称")}/></div>
  <AdminList source={source} table empty={tr("未找到符合条件的账号")}>{items=>
   <table><thead><tr><th>{tr("用户")}</th><th>{tr("数字 ID")}</th><th>{tr("二次验证")}</th><th>{tr("账号状态")}</th><th>{tr("注册日期")}</th><th>{tr("最近登录")}</th><th></th></tr></thead>
   <tbody>{items.map(u=><tr key={u.id}>
     <td><a className="person" href={'/admin/users/'+u.id}><Avatar user={u}/><span>{u.nickname}<small>@{u.username}</small></span></a></td>
     <td>{u.id}{u.email_verified&&<small>{tr('邮箱已验证')}</small>}</td><td>{u.mfa?tr('已开启'):tr('未开启')}</td><td><span className={'badge '+(u.banned||u.pending?'warning':'success')}>{u.banned?tr('已封禁'):u.pending?tr('注销中'):u.system_admin?tr('系统管理员'):u.operator?tr('DN7-ID 管理员'):tr('正常')}</span></td>
     <td>{date(u.created_at,true)}</td><td>{u.last_login?date(u.last_login):'—'}</td><td><a href={'/admin/users/'+u.id}>{tr("详情")}</a></td>
   </tr>)}</tbody></table>}
  </AdminList>
 </>
}
const personActions:Record<string,string>=uiLabels({
 rename:'修改昵称',reset_nickname:'重置昵称',reset_avatar:'恢复默认头像',exit:'退出全部会话',
 reset:'发送密码重置邮件',ban:'封禁账号',unban:'解除封禁'
})
function Person({id,admin}:{id:string;admin:User}){
 const {toast}=useDN7()
 const {data,error,reload}=useData<{user:Row}>('admin/users/'+id)
 const [dialog,set]=useState('')
 const [device,select]=useState<Row>()
 const [email,show]=useState('')
 const task=useAdminAction()
 const open=(k:string,session?:Row)=>{set(k);select(session);task.clear()}
 if(!data)return <Loading error={error} retry={reload}/>
 const u=data.user
 const system=admin.system_admin
 const protectedAccount=u.system_admin||u.operator
 if(!system&&(protectedAccount||u.id===admin.id))return <Notice>{tr('无法进入管理后台')}</Notice>
 const title=device?tr('退出此设备'):personActions[dialog]
 function submit(e:FormEvent<HTMLFormElement>){
   e.preventDefault()
   const form=formObject(e.currentTarget)
   void task.run(async()=>{
    if(dialog==='reset')await api('admin/reset',{id:u.id,reason:form.reason})
    else await api('admin/users/change',{id:u.id,action:dialog,reason:form.reason,nickname:form.nickname,
      sid:device?.id,until:chosenInstant(form)})
    open('');reload();toast(dialog==='reset'?tr('重置邮件已加入队列'):tr('用户信息已更新'))
   })
 }
 return <div className="stack section-stack">
   <a className="back" href="/admin/users"><ArrowLeft/>{tr("返回用户列表")}</a>
   <div className="card padded person-summary">
     {system&&!u.deleting_at?<AvatarPicker user={u} adminUserId={u.id} updated={async()=>{reload();toast(tr('头像已更新'))}}/>:<Avatar user={u} large/>}
     <div className="grow"><h1>{u.nickname}</h1><p>@{u.username} · {u.id}</p></div>
     <span className="badge">{u.system_admin?tr('系统管理员'):u.operator?tr('DN7-ID 管理员'):u.deleting_at?tr('注销中'):u.banned?tr('已封禁'):tr('正常')}</span>
   </div>
   <section className="card">
    <Setting title={tr("用户资料")} description={tr('注册于 ')+date(u.created_at)} action={u.deleting_at?undefined:system?
     <button className="secondary" onClick={()=>open('rename')}>{tr("修改昵称")}</button>:<>
       <button className="text-btn" onClick={()=>open('reset_nickname')}>{tr('重置昵称')}</button>
       {u.avatar&&<button className="text-btn" onClick={()=>open('reset_avatar')}>{tr('恢复默认头像')}</button>}
     </>}/>
    <Setting title={tr("最近登录")} description={u.last_login?date(u.last_login):tr('暂无记录')}/>
    <Setting title={u.email?tr('邮箱已验证'):tr("绑定邮箱")} description={email||u.email||tr('未绑定')} action={u.email&&!u.deleting_at?<>{system&&<button className="text-btn" disabled={task.busy} onClick={()=>task.run(async()=>{
        if(email){show('');return}
        const result=await task.post('admin/reveal',{id:u.id,kind:'email'})
        if(result)show(result.value)
      })}><Eye/>{email?tr('隐藏'):tr('查看')}</button>}
      <button className="secondary" onClick={()=>open('reset')}>{tr("触发重置")}</button></>:undefined}/>
    <Setting title={tr("二次验证")} description={u.mfa?tr('已开启'):tr('未开启')}/>
    {system&&<Setting title={tr("身份组")} description={u.groups?.map((g:Row)=>g.name).join(separator())||tr('未加入身份组')} action={<a href="/admin/groups">{tr("管理成员")}</a>}/>}
    <Setting title={tr("账号状态")} description={u.banned?u.reason+' · '+(u.until?.startsWith('9999')?tr('永久'):date(u.until)+tr(' 到期')):u.deleting_at?tr('注销申请于 ')+date(u.deleting_at):tr('正常')}
     action={!protectedAccount&&(!u.banned||system||u.can_unban)&&<button className="secondary negative" onClick={()=>open(u.banned?'unban':'ban')}>{u.banned?tr('解除封禁'):tr('封禁账号')}</button>}/>
   </section>
   {!!u.bans?.length&&<div className="card"><div className="card-title"><h2>{tr("封禁记录")}</h2><small>{tr("最近 30 条")}</small></div>
     {u.bans.map((item:Row,i:number)=><Setting key={i} title={item.action==='admin.user.ban'?tr('封禁账号'):tr('解除封禁')} description={[item.reason,item.until?tr('到期 ')+date(item.until):''].filter(Boolean).join(' · ')} action={<small>{date(item.at)}</small>}/>)}
   </div>}
   <div className="card"><div className="card-title"><h2>{tr("在线会话")}</h2>{!protectedAccount&&!!u.sessions.length&&<button className="text-btn negative" onClick={()=>open('exit')}>{tr("退出全部会话")}</button>}</div>
     {u.sessions.map((item:Row)=><Setting key={item.id} icon={<MonitorSmartphone/>} title={item.os+' · '+item.browser} description={date(item.last_seen)}
       action={!protectedAccount&&item.id&&<button className="text-btn negative" onClick={()=>open('exit',item)}>{tr('退出此设备')}</button>}/>)}
     {!u.sessions.length&&<div className="empty">{tr("暂无在线会话")}</div>}
   </div>
   {task.verification}
   {!dialog&&<Notice>{task.error}</Notice>}
   {dialog&&<Dialog title={title} close={()=>{if(!task.busy)open('')}}>
     <form className="stack" onSubmit={submit}>
       <div className="callout">{u.nickname} · {u.id}</div>
       {dialog==='rename'&&<><NicknameField defaultValue={u.nickname}/><small>{tr(profileNotice)}</small></>}
       {dialog==='ban'&&<Deadline required={!system} title={tr("解封时间")} hint={(system?tr('留空即永久封禁。'):tr('封禁期限不能超过 30 天'))+' '+tr(allDevicesNotice)}/>}
       {dialog==='reset'&&<p>{tr("将向已验证的邮箱发送重置链接，管理员无法直接设置密码。")}</p>}
       {dialog==='exit'&&<p>{device?device.os+' · '+device.browser:tr(allDevicesNotice)}</p>}
       <ActionReason/>
       <Notice>{task.error}</Notice>
       <Submit busy={task.busy} kind={['ban','exit','reset_nickname','reset_avatar'].includes(dialog)?'danger':'primary'}>{tr("确认")}{title}</Submit>
     </form>
   </Dialog>}
 </div>
}

function Groups({admin}:{admin:User}){
 const groups=useData('admin/groups')
 const [active,set]=useState<Row>()
 const [page,setPage]=useState(1)
 const members=useData<Items&{apps:Row[]}>(active?'admin/groups/'+active.id+'?page='+page:null)
 const [mode,select]=useState('')
 const [chosen,choose]=useState<Row>()
 const task=useAdminAction()
 const {toast,refresh,broadcast}=useDN7()
 function open(name:string,member?:Row){task.clear();choose(member);select(name)}
 function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();const values=formObject(e.currentTarget)
    void task.run(async()=>{
      if(mode==='create'||mode==='edit'){
        const result=await api('admin/groups',{...values,id:mode==='edit'?active?.id:undefined})
        set({...(mode==='edit'?active:{members:0,apps:0}),...values,id:result.id})
      }else if(mode==='delete'){
        if(!await task.post('admin/groups/delete',{id:active?.id}))return
        set(undefined)
      }else{
        const userId=chosen?.id||Number(values.uid)
        const member={id:active?.id,user_id:userId,remove:mode==='remove',expires_at:chosenInstant(values)}
        if(role?.builtin)await api('admin/groups/member',{...member,reason:values.reason,password:values.password,otp:values.otp})
        else if(!await task.post('admin/groups/member',member))return
        if(role?.builtin&&userId===admin.id){
          broadcast('profile');await refresh()
          if(systemGroup&&mode==='remove')return
        }
      }
      open('');setPage(1);groups.reload();members.reload();toast(tr('身份组已更新'))
    })
 }
 const role=groups.data?.items.find(x=>x.id===active?.id)||active
 const systemGroup=role?.builtin&&role.name==='系统管理员'
 return <>
  <div className="section-heading between"><div><h1>{tr("身份组")}</h1><p>{tr("两个内置身份组均要求启用验证器。自定义组不授予后台权限。")}</p></div>
    <button className="primary" onClick={()=>open('create')}><Plus/>{tr("创建身份组")}</button></div>
  <div className="group-layout">
    <div className="card group-list">{groups.data?groups.data.items.map(r=><button key={r.id} className={'setting link-row '+(active?.id===r.id?'selected':'')} onClick={()=>{setPage(1);set(r)}}>
      <span className="setting-icon"><UsersRound/></span><div className="grow"><strong>{r.builtin?tr(r.name):r.name}</strong><small>{formatNumber(r.members)} {tr("人 ·")} {formatNumber(r.apps)} {tr("个应用用于准入")}</small></div><ChevronRight size={17}/>
    </button>):<Loading error={groups.error} retry={groups.reload}/>}</div>
    <div className="card">{!role?<div className="empty"><Group/>{tr("选择身份组查看成员和关联应用")}</div>:<>
      <div className="card-title group-title"><div className="grow"><h2>{role.builtin?tr(role.name):role.name}</h2>
        <div className="group-uuid"><code>{role.id}</code><Clip text={role.id} subject=" UUID"/></div></div>
       {role.builtin?<span className="badge">{tr("内置身份组")}</span>:<div className="actions"><button className="text-btn" onClick={()=>open('edit')}>{tr("改名")}</button>
       <button className="icon negative" title={role.apps?tr('请先解除应用关联'):tr('删除')} disabled={!!role.apps} onClick={()=>open('delete')}><Trash2/></button></div>}</div>
      <Setting title={tr("使用此组限制登录的应用")} description={members.data?.apps.map(a=>a.product+' · '+a.name).join(separator())||tr('暂无关联')}/>
      <div className="card-title"><h2>{tr("成员 ·")} {formatNumber(role.members)}</h2><button className="secondary" onClick={()=>open('add')}><UserRoundPlus/>{tr("添加成员")}</button></div>
      {!members.data?<Loading error={members.error} retry={members.reload}/>:members.data.items.length?members.data.items.map(row=>
      <Setting key={row.id} title={row.nickname+' · '+row.id}
       description={row.expires_at?tr('有效期至 ')+date(row.expires_at):tr('永久')}
       action={row.locked?<small>{tr("请至少保留一名系统管理员")}</small>:<>
         {!systemGroup&&<button className="text-btn" onClick={()=>open('add',row)}>{tr("修改期限")}</button>}
         <button className="text-btn negative" onClick={()=>open('remove',row)}>{tr("移除")}</button>
       </>}/>):<div className="empty">{tr("暂时没有成员")}</div>}
      <Pager page={page} more={members.data?.more} set={setPage}/>
    </>}</div>
  </div>
  {mode&&<Dialog title={mode==='create'?tr('创建身份组'):mode==='edit'?tr('修改名称'):mode==='delete'?tr('删除身份组'):mode==='remove'?tr('移除成员'):chosen?tr('修改期限'):tr('添加成员')} close={()=>open('')}>
   <form className="stack" onSubmit={submit}>
    {['create','edit'].includes(mode)&&<Field label={tr("组名称")} name="name" defaultValue={mode==='edit'?role?.name:''} required/>}
    {mode==='add'&&<><Field label={tr("数字用户 ID")} type="number" name="uid" min={10001} defaultValue={chosen?.id} readOnly={!!chosen} required/>
       {systemGroup?<small>{tr("系统管理员必须永久有效")}</small>:<Deadline title={tr("有效期至")} hint={tr("留空为永久有效。修改后立即生效。")}/>}</>}
    {mode==='remove'&&<>
      <div className="callout">{role?.builtin?tr(role.name):role?.name} · {chosen?.nickname} · {chosen?.id}</div>
      <p>{tr("确认将该成员移出身份组？相关应用将重新核验其权限。")}</p>
    </>}
    {role?.builtin&&['add','remove'].includes(mode)&&<>
      {mode==='add'&&<div className="callout">{tr(role.name)} · {tr('请先启用验证器并确认账号状态正常')}</div>}
      <ActionReason/><Verify user={admin}/>
    </>}
    {mode==='delete'&&<p>{tr("确认删除「")}{role?.name}{tr("」及其所有成员关联？")}</p>}
    <Notice>{task.error}</Notice><Submit busy={task.busy}>{tr("确认")}</Submit>
   </form>
  </Dialog>}
  {task.verification}
 </>
}
function Records({view,title,system}:{view:string;title:string;system:boolean}){
 const {source,search}=useAdminSource('audit',view)
 const [ip,reveal]=useState<Row>({})
 const task=useAdminAction()
 return <div className="stack section-stack">
  <div className="between"><h1>{title}</h1><SearchBox placeholder={tr("操作标识、目标或用户 ID")} onSearch={search}/></div>
  <Notice>{task.error}</Notice>
  <AdminList source={source} table paged={view==='admin'} empty={tr("暂无匹配记录")}>{items=><table>
    <thead><tr><th>{tr("事件")}</th><th>{tr("账号 ID")}</th><th>{tr("对象")}</th><th>{tr("来源 IP")}</th><th>{tr("时间")}</th></tr></thead>
    <tbody>{items.map(r=><tr key={r.id}>
      <td>{events[r.action]||r.action}<small>{r.action}</small></td><td>{r.user_id||'—'}</td>
      <td className="truncate" title={r.target||r.detail?.reason}>{r.target||[r.detail?.os,r.detail?.browser].filter(Boolean).join(' · ')||'—'}</td>
      <td>{!system?r.ip||'—':ip[r.id]||<button className="text-btn" disabled={task.busy} onClick={()=>task.run(async()=>{
        const result=await task.post('admin/reveal',{id:r.id,kind:'ip'})
        if(result)reveal({...ip,[r.id]:result.value||'—'})
      })}><Eye/>{tr("查看")}</button>}</td><td>{date(r.at)}</td>
    </tr>)}</tbody></table>}
  </AdminList>
  {task.verification}
 </div>
}

function Security({admin}:{admin:User}){
 const choice=securityTab(useRoute().search)
 const tabs=[['events',tr('异常与安全事件')],['appeals',tr('账号申诉')]]
 if(admin.system_admin)tabs.push(['jobs',tr('通知投递')],['manual',tr('注销处理')])
 const tab=tabs.some(([key])=>key===choice)?choice:'events'
 return <div className="stack section-stack">
  <nav className="tabs" aria-label={tr("安全中心")}>{tabs.map(([k,n])=><a key={k} aria-current={tab===k?'page':undefined} href={'/admin/security?tab='+k}>{n}</a>)}</nav>
  {tab==='appeals'?<AppealAdmin admin={admin}/>:tab==='events'?<Records system={admin.system_admin} view="security" title={tr("安全中心")}/>:<Jobs key={tab} tab={tab}/>}
 </div>
}

function Jobs({tab}:{tab:string}){
 const manual=tab==='manual'
 const {source,reload}=useAdminSource('jobs',manual?'manual':'')
 const [item,set]=useState<Row>()
 const task=useAdminAction()
 const {toast}=useDN7()
 const outcomes:Record<string,string>={deleted:tr('已删除'),anonymized:tr('已匿名化'),retained_by_law:tr('依法保留'),no_data:tr('无数据'),failed:tr('处理失败')}
 const states:Record<string,string>={pending:tr('待处理'),approved:tr('已同意'),denied:tr('已驳回'),queued:tr('排队中'),waiting:tr('等待拉取'),sent:tr('已完成'),sending:tr('发送中'),failed:tr('失败')}
 return <>
  {!item&&<Notice>{task.error}</Notice>}
   <div className="between"><h1>{manual?tr('注销处理'):tr('通知投递')}</h1><button className="secondary" onClick={reload}><RefreshCw/>{tr("刷新")}</button></div>
   {manual&&<p>{tr("授权应用不接收注销通知。请在对应网站按站点标识核对数据，完成处理后在这里登记结果。")}</p>}
   <AdminList source={source} empty={manual?tr('暂无待处理的注销任务'):tr('暂无记录')}>{items=>items.map(r=>manual?
    <Setting key={r.id} title={r.product+' · '+r.name} description={date(r.at)+' · '+r.client_id} action={r.result==='failed'?tr('重新处理'):tr('核对并登记')} go={()=>{task.clear();set(r)}}/>:
    <Setting key={r.id} title={r.manual?tr('授权应用注销处理'):r.kind==='account.removed'?tr('注销数据处理'):r.kind==='notice'?tr('账号安全通知'):r.kind==='mail'?tr('验证邮件'):r.kind} description={date(r.at)+' · '+(r.client_id||tr('邮件服务'))+(r.manual?tr(' · 人工处理'):tr(' · 已尝试 ')+r.attempt+tr(' 次'))}
      action={<span className={'badge '+(r.state==='failed'?'warning':'')}>{outcomes[r.result]||(r.kind==='account.removed'&&r.state==='waiting'?tr('等待处理结果'):states[r.state]||r.state)}</span>}/>)}</AdminList>
  {item&&manual&&<Dialog title={tr("登记注销处理结果")} close={()=>set(undefined)}>
    <form className="stack" onSubmit={e=>{
      e.preventDefault()
      const fields=formObject(e.currentTarget)
      void task.run(async()=>{
        if(!await task.post('admin/jobs/resolve',{id:item.id,result:fields.result,confirm:!!fields.confirm}))return
        set(undefined)
        reload()
        toast(tr('已记录处理结果'))
      })
    }}>
      <div><strong>{item.product} · {item.name}</strong><small>{item.client_id}</small></div>
      <div>{tr("站点标识")}<div className="client-code"><code>{item.subject}</code><Clip text={item.subject}/></div></div>
      <label className="field">{tr("处理结果")}<Select name="result" required defaultValue="">
        <option value="" disabled>{tr("请选择实际处理结果")}</option>
        {Object.entries(outcomes).map(([k,v])=><option key={k} value={k} disabled={k===item.result}>{v}</option>)}
      </Select></label>
      <label className="check"><input type="checkbox" name="confirm" required/>{tr("我已核对目标应用、站点标识及实际处理结果")}</label>
      <small>{tr("这里只登记处理结果。该操作不会访问网站或删除网站数据。")}</small>
      <Notice>{task.error}</Notice><Submit busy={task.busy}>{tr("确认登记")}</Submit>
    </form>
  </Dialog>}
  {task.verification}
 </>
}
function Settings(){
 const {data,error,reload}=useData<Row>('admin/settings')
 const task=useAdminAction()
 const {toast}=useDN7()
 if(!data)return <Loading error={error} retry={reload}/>
 return <div className="stack section-stack">
   <h1>{tr("系统设置")}</h1>
   <div className="card">
    <Setting icon={<Database/>} title={tr("身份服务")} description={data.issuer} action={data.environment==='production'?tr('生产环境'):tr('开发环境')}/>
    <Setting icon={<UsersRound/>} title={tr("注册策略")} description={tr('开放注册 · 协议版本 ')+data.version}/>
    <Setting icon={<Mail/>} title={tr("安全邮件")} description={tr("连接参数在服务端配置，变更后重启生效")} action={<span className="badge">{data.email?tr('已配置'):tr('未配置')}</span>}/>
    <Setting icon={<LockKeyhole/>} title={tr("密码保护")} description={tr('本地弱密码检查 · 已载入 ')+data.blocklist+tr(' 项')}/>
   </div>
   <form className="card padded stack" onSubmit={e=>{
      e.preventDefault();const data=formObject(e.currentTarget)
      void task.run(async()=>{
        const reserved=data.reserved.split(/[\s,，]+/).filter(Boolean)
        if(!await task.post('admin/settings',{reserved,challenge_after:Number(data.challenge_after)}))return
        reload();toast(tr('系统配置已保存'))
      })
   }}>
     <h2>{tr("注册与登录")}</h2>
     <label className="field">{tr("附加保留用户名")}<textarea name="reserved" rows={3} defaultValue={(data.settings.reserved||[]).join('\n')} placeholder={tr("每行一个用户名，内置官方名称始终保留")}/></label>
     <Field name="challenge_after" type="number" min="1" max="5" label={tr("连续登录失败多少次后要求交互验证")} defaultValue={data.settings.challenge_after||3} required/>
     <Notice>{task.error}</Notice><div className="end"><Submit busy={task.busy}>{tr("保存设置")}</Submit></div>
   </form>
   {task.verification}
 </div>
}
