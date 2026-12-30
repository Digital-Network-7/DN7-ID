import {Fragment, useLayoutEffect, useState, type FormEvent} from 'react'
import {Activity, AppWindow, ArrowLeft, ArrowRight, BookOpen, CalendarClock, ChevronRight, Database, ExternalLink, Eye, FileClock, Group, LayoutDashboard, LockKeyhole, Mail, Menu, MonitorSmartphone, PanelLeftClose, PanelLeftOpen, Plus, RefreshCw, Search, Settings2, Shield, ShieldAlert, ShieldCheck, Trash2, UserRoundPlus, UsersRound, X} from 'lucide-react'
import {api, preference, date, formObject, proof, type Items, type Row, type User, useAction, useData, useDN7} from './api'
import {Avatar, Brand, Clip, Dialog, Field, Loading, Notice, Pager, Setting, Submit, UserMenu, Verify, searchForm} from './ui'
import {adminPerson,securityTab} from './navigation'
import {useRoute} from './router'
import Applications from './Apps'
import {AppealAdmin} from './AppealAdmin'
import {RiskAdmin} from './RiskAdmin'
import {AvatarPicker} from './AvatarEditor'
import {allDevicesNotice,profileNotice} from './rules'

const pages=[
 ['overview','总览',LayoutDashboard],['users','用户管理',UsersRound],['groups','身份组',Group],['apps','应用管理',AppWindow],
 ['records','认证记录',FileClock],['security','安全中心',ShieldCheck],['risk','风险控制',ShieldAlert],['audit','操作日志',Activity],['settings','系统设置',Settings2],
] as const
const events:Record<string,string>={
 login:'登录成功',register:'新账号注册','login.failed':'登录失败','authorization':'应用登录','authorization.denied':'应用登录未完成','authorization.switch':'切换登录账号','account.cleanup_report':'注销处理结果',
 'grant.revoked':'撤销授权','admin.group':'保存身份组','admin.membership':'调整组成员','admin.group.deleted':'删除身份组',
 'profile.nickname':'更新昵称','profile.username':'修改用户名','admin.settings':'修改系统设置','admin.client':'保存应用',
 'admin.client.rotate':'轮换凭据','admin.client.revoke':'吊销旧密钥','admin.client.pause':'暂停应用','admin.client.resume':'启用应用','admin.client.delete':'删除应用',
 'admin.reveal':'查看敏感资料','admin.reset':'发起密码重置','admin.user.transfer':'移交管理员','admin.user.ban':'封禁用户',
 'admin.user.unban':'解封用户','admin.user.rename':'修改用户昵称','admin.user.exit':'退出用户会话','admin.avatar':'修改用户头像',
 'admin.risk.policy':'修改风险策略','admin.risk.release':'解除风险限制','admin.appeal.unlock':'验证审核身份',
 'security.code_used':'使用恢复码','security.codes_changed':'重新生成恢复码','security.appeal_objected':'对账号申诉提出异议',
 'admin.appeal.view':'查看申诉','admin.appeal.decide':'处理申诉','admin.maintenance':'清理到期数据','account.pending':'申请注销',
 'account.restored':'取消注销','account.removed':'账号已注销','session.exit':'退出设备','security.added':'绑定密钥','security.totp':'设置验证器',
 'security.compromised':'报告账号被盗','security.login_check':'异常登录验证','security.removed':'移除二次验证','email.changed':'更新邮箱','password.changed':'修改密码','security.recovered':'恢复账号'
}
const adminUrl=(key:string)=>'/admin/'+(key==='overview'?'':key)

export default function Admin({user,section}:{user:User;section:string}){
 const {signOut}=useDN7()
 const [collapsed,toggle]=useState(()=>preference('dn7-nav')==='small')
 const [mobile,show]=useState(false)
 const key=pages.find(([k])=>k===section)||pages[0]
 const route=useRoute()
 const detail=adminPerson(route.path)
 useLayoutEffect(()=>show(false),[route.revision])
 const content:Record<string,React.ReactNode>={
   overview:<Dashboard/>,users:detail?<Person id={detail} admin={user}/>:<People/>,
   groups:<Groups/>,apps:<Applications/>,records:<Records view="auth" title="认证记录"/>,
   security:<Security admin={user}/>,risk:<RiskAdmin admin={user}/>,audit:<Records view="admin" title="操作日志"/>,settings:<Settings/>
 }
 return <div className={'admin '+(collapsed?'fold ':'')+(mobile?'mobile-open':'')}>
   {mobile&&<button className="backdrop" aria-label="关闭导航" onClick={()=>show(false)}/>}
   <aside className="sidebar" onClick={e=>{if(mobile&&e.target instanceof Element&&e.target.closest('a'))show(false)}}>
     <div className="sidebar-top"><Brand admin/><button className="icon mobile-only" onClick={()=>show(false)} aria-label="关闭"><X/></button></div>
     <nav aria-label="管理菜单">{pages.map(([k,n,Icon],i)=><div key={k}>
       {i===0&&<div className="nav-category">工作区</div>}{i===4&&<div className="nav-category">安全与运维</div>}
       {k==='apps'&&<a title="技术文档" href="/docs" target="_blank" rel="noopener noreferrer"><BookOpen/><span>技术文档</span></a>}
       <a title={n} href={adminUrl(k)} aria-current={k===key[0]?'page':undefined}><Icon/><span>{n}</span></a></div>)}
     </nav>
     <div className="side-bottom">
       <a href="/account/" title="账号中心"><ExternalLink/><span>账号中心</span></a>
       <button onClick={()=>{preference('dn7-nav',collapsed?'wide':'small');toggle(!collapsed)}} aria-label="切换侧栏">
       {collapsed?<PanelLeftOpen/>:<PanelLeftClose/>}<span>收起侧栏</span></button>
     </div>
   </aside>
   <div className="admin-shell">
    <header className="admin-top"><div className="inline"><button className="icon mobile-only" aria-label="打开导航" onClick={()=>show(true)}><Menu/></button>
      <span className="crumb">管理后台</span><ChevronRight className="crumb" size={14}/><strong>{key[1]}</strong></div>
      <div className="actions"><UserMenu user={user} logout={signOut}/></div>
    </header>
    <main className="admin-content" data-workspace="" tabIndex={-1}>
      <Fragment key={detail??key[0]}>{content[key[0]]}</Fragment>
    </main>
   </div>
 </div>
}
function Dashboard(){
 const {data:d,error,reload}=useData<Row>('admin/overview')
 const [point,hover]=useState<number>()
 if(!d)return <Loading error={error} retry={reload}/>
 const series:Row[]=d.trend||[]
 const peak=Math.max(...series.map(r=>r.count),1)
 const metric=[
  ['注册用户',d.users,UsersRound,'users'],['启用应用',d.apps,AppWindow,'apps'],
  ['未到期会话',d.sessions,MonitorSmartphone,'records'],['24 小时登录失败',d.alerts,ShieldAlert,'security']
 ] as const
 return <div className="stack dashboard">
  <div className="section-heading between"><div><h1>系统总览</h1><p>第七网络统一账号与应用的运行概况</p></div>
  <button className="secondary" onClick={reload}><RefreshCw/>刷新</button></div>
  <div className="metrics">{metric.map(([n,v,Icon,k])=><a key={n} className="card metric" href={adminUrl(k)}>
   <div className="between"><span>{n}</span><span className="setting-icon"><Icon/></span></div>
   <div className="between"><strong>{Number(v).toLocaleString('zh-CN')}</strong><ArrowRight size={14}/></div>
  </a>)}</div>
  <div className="dashboard-row">
    <section className="card chart-card">
     <div className="card-title"><div><h2>登录趋势</h2><small>{point===undefined?'近 14 天 · 登录次数':series[point].day+' · '+series[point].count+' 次'}</small></div>
       <span className="badge"><CalendarClock/>近 14 天</span></div>
     <div className="chart" onMouseLeave={()=>hover(undefined)}>
       {series.map(({day,count},i)=><button key={day} onMouseEnter={()=>hover(i)} onFocus={()=>hover(i)} onBlur={()=>hover(undefined)}
        title={day+' · '+count+' 次'} aria-label={day+' 登录 '+count+' 次'}>
        <i style={{height:Math.max(count?3:0,count/peak*86)+'%'}}/><small>{day}</small></button>)}
     </div>
    </section>
    <section className="card"><div className="card-title"><h2>待处理事项</h2></div>
     <Setting icon={<Shield/>} title="账号申诉" description="待人工审核" action={String(d.pending)} href="/admin/security?tab=appeals"/>
     <Setting icon={<Trash2/>} title="注销处理" description="授权应用待人工确认" action={String(d.manual_jobs)} href="/admin/security?tab=manual"/>
     <Setting icon={<Mail/>} title="投递失败" description="查看事件及邮件状态" action={String(d.failed_jobs)} href="/admin/security?tab=jobs"/>
     <Setting icon={<AppWindow/>} title="接入应用" description="管理应用权限和凭据" href="/admin/apps"/>
    </section>
  </div>
  <section className="card"><div className="card-title"><h2>近期事件</h2><a href="/admin/audit">操作日志 <ArrowRight/></a></div>
   {!d.recent?.length?<div className="empty">暂无事件</div>:d.recent.map((r:Row)=><Setting key={r.id} icon={<Activity/>} title={events[r.action]||r.action} description={r.user_id?'用户 '+r.user_id:'系统'} action={<small>{date(r.at)}</small>}/>)}
  </section>
 </div>
}

function SearchBox({onSearch,placeholder}:{onSearch:(v:string)=>void;placeholder:string}){
 return <form className="search" onSubmit={e=>searchForm(e,onSearch)}><Search/><input name="q" placeholder={placeholder} aria-label="查询"/><button>查询</button></form>
}
function People(){
 const [query,search]=useState('')
 const [page,set]=useState(1)
 const {data,error,reload}=useData('admin/users?page='+page+'&q='+encodeURIComponent(query))
 return <>
  <div className="section-heading between"><h1>用户管理</h1><SearchBox onSearch={q=>{search(q);set(1)}} placeholder="ID、用户名、昵称或完整邮箱"/></div>
  <div className="card table-wrap">
  {!data?<Loading error={error} retry={reload}/>:data.items.length===0?<div className="empty">未找到符合条件的账号</div>:
   <table><thead><tr><th>用户</th><th>数字 ID</th><th>二次验证</th><th>账号状态</th><th>注册日期</th><th></th></tr></thead>
   <tbody>{data.items.map(u=><tr key={u.id}>
     <td><a className="person" href={'/admin/users/'+u.id}><Avatar user={u}/><span>{u.nickname}<small>@{u.username}</small></span></a></td>
     <td>{u.id}</td><td>{u.mfa?'已开启':'未开启'}</td><td><span className={'badge '+(u.banned||u.pending?'warning':'success')}>{u.banned?'已封禁':u.pending?'注销中':u.owner?'超级管理员':'正常'}</span></td>
     <td>{date(u.created_at,true)}</td><td><a href={'/admin/users/'+u.id}>详情</a></td>
   </tr>)}</tbody></table>}
   <Pager page={page} set={set} more={data?.more}/>
  </div>
 </>
}
const personActions:Record<string,string>={rename:'修改昵称',exit:'退出全部会话',reset:'发送密码重置邮件',ban:'封禁账号',unban:'解除封禁',transfer:'移交超级管理员'}
function Person({id,admin}:{id:string;admin:User}){
 const {toast,broadcast}=useDN7()
 const {data,error,reload}=useData<{user:Row}>('admin/users/'+id)
 const [dialog,set]=useState('')
 const [email,show]=useState('')
 const task=useAction()
 const open=(k:string)=>{set(k);task.clear()}
 if(!data)return <Loading error={error} retry={reload}/>
 const u=data.user
 function submit(e:FormEvent<HTMLFormElement>){
   e.preventDefault()
   const form=formObject(e.currentTarget)
   void task.run(async()=>{
    const body:Row={id:Number(id),action:dialog,...form}
    if(dialog==='reset')await api('admin/reset',{id:u.id})
    else if(dialog==='transfer'){
       await api('admin/users/change',await proof(admin,{...body,confirm:true}));broadcast('logout');location.replace('/');return
    }else await api('admin/users/change',{...body,until:form.until?new Date(form.until).toISOString():null})
    set('');reload();toast(dialog==='reset'?'重置邮件已加入队列':'用户信息已更新')
   })
 }
 return <div className="stack section-stack">
   <a className="back" href="/admin/users"><ArrowLeft/>返回用户列表</a>
   <div className="card padded person-summary"><AvatarPicker user={u} adminUserId={u.id} updated={async()=>{reload();toast('头像已更新')}}/><div className="grow">
     <h1>{u.nickname}</h1><p>@{u.username} · {u.id}</p></div>
     <span className="badge">{u.owner?'超级管理员':u.deleting_at?'注销中':u.banned?'已封禁':'正常'}</span>
   </div>
   <section className="card">
    <Setting title="用户资料" description={'注册于 '+date(u.created_at)} action={<button className="secondary" onClick={()=>open('rename')}>修改昵称</button>}/>
    <Setting title="绑定邮箱" description={email||u.email||'未绑定'} action={u.email?<><button className="text-btn" onClick={()=>task.run(async()=>show(email?'':(await api('admin/reveal',{id:u.id,kind:'email'})).value))}><Eye/>{email?'隐藏':'查看'}</button>
      <button className="secondary" onClick={()=>open('reset')}>触发重置</button></>:undefined}/>
    <Setting title="二次验证" description={u.mfa?'已开启':'未开启'}/>
    <Setting title="身份组" description={u.groups?.map((g:Row)=>g.name).join('、')||'未加入身份组'} action={<a href="/admin/groups">管理成员</a>}/>
    <Setting title="账号状态" description={u.banned?u.reason+' · '+(u.until?.startsWith('9999')?'永久':date(u.until)+' 到期'):u.deleting_at?'注销申请于 '+date(u.deleting_at):'正常'}
     action={!u.owner&&<button className="secondary negative" onClick={()=>open(u.banned?'unban':'ban')}>{u.banned?'解除封禁':'封禁账号'}</button>}/>
   </section>
   {!!u.bans?.length&&<div className="card"><div className="card-title"><h2>封禁记录</h2><small>最近 30 条</small></div>
     {u.bans.map((item:Row,i:number)=><Setting key={i} title={item.action==='admin.user.ban'?'封禁账号':'解除封禁'} description={[item.reason,item.until?'到期 '+date(item.until):''].filter(Boolean).join(' · ')} action={<small>{date(item.at)}</small>}/>)}
   </div>}
   <div className="card"><div className="card-title"><h2>在线会话</h2>{!u.owner&&!!u.sessions.length&&<button className="text-btn negative" onClick={()=>open('exit')}>退出全部会话</button>}</div>
     {u.sessions.map((item:Row,i:number)=><Setting key={i} icon={<MonitorSmartphone/>} title={item.os+' · '+item.browser} description={date(item.last_seen)}/>)}
     {!u.sessions.length&&<div className="empty">暂无在线会话</div>}
   </div>
   {!u.owner&&u.mfa&&!u.banned&&!u.deleting_at&&<div className="end"><button className="secondary" onClick={()=>open('transfer')}>移交超级管理员</button></div>}
   {!dialog&&<Notice>{task.error}</Notice>}
   {dialog&&<Dialog title={personActions[dialog]} close={()=>open('')}>
     <form className="stack" onSubmit={submit}>
       <div className="callout">{u.nickname} · {u.id}</div>
       {dialog==='rename'&&<Field label="昵称" defaultValue={u.nickname} name="nickname" maxLength={40} required/>}
       {dialog==='rename'&&<small>{profileNotice}</small>}
       {dialog==='ban'&&<><Field label="封禁原因" name="reason" required maxLength={200}/><Field label="解封时间" type="datetime-local" name="until" hint={'留空即永久封禁。'+allDevicesNotice}/></>}
       {dialog==='transfer'&&<><Notice>该用户将成为唯一的超级管理员，你将失去管理权限。双方将退出全部设备。</Notice>
         <Verify user={admin}/><label className="check"><input type="checkbox" required/>确认目标 ID 正确，并移交权限</label></>}
       {dialog==='reset'&&<p>将向已验证的邮箱发送重置链接，管理员无法直接设置密码。</p>}
       {dialog==='exit'&&<p>{allDevicesNotice}</p>}
       <Notice>{task.error}</Notice><Submit busy={task.busy} kind={['ban','transfer','exit'].includes(dialog)?'danger':'primary'}>确认{personActions[dialog]}</Submit>
     </form>
   </Dialog>}
 </div>
}

function Groups(){
 const groups=useData('admin/groups')
 const [active,set]=useState<Row>()
 const [page,setPage]=useState(1)
 const members=useData<Items&{apps:Row[]}>(active?'admin/groups/'+active.id+'?page='+page:null)
 const [mode,select]=useState('')
 const [chosen,choose]=useState<Row>()
 const task=useAction()
 const {toast}=useDN7()
 function open(name:string,member?:Row){task.clear();choose(member);select(name)}
 function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault();const values=formObject(e.currentTarget)
    void task.run(async()=>{
      if(mode==='create'||mode==='edit'){
        const result=await api('admin/groups',{...values,id:mode==='edit'?active?.id:undefined})
        set({...active,...values,id:result.id})
      }else if(mode==='delete'){
        await api('admin/groups/delete',{id:active?.id});set(undefined)
      }else await api('admin/groups/member',{id:active?.id,user_id:chosen?.id||Number(values.uid),remove:mode==='remove',
        expires_at:values.until?new Date(values.until).toISOString():null})
      open('');setPage(1);groups.reload();members.reload();toast('身份组已更新')
    })
 }
 const role=groups.data?.items.find(x=>x.id===active?.id)||active
 return <>
  <div className="section-heading between"><div><h1>身份组</h1><p>全局身份组彼此独立。应用关联后可将它们用于准入检查。</p></div>
    <button className="primary" onClick={()=>open('create')}><Plus/>创建身份组</button></div>
  <div className="group-layout">
    <div className="card group-list">{groups.data?groups.data.items.map(r=><button key={r.id} className={'setting link-row '+(active?.id===r.id?'selected':'')} onClick={()=>{setPage(1);set(r)}}>
      <span className="setting-icon"><UsersRound/></span><div className="grow"><strong>{r.name}</strong><small>{r.members} 人 · {r.apps} 个应用</small></div><ChevronRight size={17}/>
    </button>):<Loading error={groups.error} retry={groups.reload}/>}</div>
    <div className="card">{!role?<div className="empty"><Group/>选择身份组查看成员和关联应用</div>:<>
      <div className="card-title"><div><h2>{role?.name}</h2><small>{role.code}</small></div>
       <div className="actions"><button className="text-btn" onClick={()=>open('edit')}>改名</button>
       {!role.builtin&&<button className="icon negative" title="删除" disabled={!!role.apps} onClick={()=>open('delete')}><Trash2/></button>}</div></div>
      <Setting title="关联应用" description={members.data?.apps.map(a=>a.product+' · '+a.name).join('，')||'暂无关联'}/>
      <div className="card-title"><h2>成员 · {role.members}</h2><button className="secondary" onClick={()=>open('add')}><UserRoundPlus/>添加成员</button></div>
      {!members.data?<Loading error={members.error} retry={members.reload}/>:members.data.items.length?members.data.items.map(row=>
      <Setting key={row.id} title={row.nickname+' · '+row.id} description={row.expires_at?'到期 '+date(row.expires_at):'永久有效'}
       action={<><button className="text-btn" onClick={()=>open('add',row)}>期限</button><button className="text-btn negative" onClick={()=>open('remove',row)}>移除</button></>}/>):<div className="empty">暂时没有成员</div>}
      <Pager page={page} more={members.data?.more} set={setPage}/>
    </>}</div>
  </div>
  {mode&&<Dialog title={mode==='create'?'创建身份组':mode==='edit'?'修改名称':mode==='delete'?'删除身份组':mode==='remove'?'移除成员':chosen?'更新有效期':'添加成员'} close={()=>open('')}>
   <form className="stack" onSubmit={submit}>
    {['create','edit'].includes(mode)&&<><Field label="组名称" name="name" defaultValue={mode==='edit'?role?.name:''} required/>
       <Field label="唯一标识" name="code" defaultValue={mode==='edit'?role?.code:''} readOnly={mode==='edit'} required hint="字母、数字、连字符或下划线，创建后固定"/></>}
    {mode==='add'&&<><Field label="数字用户 ID" type="number" name="uid" min={10001} defaultValue={chosen?.id} readOnly={!!chosen} required/>
       <Field label="有效期至" name="until" type="datetime-local" hint="留空为永久有效。修改后立即生效。"/></>}
    {mode==='remove'&&<p>从「{role?.name}」移除 {chosen?.nickname}，相关应用将重新鉴权。</p>}
    {mode==='delete'&&<p>确认删除「{role?.name}」及其所有成员关联？</p>}
    <Notice>{task.error}</Notice><Submit busy={task.busy}>确认</Submit>
   </form>
  </Dialog>}
 </>
}
function Records({view,title}:{view:string;title:string}){
 const [query,search]=useState('')
 const [page,set]=useState(1)
 const [ip,reveal]=useState<Row>({})
 const task=useAction()
 const {data,error,reload}=useData('admin/audit?view='+view+'&page='+page+'&q='+encodeURIComponent(query))
 return <div className="stack section-stack">
  <div className="between"><h1>{title}</h1><SearchBox placeholder="操作标识、目标或用户 ID" onSearch={q=>{search(q);set(1)}}/></div>
  <Notice>{task.error}</Notice>
  <div className="card table-wrap">
  {!data?<Loading error={error} retry={reload}/>:!data.items.length?<div className="empty">暂无匹配记录</div>:<table>
    <thead><tr><th>事件</th><th>账号 ID</th><th>对象</th><th>来源 IP</th><th>时间</th></tr></thead>
    <tbody>{data.items.map(r=><tr key={r.id}>
      <td>{events[r.action]||r.action}<small>{r.action}</small></td><td>{r.user_id||'—'}</td>
      <td className="truncate" title={r.target||r.detail?.reason}>{r.target||[r.detail?.os,r.detail?.browser].filter(Boolean).join(' · ')||'—'}</td>
      <td>{ip[r.id]||<button className="text-btn" onClick={()=>task.run(async()=>{
        const {value}=await api('admin/reveal',{id:r.id,kind:'ip'});reveal({...ip,[r.id]:value||'—'})
      })}><Eye/>查看</button>}</td><td>{date(r.at)}</td>
    </tr>)}</tbody></table>}
    <Pager page={page} set={set} more={data?.more}/>
  </div>
 </div>
}

function Security({admin}:{admin:User}){
 const tab=securityTab(useRoute().search)
 const tabs=[['events','异常与安全事件'],['appeals','账号申诉'],['jobs','通知投递'],['manual','注销处理']]
 return <div className="stack section-stack">
  <nav className="tabs" aria-label="安全中心">{tabs.map(([k,n])=><a key={k} aria-current={tab===k?'page':undefined} href={'/admin/security?tab='+k}>{n}</a>)}</nav>
  <SecurityPanel key={tab} tab={tab} admin={admin}/>
 </div>
}

function SecurityPanel({admin,tab}:{admin:User;tab:string}){
 const [page,setPage]=useState(1)
 const manual=tab==='manual'
 const {data,error,reload}=useData(manual?'admin/jobs?view=manual&page='+page:tab==='jobs'?'admin/jobs?page='+page:null)
 const [item,set]=useState<Row>()
 const task=useAction()
 const {toast}=useDN7()
 const outcomes:Record<string,string>={deleted:'已删除',anonymized:'已匿名化',retained_by_law:'依法保留',no_data:'无数据',failed:'处理失败'}
 const states:Record<string,string>={pending:'待处理',approved:'已同意',denied:'已驳回',queued:'排队中',waiting:'等待拉取',sent:'已完成',sending:'发送中',failed:'失败'}
 return <>
  {!item&&<Notice>{task.error}</Notice>}
  {tab==='appeals'?<AppealAdmin admin={admin}/>:tab==='events'?<Records view="security" title="安全中心"/>:<>
   <div className="between"><h1>{manual?'注销处理':'通知投递'}</h1><button className="secondary" onClick={reload}><RefreshCw/>刷新</button></div>
   {manual&&<p>授权应用不接收注销通知。请在对应网站按站点标识核对数据，完成处理后在这里登记结果。</p>}
   <div className="card">{!data?<Loading error={error} retry={reload}/>:!data.items.length?<div className="empty">{manual?'暂无待处理的注销任务':'暂无记录'}</div>:data.items.map(r=>manual?
    <Setting key={r.id} title={r.product+' · '+r.name} description={date(r.at)+' · '+r.client_id} action={r.result==='failed'?'重新处理':'核对并登记'} go={()=>{task.clear();set(r)}}/>:
    <Setting key={r.id} title={r.manual?'授权应用注销处理':r.kind==='account.removed'?'注销数据处理':r.kind==='notice'?'账号安全通知':r.kind==='mail'?'验证邮件':r.kind} description={date(r.at)+' · '+(r.client_id||'邮件服务')+(r.manual?' · 人工处理':' · 已尝试 '+r.attempt+' 次')}
      action={<span className={'badge '+(r.state==='failed'?'warning':'')}>{outcomes[r.result]||(r.kind==='account.removed'&&r.state==='waiting'?'等待处理结果':states[r.state]||r.state)}</span>}/>)}</div>
   <Pager page={page} more={data?.more} set={setPage}/>
   </>}
  {item&&manual&&<Dialog title="登记注销处理结果" close={()=>set(undefined)}>
    <form className="stack" onSubmit={e=>{
      e.preventDefault()
      const fields=formObject(e.currentTarget)
      void task.run(async()=>{
        await api('admin/jobs/resolve',{id:item.id,result:fields.result,confirm:!!fields.confirm})
        set(undefined)
        if(fields.result!=='failed'&&page>1&&data?.items.length===1)setPage(page-1)
        else reload()
        toast('已记录处理结果')
      })
    }}>
      <div><strong>{item.product} · {item.name}</strong><small>{item.client_id}</small></div>
      <div>站点标识<div className="client-code"><code>{item.subject}</code><Clip text={item.subject}/></div></div>
      <label className="field">处理结果<select name="result" required defaultValue="">
        <option value="" disabled>请选择实际处理结果</option>
        {Object.entries(outcomes).map(([k,v])=><option key={k} value={k} disabled={k===item.result}>{v}</option>)}
      </select></label>
      <label className="check"><input type="checkbox" name="confirm" required/>我已核对目标应用、站点标识及实际处理结果</label>
      <small>这里只登记处理结果。该操作不会访问网站或删除网站数据。</small>
      <Notice>{task.error}</Notice><Submit busy={task.busy}>确认登记</Submit>
    </form>
  </Dialog>}
 </>
}
function Settings(){
 const {data,error,reload}=useData<Row>('admin/settings')
 const task=useAction()
 const {toast}=useDN7()
 if(!data)return <Loading error={error} retry={reload}/>
 return <div className="stack section-stack">
   <h1>系统设置</h1>
   <div className="card">
    <Setting icon={<Database/>} title="身份服务" description={data.issuer} action={data.environment==='production'?'生产环境':'开发环境'}/>
    <Setting icon={<UsersRound/>} title="注册策略" description={'开放注册 · 协议版本 '+data.version}/>
    <Setting icon={<Mail/>} title="安全邮件" description="连接参数在服务端配置，变更后重启生效" action={<span className="badge">{data.email?'已配置':'未配置'}</span>}/>
    <Setting icon={<LockKeyhole/>} title="密码保护" description={'本地弱密码检查 · 已载入 '+data.blocklist+' 项'}/>
   </div>
   <form className="card padded stack" onSubmit={e=>{
      e.preventDefault();const data=formObject(e.currentTarget)
      void task.run(async()=>{await api('admin/settings',{reserved:data.reserved.split(/[\s,，]+/).filter(Boolean),challenge_after:Number(data.challenge_after)});reload();toast('系统配置已保存')})
   }}>
     <h2>注册与登录</h2>
     <label className="field">附加保留用户名<textarea name="reserved" rows={3} defaultValue={(data.settings.reserved||[]).join('\n')} placeholder="每行一个用户名，内置官方名称始终保留"/></label>
     <Field name="challenge_after" type="number" min="1" max="5" label="连续登录失败多少次后要求交互验证" defaultValue={data.settings.challenge_after||3} required/>
     <Notice>{task.error}</Notice><div className="end"><Submit busy={task.busy}>保存设置</Submit></div>
   </form>
 </div>
}
