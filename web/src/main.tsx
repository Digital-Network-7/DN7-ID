import {applyBrowserLocale,snapshot,subscribe,tr} from './locale.ts'
import {RegistrationMark} from './ui'
import { lazy, useSyncExternalStore, Suspense, useCallback, useEffect, useRef, useState } from 'react'
import {createRoot} from 'react-dom/client'
import {ShieldX} from 'lucide-react'
import {ToastProvider,useToasts} from './Toasts'
import { Auth, Authorize, EndSession } from './Auth'
import {Embedded} from './Embedded'
import {Brand, Confirm, Loading, UserMenu} from './ui'
import {api, Context, useAction, useDN7, type Session} from './api'
import {adminView,logoutNotice} from './rules'
import {PageReady, pageFailed, startPage, syncPage} from './launch'
import {needsSession, readRoute, sessionInterval, sessionReader, type Route} from './navigation'
import {RouteContext,useRoute,useWorkspace} from './router'
import './style.css'
import './protection.css'
import './mobile-shell.css'
import './widget.css'

const DelegationConfirmation=lazy(()=>import('./Delegations'))
const Account=lazy(()=>import('./Account'))
const Admin=lazy(()=>import('./Admin'))
const Docs=lazy(()=>import('./Docs'))
const LocalApproval=lazy(()=>import('./LocalApproval'))
const entry=readRoute(location)

function Legal(){
  const {path}=useRoute()
  const privacy=path==='/privacy'
  const {session}=useDN7()
  return <div className="legal"><Brand/>
    <article className="card"><small>{tr("版本 ·")} {session.version}</small>
    <h1>{privacy?tr('隐私政策'):tr('用户协议')}</h1>
    {privacy?<><h2>{tr("使用哪些信息")}</h2>
      <p>{tr("DN7 ID 为内部应用和经登记的授权应用提供身份认证。为创建、识别与保护账号，我们处理永久数字 ID、用户名、昵称、密码校验信息、登录设备、IP 地址和安全操作记录。头像和普通用户的二次验证可按需设置。一般注册可跳过邮箱，部分环境需要验证邮箱。登录凭据保存在当前浏览器。勾选记住我后可在本浏览器保留登录名提示。")}</p>
      <h2>{tr("安全验证与账号恢复")}</h2><p>{tr("DN7 Verify 由本站提供。为了限制批量注册和异常请求，我们会设置本站浏览器标识，结合网络、设备类型和请求频率判断是否需要额外验证。注册与验证记录最长保留 90 天。原始头像只在本机裁剪和压缩。")}</p>
      <p>{tr("我们会保留最多 5 个退役密码的加密哈希，以及曾用用户名和邮箱的核对信息，最长 365 天。历史密码只在申诉时进行比对，管理员无法查看。恢复码只显示一次。申诉材料在处理完毕 90 天后清理。")}</p>
      <h2>{tr("内部应用")}</h2><p>{tr("内部应用登录后可读取基础账号信息，并自行决定你能使用哪些功能。")}</p>
      <p>{tr("基础账号信息")} · {tr("数字 ID、用户名、昵称、头像、邮箱验证状态、二次验证状态、全部有效身份组，以及是否为系统管理员")}</p>
      <p>{tr("正式接入还可按需读取完整邮箱、注册时间和与本应用关联用户的公开资料。修改昵称和头像需要你确认。")}</p>
      <p>{tr("本地调试仅使用基础账号信息。退出调试应用不会退出 DN7 ID 或其他应用。")}</p>
      <h2>{tr("授权应用")}</h2><p>{tr("你首次确认登录后，网站会获得一个稳定的站点标识。同一标识域内的应用共用该标识，无法据此读取你的数字 ID。昵称和头像、完整邮箱及验证状态、注册时间仅按你同意的范围提供。我们会保存你的选择，你可以在「关联应用」中撤销授权。撤销后保留站点标识，便于再次授权时关联原账号。网站已经取得的数据和本地登录由该网站管理。")}</p>
      <h2>{tr("管理、保存与注销")}</h2><p>{tr("账号中心提供资料修改、设备退出、授权撤销及注销入口。可查看近 90 天登录记录，后台安全日志按规定独立留存。注销撤销期为 15 天，到期清理个人资料，通知内部应用，并为授权应用生成由管理员跟进的处理任务。用户名再保留 90 天，数字 ID 永不重新分配。")}</p>
      <p>{tr("若无法登录，可通过")} <a href="/appeal">{tr("账号申诉")}</a> {tr("联系运营方，申请处理账号与个人信息问题。")}</p></>:
      <><h2>{tr("服务范围")}</h2><p>{tr("DN7 ID 为第七网络内部应用和经登记的授权应用提供统一身份认证。各应用独立管理自己的业务数据和功能权限，注册账号不会自动取得受限应用的访问资格。")}</p>
      <h2>{tr("账号使用")}</h2><p>{tr("请保管好密码及二次验证设备，使用合法、可用的联系邮箱。不得冒充他人、滥用服务或干扰服务正常运行。异常使用可能触发验证或访问限制，可通过账号申诉申请核查。")}</p>
      <h2>{tr("账号管理")}</h2><p>{tr("内部应用与 DN7 ID 统一登录和退出。授权应用自行管理本地会话，退出该网站不会退出 DN7 ID，退出 DN7 ID 后也可能需要单独退出该网站。可在账号中心管理其他设备、修改安全信息或申请注销。")}</p>
      <p>{tr("本地调试仅使用基础账号信息。退出调试应用不会退出 DN7 ID 或其他应用。")}</p></>}
    <a className="secondary" href="/">{tr("返回 DN7 ID")}</a></article><footer><RegistrationMark/></footer></div>
}
function Page(){
  const {path,search}=useRoute()
  const {session,signOut}=useDN7()
  const user=session.user
  if(path==='/logout/confirm')return <EndSession/>
  if(['/terms','/privacy'].includes(path))return <Legal/>
  if(path==='/authorize')return <Authorize/>
  if(path==='/delegate')return <DelegationConfirmation/>
  if(['/reset','/forgot','/appeal'].includes(path)) return <Auth/>
  const admin=path==='/admin'||path.startsWith('/admin/')
  if(!user)return <Auth next={admin||path.startsWith('/account')?path+search:undefined}/>
  if(admin) {
    const section=adminView(path,user.system_admin,user.operator)
    return section==='denied'?<div className="center-state"><ShieldX size={42}/><h1>{tr("无法进入管理后台")}</h1><p>{tr("当前账号没有管理权限，其他应用不受影响。")}</p><a href="/account/" className="primary">{tr("返回账号中心")}</a></div>:<Admin section={section} user={user}/>
  }
  return <div className="account-page">
    <header className="account-head"><div><Brand/><div className="actions"><UserMenu user={user} logout={signOut}/></div></div></header>
    <Account user={user} section={path.split('/')[2]||'overview'}/>
  </div>
}
function loadingMessage(session:Session,path:string){
  switch(path){
    case '/authorize': return tr('正在确认应用登录')
    case '/logout/confirm': return tr('正在检查退出请求')
    case '/terms': case '/privacy': return tr('正在载入文档')
    case '/appeal': return tr('正在准备账号申诉')
    case '/reset': case '/forgot': return tr('正在准备密码找回')
  }
  if(session.setup_required)return tr('正在准备账号初始化')
  if(!session.user)return path==='/register'?tr('正在准备注册页面'):tr('正在准备登录页面')
  return path.startsWith('/admin')?tr('正在打开管理后台'):tr('正在打开账号中心')
}
const pending=()=> <p className="dn7-wait" role="status">{tr("正在载入页面…")}</p>

function Root(){
  const locale=useSyncExternalStore(subscribe,snapshot,snapshot)
  const [session,setSession]=useState<Session>()
  const [offline,setOffline]=useState(false)
  const {toast}=useToasts()
  const [confirm,setConfirm]=useState(false)
  const [stale,setStale]=useState<'idle'|'action'>()
  const action=useAction()
  const channel=useRef<BroadcastChannel|null>(null)
  const latest=useRef<Session|undefined>(undefined)
  const lastCheck=useRef(-Infinity)
  const [readSession]=useState(()=>sessionReader(()=>api<Session>('session')))
  const update=useCallback((s:Session)=>{
    // Ignore an already elapsed grant, including a response that crossed its deadline.
    if(s.user?.operator&&s.user.operator_until&&Date.parse(s.user.operator_until)<=Date.now()){
      s={...s,user:{...s.user,operator:false,operator_until:null}}
    }
    lastCheck.current=performance.now()
    latest.current=s
    setSession(s)
    setStale(undefined)
    setOffline(false)
  },[])
  const check=useCallback((from:Route,to:Route,retry:boolean)=>{
    if(retry||needsSession(from,to,performance.now()-lastCheck.current))return readSession()
  },[readSession])
  const {page,retry}=useWorkspace(entry,!!session?.user,check,update)
  useEffect(()=>{setConfirm(false)},[page.revision,session?.user?.current])
  const broadcast=useCallback((event:string)=>{
    if(channel.current){channel.current.postMessage(event);return}
    try{localStorage.setItem('dn7-event',event+'-'+Date.now());localStorage.removeItem('dn7-event')}catch{/* status polling remains available */}
  },[])
  const refresh=useCallback(async()=>{
    try{update(await readSession(true))}
    catch{lastCheck.current=-Infinity;if(!latest.current)setOffline(true)}
  },[readSession,update])
  const operatorUntil=session?.user?.operator ? session.user.operator_until : null
  useEffect(()=>{
    if(!operatorUntil)return
    const end=Date.parse(operatorUntil)
    if(!Number.isFinite(end))return
    let timer:ReturnType<typeof setTimeout>
    const checkExpiry=()=>{
      const delay=end-Date.now()
      if(delay>0){timer=setTimeout(checkExpiry,Math.min(delay,2_000_000_000));return}
      // Close privileged views even if the session refresh fails.
      const current=latest.current
      if(current?.user?.operator&&current.user.operator_until===operatorUntil){
        update({...current,user:{...current.user,operator:false,operator_until:null}})
        void refresh()
      }
    }
    checkExpiry()
    return ()=>clearTimeout(timer)
  },[operatorUntil,refresh,update])
  const signOut=useCallback(()=>setConfirm(true),[])
  useEffect(()=>{
    void refresh()
    let bus:BroadcastChannel|null=null
    try{bus=new BroadcastChannel('dn7-auth')}catch{/* storage fallback */}
    channel.current=bus
    const receive=(event:string)=>{
      if(event==='logout'){location.replace('/');return}
      if(event==='login'){syncPage();return}
      if(event==='profile')void refresh()
    }
    const signal=(e:StorageEvent)=>{if(e.key==='dn7-event'&&e.newValue)receive(e.newValue.split('-')[0])}
    if(bus)bus.onmessage=e=>receive(e.data)
    else window.addEventListener('storage',signal)
    let last=0
    const activity=(e:Event)=>{
      if(entry.path==='/authorize'||!e.isTrusted||!latest.current?.user||Date.now()-last<30000)return
      last=Date.now()
      void api('session/activity',{}).catch(()=>{})
    }
    const sync=async()=>{
      if(document.hidden||!latest.current)return
      void applyBrowserLocale()
      try{
        const prev=latest.current.user
        const s=await readSession()
        if(!prev&&s.user&&document.querySelector('[data-registration-user="'+s.user.id+'"]'))return
        if(!prev&&s.user||prev&&s.user&&(prev.id!==s.user.id||prev.current!==s.user.current)){syncPage();return}
        if(prev&&!s.user){
          lastCheck.current=-Infinity
          update(s)
          if(s.forced)location.replace('/')
          else setStale(previous=>previous??'idle')
          return
        }
        if(prev&&s.user)update(s)
      }catch{lastCheck.current=-Infinity}
    }
    const outside=(e:MouseEvent)=>document.querySelectorAll('details.popup[open]').forEach(el=>{if(!el.contains(e.target as Node))el.removeAttribute('open')})
    const localeChange=()=>{void applyBrowserLocale()}
    window.addEventListener('languagechange',localeChange)
    window.addEventListener('focus',localeChange)
    const onRestore=(e:PageTransitionEvent)=>{if(e.persisted)syncPage()}
    const expired=(event:Event)=>{
      const current=latest.current
      if(!current?.user)return
      const guest={...current,user:null,hint:null,appeal:null,forced:false}
      readSession.replace(guest)
      update(guest)
      lastCheck.current=-Infinity
      setStale(event instanceof CustomEvent&&event.detail==='idle'?'idle':'action')
    }
    const recheck=()=>{lastCheck.current=-Infinity;void refresh()}
    const timer=setInterval(sync,sessionInterval)
    window.addEventListener('pageshow',onRestore)
    document.addEventListener('visibilitychange',sync)
    document.addEventListener('click',outside)
    window.addEventListener('session-expired',expired)
    window.addEventListener('admin-recheck',recheck)
    for(const k of ['keydown','pointerdown','wheel'])window.addEventListener(k,activity,{passive:true})
    return ()=>{bus?.close();window.removeEventListener('storage',signal);clearInterval(timer);document.removeEventListener('click',outside);document.removeEventListener('visibilitychange',sync)
      for(const k of ['keydown','pointerdown','wheel'])window.removeEventListener(k,activity)
      window.removeEventListener('languagechange',localeChange)
      window.removeEventListener('focus',localeChange)
      window.removeEventListener('pageshow',onRestore);window.removeEventListener('session-expired',expired)
      window.removeEventListener('admin-recheck',recheck)}
  },[readSession,refresh,update])
  useEffect(()=>{
    if(stale)return toast(stale==='idle'?tr('登录已过期'):tr('本次操作未执行，登录已过期。'),'warning',
      {label:tr('重新登录'),run:()=>location.reload()})
  },[stale,toast,locale])
  if(!session)return offline?<div className="center-state">
    <Brand/><Loading error={tr("暂时无法连接到身份服务")} retry={()=>location.reload()}/>
    <PageReady message={tr("无法连接到身份服务")}/>
  </div>:pending()
  const phase=loadingMessage(session,page.path)
  const user=session.user
  const identity=user?[user.id,user.current,user.system_admin,user.operator].join('-'):'guest'
  return <Context.Provider value={{session,refresh,toast,broadcast,signOut}}>
    <RouteContext.Provider value={page}>
      <Suspense fallback={pending()}>
        {page.failed?<div className="center-state"><Brand/><Loading error={tr("暂时无法确认登录状态，请重试")} retry={retry}/></div>:
          <Page key={identity}/>}
        <PageReady message={phase} revision={page.revision} failed={page.failed||!user||page.path.startsWith('/admin')&&adminView(page.path,user.system_admin,user.operator)==='denied'}/>
      </Suspense>
    </RouteContext.Provider>
    {confirm&&<Confirm title={tr("退出登录？")} label={tr("退出登录")} busy={action.busy} error={action.error} close={()=>setConfirm(false)} accept={()=>action.run(async()=>{
        await api('auth/logout',{});broadcast('logout');location.replace('/')
      })}>{tr(logoutNotice)}</Confirm>}
  </Context.Provider>
}

// Public documentation must not start a session read, polling or activity tracking.
async function boot(){
  const embedded=entry.path==='/embed'||entry.path.startsWith('/embed/')
  if(!embedded&&entry.path!=='/docs'&&window.top!==window)return
  const translateLaunch=embedded?undefined:startPage(entry.path)
  await applyBrowserLocale()
  translateLaunch?.()
  window.addEventListener('vite:preloadError',pageFailed,{once:true})
  createRoot(document.getElementById('root')!).render(
    <ToastProvider>
      {embedded?<Embedded/>:entry.path==='/login/local'?<Suspense fallback={pending()}><LocalApproval/><PageReady message={tr('本地调试')}/></Suspense>:entry.path==='/docs'?<Suspense fallback={pending()}><Docs/><PageReady message={tr("正在载入技术文档")}/></Suspense>:<Root/>}
    </ToastProvider>
  )
}
void boot().catch(pageFailed)
