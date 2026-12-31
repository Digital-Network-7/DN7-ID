import {UserFeedback,separator,stopMark,tr} from './locale.ts'
import {RegistrationMark} from './ui'
import {useEffect,useState,useRef, type FormEvent,type ReactNode} from 'react'
import { ArrowRight, ArrowLeft, ShieldCheck, Check, KeyRound, UserRound, AtSign, Mail, UsersRound, LockKeyhole, Fingerprint } from 'lucide-react'
import {api,formObject,useDN7,useAction,RequestError,type Row,type Session} from './api'
import {allDevicesNotice,grantLabels,logoutNotice,personalScopes,safeNext,signupEmailPath,validateRegistration} from './rules'
import {Avatar,Brand,Confirm,Field,NicknameField,formatDN7Id,OTP,QR,Notice,Submit,Loading,Verify,UsernameHint} from './ui'
import {EmailCodeForm} from './EmailCodeForm'

import {HumanCheck,useVerification} from './Verify'
import {CodeSheet} from './RecoveryCodes'
import {checkingLogin,enteringPage,syncPage} from './launch'
import {conditionalCredential,requirePasskey,deviceCredential} from './passkeys'
import {Appeal} from './Appeal'

type Mode='setup'|'register'|'login'|'forgot'|'appeal'|'reset'|'mail_check'|'second'|'restore'
const titles=():Record<Mode,[string,string,string]>=>({
 login:[tr('登录 DN7 ID'),tr('使用你的第七网络账号继续'),tr('登录')],
 setup:[tr('初始化账号'),tr('请使用部署时生成的初始化凭据完成首位系统管理员的注册。'),tr('绑定验证器')],
 register:[tr('创建 DN7 ID'),tr('使用同一个账号登录，访问权限由各应用的准入规则决定。'),tr('创建账号')],
 forgot:[tr('找回密码'),tr('输入登录名，若已绑定邮箱，我们将发送重置链接。'),tr('发送重置链接')],
 appeal:[tr('账号申诉'),tr('无法使用原邮箱或验证设备时，可提交人工审核。'),tr('提交申诉')],
 reset:[tr('重置密码'),tr('更新密码后，')+tr(allDevicesNotice),tr('确认重置')],
 mail_check:[tr('验证本次登录'),tr('检测到异常登录，请输入已验证邮箱收到的 6 位验证码，5 分钟内有效。'),tr('验证并登录')],
 second:[tr('二次验证'),tr('请完成账号的安全验证。'),tr('验证并登录')],
 restore:[tr('撤销注销申请'),tr('账号正在 15 天撤销期内。撤销后才可恢复使用。'),tr('撤销注销并登录')]
})
export function AuthFields({mode,resetUsername,remembered='',embedded=false,setup=false,mail=true,requiredEmail=false,lockedEmail=false}:{mode:Mode;resetUsername?:string;remembered?:string;embedded?:boolean;setup?:boolean;mail?:boolean;requiredEmail?:boolean;lockedEmail?:boolean}){
  return <>
    {mode==='setup'&&<Field label={tr("初始化凭据")} type="password" name="bootstrap" required autoComplete="off" placeholder={tr("输入 bootstrap 字段")} />}
    {['login','forgot'].includes(mode)&&<Field id={mode==='login'?'login-username':'forgot-username'} label={tr("登录名")} icon={<UserRound/>} name="login" required placeholder={tr("用户名、数字 ID 或已验证邮箱")} defaultValue={remembered} autoComplete={mode==='login'?'username webauthn':'username'} maxLength={254}/>}
    {mode==='register'&&<>
      <div className="columns"><Field id="register-username" label={tr("用户名")} name="username" placeholder={tr("3～20 位")} autoComplete="username" maxLength={20} required/>
      <NicknameField/></div>
      {mail&&<Field id="register-email" label={requiredEmail?tr('验证邮箱'):tr('邮箱（选填）')} required={requiredEmail} readOnly={lockedEmail} type="email" name="email" autoComplete="email" icon={<AtSign/>} placeholder={tr("可用于找回密码")}/>}
    </>}
    {mode==='login'&&<Field id="login-password" label={tr("密码")} type="password" name="password" autoComplete="current-password" placeholder={tr("输入密码")} icon={<KeyRound/>} required/>}
    {(mode==='register'||mode==='reset')&&<>
      {mode==='reset'&&<UsernameHint username={resetUsername} id="reset-username"/>}
      <Field id={mode+'-new-password'} label={mode==='register'?tr('密码'):tr('新密码')} type="password" autoComplete="new-password" name="password" placeholder={tr("6～128 个字符")} required/>
      <Field id={mode+'-confirm-password'} label={tr("确认密码")} type="password" autoComplete="new-password" name="confirm" placeholder={tr("再次输入密码")} required/>
    </>}
    {setup&&mode==='register'&&<OTP/>}
    {mode==='mail_check'&&<OTP name="code" label={tr("邮箱验证码")}/>}
    {mode==='register'&&<label className="check"><input required type="checkbox" name="accepted"/><span>{tr("我已阅读并同意")} <a href="/terms" target="_blank" rel="noreferrer">{tr("用户协议")}</a> {tr("和")} <a href="/privacy" target="_blank" rel="noreferrer">{tr("隐私政策")}</a></span></label>}
    {mode==='login'&&<div className="between"><label className="check"><input type="checkbox" name="remember"/>{tr("记住我")}</label><a href="/forgot" target={embedded?'_blank':undefined} rel={embedded?'noopener noreferrer':undefined}>{tr("忘记密码？")}</a></div>}
  </>
}

function AppTile({app}:{app:Row}){
 const [failed,setFailed]=useState(false)
 return <div className="app-tile">{app.icon&&!failed?<img src={app.icon} alt="" onError={()=>setFailed(true)} referrerPolicy="no-referrer"/>:app.name?.slice(0,1)}</div>
}
export function AppIdentity({app}:{app:Row}){
  return <div className="app-id destination"><AppTile app={app}/>
    <div className="grow">{app.debug&&<strong className="debug-warning">{tr("本地调试")}</strong>}<strong>{app.name}</strong><small>{app.product} · {app.app_type==='internal'?tr('内部应用'):tr('授权应用')}</small>
      {app.domain&&<bdi dir="ltr">{app.domain}</bdi>}</div></div>
}

export function Consent({request,decide,busy=false,account}:{request:Row;decide:(selected:string[]|null)=>void;busy?:boolean;account?:ReactNode}){
  const scopes=personalScopes.filter(k=>request.scopes.includes(k))
  const required=scopes.filter(k=>request.required?.includes(k))
  const previous=personalScopes.filter(k=>request.requested?.includes(k)&&request.approved?.includes(k)&&!scopes.includes(k))
  const [selected,set]=useState<string[]>(()=>scopes.filter(k=>required.includes(k)||request.approved?.includes(k)))
  const optional=scopes.length>required.length
  return <div className="stack consent">
    <AppIdentity app={request.app}/>
    <h1>{scopes.length?tr('确认登录与授权'):tr('确认登录')}</h1>
    {account}
    {request.app.description&&<p>{request.app.description}</p>}
    <p>{tr("应用将获得你的站点标识")}{previous.length?tr('及此前已授权的')+previous.map(k=>grantLabels[k]).join(separator()):''}{stopMark()}</p>
    {!!scopes.length&&<div className="card">
      {scopes.map(k=>{
        const fixed=required.includes(k)
        return <label key={k} className="setting">
          {k==='email'?<Mail/>:k==='profile'?<UserRound/>:<UsersRound/>}
          <div className="grow"><strong>{grantLabels[k]}</strong>
          <small>{fixed?tr('必需'):tr('可选')}{k==='email'?tr(' · 包含邮箱验证状态'):''}</small></div>
          <input type="checkbox" disabled={busy||fixed} checked={selected.includes(k)}
            onChange={e=>set(e.target.checked?[...selected,k]:selected.filter(item=>item!==k))}/>
        </label>
      })}
    </div>}
    <small>{optional?tr('仅共享你勾选的资料。'):''}{tr("你可在账号中心的「关联应用」中撤销授权。")}</small>
    {optional?<div className="stack decisions">
      <button className="primary full" disabled={busy} onClick={()=>decide(selected)}>
        {selected.length===scopes.length?tr('同意全部并继续'):selected.length>required.length?tr('同意所选并继续'):required.length?tr('仅同意必需项'):tr('仅登录，不新增授权')} <ArrowRight/>
      </button>
      {selected.length<scopes.length&&<button className="secondary full" disabled={busy} onClick={()=>decide(scopes)}>{tr("全部同意并继续")}</button>}
    </div>:<button className="primary full" disabled={busy} onClick={()=>decide(required)}>{required.length?tr('同意并登录'):tr('确认登录')} <ArrowRight/></button>}
    <button className="ghost" disabled={busy} onClick={()=>decide(null)}>{tr("取消登录此应用")}</button>
  </div>
}

export function RequiredEmail({app,account,cancel,embedded}:{app:Row;account:ReactNode;cancel:()=>void;embedded?:{ticket?:string;resume:()=>void}}){
  const {session:{user,mail},broadcast,toast}=useDN7()
  const key='dn7-pending-email'
  const [pending,update]=useState<Row|undefined>(()=>{
    if(embedded)return embedded.ticket?{ticket:embedded.ticket}:undefined
    try{
      const entry=JSON.parse(sessionStorage.getItem(key)||'null')
      if(entry?.next===location.pathname+location.search&&entry?.current===user?.current)return entry
    }catch{ /* Re-enter the address if tab storage is unavailable. */ }
  })
  const task=useAction()
  function reset(){
    if(!embedded)try{sessionStorage.removeItem(key)}catch{ /* optional */ }
    update(undefined)
    task.clear()
  }
  function commit(values:Record<string,string>){
    if(!user)return
    void task.run(async()=>{
      if(!pending){
        const result=await api('account/email/start',values)
        update({...result,destination:values.email})
        toast(tr('验证码已加入发送队列'),'info')
        return
      }
      await api('account/email/finish',{...values,ticket:pending.ticket}).catch(e=>{
        if(e instanceof RequestError&&['email_expired','email_limit'].includes(e.reason||''))reset()
        throw e
      })
      reset()
      broadcast('profile')
      if(embedded)embedded.resume()
      else syncPage()
    })
  }
  return <div className="stack">
    {!embedded&&<AppIdentity app={app}/>}<h1>{tr("先验证邮箱")}</h1>{account}
    {!mail?<Notice>{tr("此应用要求已验证的邮箱。邮件服务暂不可用，请稍后再试，或切换至已绑定邮箱的账号。")}</Notice>:
      pending?<EmailCodeForm both={!!pending.old_required} current={user?.email} destination={pending.destination}
        busy={task.busy} error={task.error} clear={task.clear} submit={commit} label={tr('验证并继续')}>
        <button type="button" className="text-btn" onClick={reset}>{tr("重新填写邮箱")}</button>
      </EmailCodeForm>:<form className="stack" onSubmit={e=>{e.preventDefault();commit(formObject(e.currentTarget))}}>
        {!embedded&&<p>{tr("此应用需要已验证的邮箱。验证后还需由你确认是否授权。")}</p>}
        <Field id="required-email" name="email" type="email" required autoComplete="email" label={tr("绑定邮箱")}/>{user&&<Verify user={user}/>}
        <Notice>{task.error}</Notice>
        <Submit busy={task.busy}>{tr('发送验证码')}</Submit>
      </form>}
    {embedded&&!app.requires_email&&<button className="text-btn" type="button" disabled={task.busy} onClick={embedded.resume}>{tr("稍后验证邮箱，继续访问应用")}</button>}
    <button className="ghost" type="button" disabled={task.busy} onClick={()=>{reset();cancel()}}>{tr("取消登录此应用")}</button>
  </div>
}
function Shell({children,compact=false,accent,embedded=false}:{children:ReactNode;compact?:boolean;accent?:string;embedded?:boolean}){
  if(embedded)return <>{children}</>
  return <div className="auth-shell" data-accent={accent}>
    <header className="auth-head"><Brand/></header>
    <main className={'auth-wrap'+(compact?' compact':'')}>
      <section className="hero" aria-label={tr("第七网络统一身份服务")}>
        <div className="mesh"/>
        <div className="hero-caption"><span className="hero-label"><i/> DIGITAL NETWORK 7</span>
        <h2>{tr("一个账号，")}<br/>{tr("连接第七网络。")}</h2></div>
        <div className="orbits" aria-hidden="true">
          <div className="orbit o1"><i/></div><div className="orbit o2"><i/></div><div className="orbit o3"><i/></div>
          <div className="identity-art">
            <div className="slab rear"/><div className="slab middle"/>
            <div className="slab front"><Fingerprint strokeWidth={1.15}/><span>DN7 ID</span><i/></div>
          </div>
        </div>
        <div className="hero-bottom"><ShieldCheck size={18}/>{tr("统一身份认证")}<span> / </span>{tr("账号安全管理")}</div>
      </section>
      <section className="auth-panel">{children}</section>
    </main>
    <footer><span>{tr("© 第七网络")}</span><div><a href="/terms">{tr("用户协议")}</a><a href="/privacy">{tr("隐私政策")}</a><RegistrationMark/></div></footer>
  </div>
}

export function Authorize(){
  const request=new URLSearchParams(location.search).get('request')
  const {session:{user},broadcast}=useDN7()
  const [switching,switchTo]=useState(false)
  const [reply,set]=useState<Row>()
  const started=useRef(false)
  const selected=useRef(false)
  const action=useAction({loading:!reply})
  function finish(data:Row){
    if(data.redirect){location.replace(data.redirect);return}
    if(data.current&&data.current!==user?.current){syncPage();return}
    set(data)
  }
  const submit=(values:Row={})=>action.run(async()=>{
    finish(await api('authorize',{request,selected:selected.current,current:reply?.current,...values}))
  })
  useEffect(()=>{if(!started.current){started.current=true;void submit()}},[])
  if(reply?.status==='login')return <Auth app={reply.app} hint={reply.screen_hint} next={location.pathname+location.search}
    cancel={()=>submit({cancel:true})} cancelError={action.error}/>
  const account=user&&<div className="auth-account">
    <Avatar user={user}/><div className="grow"><strong>{user.nickname}</strong><small>{formatDN7Id(user.id)}</small></div>
    <button type="button" className="text-btn" disabled={action.busy} onClick={()=>{action.clear();switchTo(true)}}>{tr("切换账号")}</button>
  </div>
  function verify(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const values=formObject(e.currentTarget)
    if(!user)return
    void action.run(async()=>{
      const verification=values
      const data=await api('authorize',{request,selected:selected.current,current:reply?.current,verification})
      finish(data)
    })
  }
  return <Shell accent={reply?.app?.accent}><div className="stack">
    {!reply&&!action.error&&<Loading/>}
    {user&&reply?.status==='debug_confirm'&&<div className="stack">
      <AppIdentity app={reply.app}/>
      <h1>{tr("确认登录")}</h1>{account}
      <section className="debug-target">
        <strong>{tr("登录回调地址")}</strong>
        <bdi dir="ltr">{reply.app.callback}</bdi>
        <p>{tr("本地调试仅使用基础账号信息。退出调试应用不会退出 DN7 ID 或其他应用。")}</p>
      </section>
      <button className="primary" disabled={action.busy||!reply.app.callback} onClick={()=>submit({debug_confirm:true})}>{tr("确认登录")}</button>
      <button className="ghost" disabled={action.busy} onClick={()=>submit({cancel:true})}>{tr("取消登录")}</button>
    </div>}
    {reply?.status==='verify_email'&&<RequiredEmail app={reply.app} account={account} cancel={()=>submit({cancel:true})}/>}
    {reply?.status==='consent'&&<Consent request={reply} account={account} busy={action.busy}
      decide={approved=>submit({approved,cancel:approved===null})}/>}
    {user&&reply?.status==='select_account'&&<div className="stack">
      <AppIdentity app={reply.app}/><h1>{tr("选择登录账号")}</h1>{account}
      <button className="primary" disabled={action.busy} onClick={()=>{selected.current=true;void submit()}}>
        {tr("使用当前账号继续")}</button>
      <button className="ghost" disabled={action.busy} onClick={()=>submit({cancel:true})}>{tr("取消登录")}</button>
    </div>}
    {user&&reply?.status==='reauth'&&<form className="stack" onSubmit={verify}>
      <AppIdentity app={reply.app}/><h1>{tr("确认你的身份")}</h1>{account}
      <Verify user={user}/>
      <Submit busy={action.busy}>{tr("验证并继续")}</Submit>
      <button type="button" className="ghost" disabled={action.busy} onClick={()=>submit({cancel:true})}>{tr("取消登录")}</button>
    </form>}
    {!switching&&action.error&&<><Notice>{action.error}</Notice><a href="/account/">{tr("返回账号中心")}</a></>}
    {switching&&<Confirm title={tr("切换登录账号？")} label={tr("退出并切换")} busy={action.busy} error={action.error}
      close={()=>{action.clear();switchTo(false)}} accept={()=>action.run(async()=>{
        await api('authorize',{request,switch_account:true,current:reply?.current,confirmed:true})
        broadcast('logout')
        syncPage()
      })}>{tr(logoutNotice)}{tr("切换后将继续本次请求。")}</Confirm>}
  </div></Shell>
}

export function EndSession(){
  const {session,broadcast}=useDN7()
  const request=new URLSearchParams(location.search).get('request')
  const [reply,set]=useState<Row>()
  const action=useAction({loading:!reply})
  const started=useRef(false)
  const submit=(confirmed:boolean)=>action.run(async()=>{
    const result=await api('logout/confirm',{request,confirmed,current:reply?.current})
    if(result.status==='done'){
      if(result.ended)broadcast('logout')
      location.replace(result.redirect)
      return
    }
    if(result.current!==session.user?.current)throw new UserFeedback(tr('登录状态已变更，请重新发起退出。'))
    set(result)
  })
  useEffect(()=>{if(!started.current){started.current=true;void submit(false)}},[])
  return <Shell><div className="stack">
    {!reply&&!action.error&&<Loading/>}
    {reply&&<>
      <h1>{tr("退出 DN7 ID 和内部应用？")}</h1>
      <p>{reply.app?reply.app+tr(' 请求退出登录。'):''}{session.user?.nickname} {tr(logoutNotice)}</p>
      <button className="danger" disabled={action.busy} onClick={()=>submit(true)}>{tr("确认全域退出")}</button>
    </>}
    <Notice>{action.error}</Notice>
    {(reply||action.error)&&<a className="secondary" href="/account/">{reply?tr('取消，返回账号中心'):tr('返回账号中心')}</a>}
  </div></Shell>
}
export function initialMode(session:Session,path:string,hint?:string):Mode {
  if(path==='/forgot') return 'forgot'
  if(path==='/appeal') return 'appeal'
  if(path==='/reset') return 'reset'
  if(session.setup_required) return 'setup'
  return path==='/register'||((path==='/authorize'||path==='/embed/login')&&hint==='signup')?'register':'login'
}
export function Auth({next,app,hint,cancel,cancelError,embedded}:{next?:string;app?:Row;hint?:string;cancel?:()=>void;cancelError?:string;embedded?:{authenticated:(reply:Row)=>void;standalone:()=>void}}){
  const {session,broadcast,toast}=useDN7()
  const [mode,setMode]=useState<Mode>(()=>initialMode(session,location.pathname,hint))
  const [setup,setSetup]=useState<Row>()
  const [challenge,setChallenge]=useState<Row>({})
  const [mailStep,setMailStep]=useState<string>()
  const [showCode,setShowCode]=useState(false)
  const [hold,setHold]=useState<Row>()
  const [done,setDone]=useState('')
  const [resetTicket]=useState(()=>new URLSearchParams(location.hash.slice(1)).get('ticket'))
  const action=useAction()
  const verifyAction=(mode==='register'&&!setup||mode==='login'||mode==='forgot')&&!done&&!hold&&!mailStep?mode:undefined
  const check=useVerification(verifyAction)
  const signingIn=mode==='login'||mode==='second'||mode==='mail_check'||mode==='restore'
  const needsMail=!!mailStep||!!check.step?.email_required
  const params=new URLSearchParams(location.search)
  const target=safeNext(next??params.get('next'))
  const [heading,description,button]=titles()[mode]
  const [resetUsername,setResetUsername]=useState<string>()
  useEffect(()=>{
    if(mode!=='reset')return
    if(location.hash)history.replaceState(null,'',location.pathname)
    if(!resetTicket||done)return
    const controller=new AbortController()
    // Never use the remembered login name for a reset link meant for a different account.
    void api('auth/reset/context',{ticket:resetTicket},controller.signal).then(({username})=>{
      if(!controller.signal.aborted&&typeof username==='string')setResetUsername(username)
    }).catch(()=>{/* An optional autofill hint must not block password reset. */})
    return ()=>controller.abort()
  },[mode,resetTicket,done])
  const change=(m:Mode)=>{cancelSuggestion();action.clear();setMode(m);setMailStep(undefined);setDone('');setShowCode(false)}
  function completed(reply:Row,proceed=false) {
    if(reply.status==='ok'){
      if(embedded){
        broadcast('login')
        embedded.authenticated(reply)
        return
      }
      if(!proceed&&mode==='register'&&(reply.codes||session.mail&&!reply.user.email&&!reply.verify_email&&!reply.email_pending&&!app?.requires_email)){
        setHold(reply);return
      }
      enteringPage(target)
      broadcast('login')
      if(app?.requires_email){
        if(reply.verify_email){
          try{sessionStorage.setItem('dn7-pending-email',JSON.stringify({ticket:reply.verify_email.ticket,next:target,current:reply.user.current}))}
          catch{ /* The hosted email step can resend a code. */ }
        }
        location.replace(target)
        return
      }
      if(reply.email_pending){location.replace(signupEmailPath(target,false));return}
      if(reply.verify_email){
        try{sessionStorage.setItem('dn7-pending-email',JSON.stringify({ticket:reply.verify_email.ticket,next:target}))}
        catch{location.replace(signupEmailPath(target,false));return}
        location.replace(signupEmailPath(target,true))
      }else location.replace(target)
    }else if(['restore','second','mail_check'].includes(reply.status)){
      if(reply.status==='mail_check')toast(tr('验证码已加入发送队列'),'info')
      setChallenge(reply);change(reply.status)
    }
  }
  const formRef=useRef<HTMLFormElement>(null)
  const suggestion=useRef<AbortController|null>(null)
  const signing=useRef<AbortController|null>(null)
  const cancelSuggestion=()=>{
    suggestion.current?.abort()
    suggestion.current=null
  }
  useEffect(()=>()=>signing.current?.abort(),[mode])
  useEffect(()=>{
    const options=check.step?.passkey
    if(mode!=='login'||!check.ready||!check.ticket||!options)return
    const controller=new AbortController()
    suggestion.current=controller
    const cancel=()=>controller.abort()
    const timeout=setTimeout(cancel,Math.min(options.publicKey.timeout??180000,180000))
    window.addEventListener('pagehide',cancel)
    // The picker is passive until a credential is selected. Never block the
    // password form, start a loading animation or consume a second ticket here.
    void conditionalCredential(options,controller.signal).then(credential=>{
      if(!credential||controller.signal.aborted||suggestion.current!==controller||signing.current)return
      const form=formRef.current
      if(!form)return
      suggestion.current=null
      clearTimeout(timeout)
      signWithPasskey(form,credential)
    })
    return ()=>{
      cancel()
      window.removeEventListener('pagehide',cancel)
      clearTimeout(timeout)
      if(suggestion.current===controller)suggestion.current=null
    }
  },[mode,check.step,check.ready,check.ticket])
  function signWithPasskey(form:HTMLFormElement,selected?:PublicKeyCredentialJSON){
    if(!check.ready||signing.current||action.busy)return
    cancelSuggestion()
    const remember=(form.elements.namedItem('remember') as HTMLInputElement|null)?.checked??false
    void action.run(async()=>{
      requirePasskey('get')
      const controller=new AbortController()
      signing.current=controller
      const {signal}=controller
      try{
        let data:Row
        if(selected){
          data={human_ticket:check.ticket,credential:selected,remember}
        }else{
          const start=await api('auth/passkey/start',{remember,human_ticket:check.ticket},signal)
          const credential=await deviceCredential('get',start.options,signal)
          data={ticket:start.ticket,credential}
        }
        if(signal.aborted)return
        const finish=embedded?undefined:checkingLogin()
        try{completed(await api('auth/passkey/finish',data,signal))}finally{finish?.()}
      }catch(error){
        if(!signal.aborted){void check.reset();throw error}
      }finally{if(signing.current===controller)signing.current=null}
    })
  }
  function verifyEmail(button:HTMLButtonElement){
    const email=button.form?.elements.namedItem('email') as HTMLInputElement|null
    if(!email?.reportValidity()||!check.ready)return
    void action.run(async()=>{
      try{
        const reply=await api('auth/register/email',{email:email.value,human_ticket:check.ticket})
        setMailStep(reply.ticket)
        toast(tr('验证码已加入发送队列'),'info')
      }catch(e){void check.reset();throw e}
    })
  }
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(signing.current||action.busy||verifyAction&&!check.ready||needsMail&&!mailStep)return
    cancelSuggestion()
    const values=formObject(e.currentTarget)
    const data={...values,remember:!!values.remember,accepted:!!values.accepted,human_ticket:check.ticket,email_ticket:mailStep}
    void action.run(async()=>{
      const finish=signingIn&&!embedded?checkingLogin():undefined
      try{
        switch(mode){
          case 'setup':{
            const seed=await api('auth/setup',data)
            setSetup(seed);change('register');return
          }
          case 'register':{
            const error=validateRegistration(values.username,values.nickname,values.password,values.confirm,data.accepted)
            if(error)throw new UserFeedback(error)
            completed(await api('auth/register',{...data,ticket:setup?.ticket}));return
          }
          case 'login': completed(await api('auth/login',data));return
          case 'forgot':{
            const r=await api('auth/forgot',data)
            setDone(r.mail?tr('若账号已绑定可用邮箱，重置链接将发送到该邮箱。请在 15 分钟内使用。'):tr('邮件服务尚未配置，请联系系统管理员。'))
            return
          }
          case 'reset':{
            const res=await api('auth/reset',{...data,ticket:resetTicket})
            broadcast('logout')
            setDone(res.recovered?tr('账号已恢复，已绑定联系邮箱并退出所有设备。请重新登录并设置验证器。'):tr('密码已更新，请重新登录。'));return
          }
          default: completed(await api('auth/'+mode,{...data,ticket:challenge.ticket}))
        }
      }catch(err){
        if(verifyAction)void check.reset()
        if(mode==='reset'&&err instanceof RequestError&&err.reason==='reset_expired')setMode('forgot')
        if(setup&&err instanceof RequestError&&['verification_expired','otp_setup_limit'].includes(err.reason||'')){setSetup(undefined);setMode('setup')}
        if(mode==='restore'||['second','mail_check'].includes(mode)&&err instanceof RequestError&&
          (['verification_expired','login_expired','login_limit'].includes(err.reason||'')||err.code==='rate_limited'))setMode('login')
        if(mailStep&&err instanceof RequestError&&err.reason!=='email_code_incorrect'&&err.code!=='network')setMailStep(undefined)
        throw err
      }finally{finish?.()}
    })
  }
  if(mode==='appeal')return <Shell compact><Appeal/></Shell>
  if(hold)return <Shell compact><div className="stack" data-registration-user={hold.user.id}>
    {hold.codes?<CodeSheet codes={hold.codes} done={()=>completed(hold,true)}/>:<>
      <div className="checkmark"><Check/></div><h1>{tr("账号已创建")}</h1>
      <p>{tr("绑定邮箱后，如果忘记密码，你可以通过邮件找回。")}</p>
      <button className="primary" onClick={()=>{
        broadcast('login')
        location.replace(signupEmailPath(target,false)+'&bind=1')
      }}>{tr("现在绑定邮箱")}</button>
      <button className="text-btn" onClick={()=>completed(hold,true)}>{tr("暂时跳过，继续访问")}</button>
    </>}
  </div></Shell>
  if(done)return <Shell><div className="stack"><div className="checkmark"><Check/></div><h1>{heading}</h1><p>{done}</p>
    <a className="primary" href="/">{tr("返回登录")}</a>{mode==='forgot'&&<a href="/appeal">{tr("无法使用邮箱？提交申诉")}</a>}</div></Shell>
  return <Shell accent={app?.accent} compact={mode==='register'} embedded={!!embedded}>
    <div className="auth-inner"><div className="intro">
      {app&&!embedded&&<AppIdentity app={app}/>}
      <h1>{heading}</h1><p>{app&&mode==='login'?tr('完成验证后继续前往 ')+app.name:description}</p></div>
    <form ref={formRef} id={mode+'-form'} key={mode} className="stack" onSubmit={submit}>
      {setup&&mode==='register'&&<QR data={setup}/>}
      <AuthFields mode={mode} embedded={!!embedded} resetUsername={resetUsername} setup={!!setup} mail={session.mail} requiredEmail={needsMail} lockedEmail={!!mailStep} remembered={session.hint||''}/>
      {verifyAction&&<HumanCheck check={check}/>}
      {needsMail&&!session.mail&&<Notice>{tr("当前需要邮箱验证，邮件服务暂不可用，请联系系统管理员。")}</Notice>}
      {needsMail&&session.mail&&(mailStep?<div className="stack mail-check">
        <OTP name="email_code" label={tr("邮箱验证码")}/>
        <div className="between"><small>{tr("5 分钟内有效")}</small>
          <button type="button" className="text-btn" disabled={action.busy} onClick={()=>{action.clear();setMailStep(undefined)}}>{tr("更换邮箱或重发")}</button></div>
        </div>:<button className="secondary" type="button" disabled={!check.ready||action.busy} onClick={e=>verifyEmail(e.currentTarget)}>
          <Mail/>{tr("发送邮箱验证码")}
        </button>)}
      {mode==='second'&&(showCode?<Field label={tr("一次性恢复码")} name="recovery_code" required maxLength={72} autoComplete="off" placeholder={tr("输入一枚未使用的恢复码")}/>:challenge.otp&&<OTP/>)}
      <Notice>{action.error}</Notice>
      {(mode!=='second'||challenge.otp||showCode)&&<Submit busy={action.busy&&!signingIn}
        disabled={action.busy||!!verifyAction&&!check.ready||needsMail&&!mailStep}>
        {action.busy&&signingIn?tr('正在验证…'):<>{button}<ArrowRight/></>}
      </Submit>}
      {mode==='login'&&<button type="button" className="secondary" disabled={action.busy||!check.ready} onClick={e=>signWithPasskey(e.currentTarget.form!)}>
        <Fingerprint/>{tr("使用通行密钥登录")}
      </button>}
      {mode==='second'&&<button type="button" className="text-btn" onClick={()=>setShowCode(!showCode)}>{showCode?tr('使用原验证方式'):tr('改用恢复码')}</button>}
    </form>
    <div className="auth-links">
      {app&&!setup?(mode==='login'?<>{tr("没有账号？")} <button type="button" className="text-btn" onClick={()=>change('register')}>{tr("注册 DN7 ID")}</button></>:
        <button type="button" className="text-btn" onClick={()=>change('login')}><ArrowLeft size={14}/> {tr("返回登录")}</button>):
       mode==='login'?<>{tr("没有账号？")} <a href={'/register?next='+encodeURIComponent(target)}>{tr("注册 DN7 ID")}</a></>:
        mode!=='setup'&&<a href={setup?'/':'/?next='+encodeURIComponent(target)}><ArrowLeft size={14}/> {setup?tr('重新初始化'):tr('返回登录')}</a>}
      {embedded&&<button type="button" className="text-btn" disabled={action.busy} onClick={embedded.standalone}>{tr("在独立页面登录")}</button>}
      {!embedded&&['forgot','second','mail_check'].includes(mode)&&<a href="/appeal">{tr("账号申诉")}</a>}
    </div>
    {cancel&&<><Notice>{cancelError}</Notice><button type="button" className="ghost full" disabled={action.busy} onClick={()=>{cancelSuggestion();cancel()}}>{tr("取消登录此应用")}</button></>}
    {!embedded&&<div className="secure-note"><LockKeyhole size={13}/> {tr("DN7 ID 安全认证")}</div>}
    </div>
  </Shell>
}
