import {mountVerify} from './verify.ts'
import {translate} from './text.ts'
import {call,connectLocal,Failure,formal,issuer,opaque,resultError,site,type Data,type Endpoint} from './transport.ts'

import {logout,signingOut,type Logout,type Confirm} from './logout.ts'
import {session} from './state.ts'
import {reconcile} from './reconcile.ts'
type Action='login'|'register'
type Options=Logout&{
  verify:HTMLElement;start:Endpoint;complete:Endpoint
  onChange?:(state:Readonly<Data>)=>void
  fallback?:(info:{action:'login';screen_hint:'login'|'signup'})=>unknown
  remember?:()=>boolean
}
type Status='idle'|'local_confirmation'|'checking'|'verify'|'ready'|'email_sent'|'second'|'mail_check'|
  'complete'|'failed'|'expired'|'access_denied'|'official_required'|'cancelled'|'fallback'
type ActionFn=()=>Promise<Data>
const key=(v:unknown)=>{if(!opaque(v))throw new Failure('invalid_response');return v}
const stopReasons=['sdk_required','environment','rate_limited','login_limit','login_expired','verification_expired','email_expired','email_limit']
function passkeys(){
  return window.isSecureContext&&typeof PublicKeyCredential!=='undefined'&&navigator.credentials&&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON==='function'&&typeof PublicKeyCredential.prototype.toJSON==='function'
}

// Each instance owns a single short-lived request. No password, authenticator
// response or form value is kept in state, DOM attributes, storage or URLs.
export function custom(options:Options){
  const bus=session()
  const debug=site()==='debug'
  if(!options.verify||!options.start||!options.complete)throw new Failure('configuration')
  const view=mountVerify(options.verify)
  const sync=reconcile(window,options.sessionStatus)
  const tr=translate()
  let status:Status='idle',action:Action='login',destroyed=false,busy=false,finishing=false
  let controller=new AbortController(),suggestion:AbortController|undefined
  let timer:ReturnType<typeof setTimeout>|undefined
  let request='',human='',pending='',emailTicket='',emailTo='',expires=0
  let exchange:ReturnType<typeof formal>|undefined
  let info:Data={}
  const active=()=>!destroyed&&!controller.signal.aborted&&view.live()
  function report(next:Status,values:Data={}):Data{
    if(destroyed)return {status:'cancelled'}
    status=next
    const state=Object.freeze({...info,...values,status:next})
    try{options.onChange?.(state)}catch{/* A host rendering error cannot repeat a transaction. */}
    return state
  }
  function stop(){
    controller.abort();suggestion?.abort()
    clearTimeout(timer)
    request=human=pending=emailTicket=emailTo=''
    info={};exchange=undefined;expires=0
  }
  const unbind=bus.interrupt(()=>{if(!destroyed&&active()){stop();view.clear();report('cancelled')}})
  function expire(){
    stop()
    view.render(undefined,undefined,tr('验证已过期，请重新验证'),()=>void init(action))
    return report('expired',{message:tr('验证已过期，请重新验证')})
  }
  const check=()=>{
    if(!active())throw new Failure('cancelled')
    if(expires&&Date.now()>=expires)throw new Failure('verification_expired')
  }
  async function run(task:ActionFn,spent=false){
    if(destroyed||!view.live())return {status:'cancelled'}
    if(busy)return {status:'busy'}
    busy=true
    try{
      return await task()
    }catch(error){
      if(!active())return {status:'cancelled'}
      const failure=resultError(error)
      if(failure.reason==='verification_expired')return expire()
      if(failure.reason==='access_denied'){stop();view.clear();return report('access_denied',failure)}
      if(!finishing&&!stopReasons.includes(failure.reason)){
        if(status==='second'||status==='mail_check')return report(status,failure)
        if(status==='email_sent'&&failure.reason==='email_code_incorrect')return report(status,failure)
        if(spent&&exchange&&!emailTicket){
          try{return await verify(undefined,undefined,false,failure)}catch{/* Retry requires a fresh user action. */}
        }
      }
      stop()
      view.render(undefined,undefined,failure.message,()=>void init(action))
      return report('failed',failure)
    }finally{busy=false}
  }
  async function send(step:string,fields:Data={}){
    check()
    if(!exchange)throw new Failure('invalid_request')
    const response=await exchange(step,fields)
    check()
    return response
  }
  async function handle(data:Data):Promise<Data>{
    check()
    switch(data.status){
      case 'login':
        info={hint:typeof data.hint==='string'?data.hint:null,mail:data.mail===true,contract:data.contract}
        return verify()
      case 'signed_in':
        return redeem(await send('continue',{resume:key(data.resume)}))
      case 'complete':return redeem(data)
      case 'second':case 'mail_check':
        pending=key(data.ticket)
        return report(data.status)
      case 'official_required':case 'access_denied':
        stop()
        view.clear()
        return report(data.status)
      default:throw new Failure('invalid_response')
    }
  }
  async function redeem(data:Data){
    if(data.status==='official_required'||data.status==='access_denied')return handle(data)
    if(data.status!=='complete')throw new Failure('invalid_response')
    const receipt=key(data.receipt)
    check()
    finishing=true
    clearTimeout(timer)
    const reply=await call(options.complete,{request,receipt},controller.signal,true)
    if(!active())return {status:'cancelled'}
    if(reply.status!==undefined&&reply.status!=='complete')throw new Failure(reply.status==='access_denied'?'access_denied':'failed')
    stop()
    view.clear()
    bus.publish('signed_in')
    return report('complete')
  }

  async function verify(ticket?:string,answer?:unknown,alternative=false,previous?:Data){
    suggestion?.abort()
    const conditional=!debug&&action==='login'&&!!passkeys()&&typeof PublicKeyCredential.isConditionalMediationAvailable==='function'
    human=''
    report('checking')
    view.render()
    const response=await (ticket?send('solve',{action,ticket,answer,alternative}):send('verify',{action,conditional}))
    const proof=key(response.ticket)
    const stage=response.stage
    if(stage!=='passed'&&stage!=='click'&&stage!=='challenge')throw new Failure('invalid_response')
    info.emailRequired=response.email_required===true
    view.render({...response,stage},(value,a)=>{if(status==='verify')void run(()=>verify(proof,value,a))})
    if(stage!=='passed')return report('verify',previous)
    human=proof
    if(conditional&&response.passkey)void suggest(response.passkey)
    return report('ready',previous)
  }
  function init(mode:Action='login',interactive=false){
    if(signingOut()||bus.getSnapshot().paused&&!interactive)return Promise.resolve({status:'skipped'})
    return run(async()=>{
      if(mode!=='login'&&mode!=='register')throw new Failure('invalid_mode')
      stop();controller=new AbortController();finishing=false
      action=mode
      report('checking')
      check()
      view.render()
      const started=Date.now()
      const descriptor=await call(options.start,{action:'login',ui:'custom',screen_hint:mode==='login'?'login':'signup'},controller.signal)
      check()
      if(descriptor.origin!==location.origin||descriptor.ui!=='custom'||descriptor.action!=='login'||descriptor.debug!==debug)
        throw new Failure('invalid_request')
      request=key(descriptor.request)
      expires=started+300000
      timer=setTimeout(()=>{if(!destroyed&&status!=='complete')expire()},Math.max(0,expires-Date.now()))
      check()
      if(debug){
        view.render({stage:'click'},()=>void confirmLocal())
        return report('local_confirmation')
      }
      exchange=formal(request,controller.signal)
      return handle(await send('begin'))
    })
  }
  function confirmLocal(){
    if(!debug||status!=='local_confirmation')return Promise.resolve({status:'skipped'})
    return run(async()=>{
      check()
      const channel=connectLocal(request,controller.signal,()=>{
        if(!active())return
        stop()
        view.render(undefined,undefined,undefined,()=>void init(action))
        report('cancelled')
      })
      exchange=channel.exchange
      return handle(await send('begin'))
    })
  }
  function takeProof(){
    check()
    if(status!=='ready'||!human)throw new Failure('human_required','请重新完成安全验证')
    suggestion?.abort()
    const ticket=human
    human=''
    return ticket
  }
  async function login({login,password,remember}:Data){
    if(status!=='ready'||action!=='login')return {status:busy?'busy':status}
    return run(async()=>handle(await send('login',{login,password,remember:remember===true,human_ticket:takeProof()})),true)
  }
  async function sendEmail(email:string){
    if(status!=='ready'||action!=='register')return {status:busy?'busy':status}
    return run(async()=>{
      const response=await send('register_email',{email,human_ticket:takeProof()})
      emailTicket=key(response.ticket);emailTo=email
      return report('email_sent')
    },true)
  }
  async function register(fields:Data){
    if(!['ready','email_sent'].includes(status)||action!=='register')return {status:busy?'busy':status}
    const {username,nickname,password,confirm,accepted,remember,email='',email_code}=fields
    if((email||info.emailRequired||emailTicket)&&(!emailTicket||!email||email!==emailTo))
      return report(status,{reason:'email_required'})
    return run(async()=>handle(await send('register',{username,nickname,password,confirm,email,accepted:accepted===true,
      remember:remember===true,...(emailTicket?{email_ticket:emailTicket,email_code}:{human_ticket:takeProof()})})),true)
  }
  function code(input:string){
    if(!pending||(status!=='second'&&status!=='mail_check'))return Promise.resolve({status:'skipped'})
    return run(async()=>handle(await send(status,{ticket:pending,...(status==='second'?{otp:input}:{code:input})})))
  }

  async function credential(raw:unknown,signal:AbortSignal,silent=false){
    const options=raw as {publicKey:PublicKeyCredentialRequestOptionsJSON}
    if(options?.publicKey?.rpId!=='id.dn7.cn')throw new Failure('invalid_response')
    const publicKey=PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)
    const value=await navigator.credentials.get({signal,publicKey,...(silent?{mediation:'conditional' as const}:{})})
    if(!signal.aborted&&value instanceof PublicKeyCredential)return value.toJSON()
    throw new Failure('passkey_failed','通行密钥验证未完成。请重试或使用密码登录。')
  }
  async function suggest(raw:unknown){
    const c=new AbortController()
    suggestion=c
    try{
      if(!await PublicKeyCredential.isConditionalMediationAvailable()||c.signal.aborted)return
      const response=await credential(raw,c.signal,true)
      if(!active()||c.signal.aborted||busy||status!=='ready')return
      await run(async()=>handle(await send('passkey_finish',{credential:response,remember:options.remember?.()===true,human_ticket:takeProof()})),true)
    }catch{/* An unsupported platform or cancelled suggestion never blocks password sign-in. */}
  }
  function passkey(remember=options.remember?.()===true){
    if(status!=='ready'||action!=='login')return Promise.resolve({status:'skipped'})
    if(debug||!passkeys())return official()
    return run(async()=>{
      const start=await send('passkey_start',{remember:remember===true,human_ticket:takeProof()})
      let signed
      try{signed=await credential(start.options,controller.signal)}
      catch(error){
        if(!active())return {status:'cancelled'}
        if(error instanceof DOMException&&['SecurityError','NotSupportedError'].includes(error.name))return goOfficial()
        throw new Failure('passkey_failed','通行密钥验证未完成。请重试或使用密码登录。')
      }
      return handle(await send('passkey_finish',{ticket:key(start.ticket),credential:signed}))
    },true)
  }
  async function goOfficial(){
    stop()
    view.clear()
    if(!options.fallback)return report('official_required')
    try{
      await options.fallback({action:'login',screen_hint:action==='login'?'login':'signup'})
      return report('fallback')
    }catch(error){return report('failed',resultError(error))}
  }
  function official(){return run(goOfficial)}
  function destroy(){destroyed=true;sync.destroy();unbind();stop();view.destroy()}
  return Object.freeze({init,
    logout:(args:Confirm={})=>destroyed?Promise.resolve({status:'cancelled'}):logout({...options,...args}),
    retryLogout:()=>destroyed?Promise.resolve({status:'cancelled'}):logout(options,true),
    syncSession:sync.read,subscribe:bus.subscribe,getSnapshot:bus.getSnapshot,confirmLocal,login,register,sendEmail,passkey,code,official,destroy,
    links:Object.freeze({terms:issuer+'/terms',privacy:issuer+'/privacy',forgot:issuer+'/forgot',appeal:issuer+'/appeal',security:issuer+'/account/security'})})
}
