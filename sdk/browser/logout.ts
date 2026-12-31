import {logoutText} from './messages.ts'
import {isTag,session} from './state.ts'
import {call,Failure,issuer,opaque,resultError,send,site,type Data,type Endpoint} from './transport.ts'

export type Confirm={logoutTag?:string;confirmed?:true;confirm?:()=>boolean|Promise<boolean>}
export type Logout=Confirm&{
  start:Endpoint;complete:Endpoint;sessionStatus?:Endpoint
  onLocalLogout?:()=>unknown
  onLogoutChange?:(result:Readonly<Data>)=>void
}
const operations=new WeakMap<Window,Promise<Data>>()
export function signingOut(host:Window=window){return operations.has(host)}
export function logout(options:Logout,retry=false):Promise<Data>{
  const host=window
  const pending=operations.get(host)
  if(pending)return pending
  const generation=session(host).generation()
  const captured={...options}
  const task=Promise.resolve().then(()=>perform(captured,retry,generation)).then(outcome=>{
    try{options?.onLogoutChange?.(Object.freeze({...outcome}))}catch{/* No second submission. */}
    return outcome
  }).finally(()=>operations.delete(host))
  operations.set(host,task)
  return task
}
async function perform(options:Logout,retry:boolean,original:number):Promise<Data>{
  const bus=session()
  let mode:'debug'|'formal'
  try{mode=site()}catch{return {status:'access_denied'}}
  if(bus.generation()!==original)return {status:'cancelled'}
  if(mode==='debug'&&typeof options.onLocalLogout!=='function')return {status:'configuration_required'}
  if(mode==='formal'&&(!options.start||!options.complete))return {status:'configuration_required'}
  const tag=retry?bus.pendingTag():options.logoutTag
  if(mode==='formal'&&!retry&&!isTag(tag))return {status:'configuration_required'}
  if(retry){
    if(bus.getSnapshot().status!=='pending')return {status:'skipped'}
    if(mode==='formal'&&!isTag(tag))return {status:'confirmation_required',message:logoutText(0)}
  }else if(options.confirmed!==true){
    if(typeof options.confirm!=='function')return {status:'confirmation_required',message:logoutText(0)}
    try{if(await options.confirm()!==true)return {status:'cancelled'}}catch{return {status:'cancelled'}}
  }
  if(bus.generation()!==original)return {status:'cancelled'}
  const signal=new AbortController().signal
  bus.publish('pending',mode==='formal'?tag:undefined)
  const generation=bus.generation()
  const stale=()=>bus.generation()!==generation
  try{
    // The application clears its local view immediately. Its server must
    // atomically suspend the original session before returning a ticket.
    if((!retry||mode==='debug')&&await options.onLocalLogout?.()===false)throw new Failure('local_failed')
    if(stale())return {status:'cancelled'}
    if(mode==='debug'){
      bus.publish('signed_out')
      return {status:'local_only',message:logoutText(3)}
    }
    const t=await call(options.start,{action:'logout',ui:'custom',retry,logout_tag:tag},signal)
    if(stale())return {status:'cancelled'}
    if(t.status==='session_changed'){
      bus.publish('session_changed')
      return {status:'session_changed',message:logoutText(2)}
    }
    if(t.status==='complete'&&t.reason==='already_ended'){
      bus.publish('signed_out')
      return {status:'complete',reason:'already_ended'}
    }
    if(t.origin!==location.origin||t.ui!=='custom'||t.action!=='logout'||t.debug!==false||!opaque(t.request))throw new Failure('invalid_request')
    const request=t.request
    const reply=await send(issuer+'/api/v1/auth/direct/logout',{request,confirmed:true},signal,true)
    if(stale())return {status:'cancelled'}
    if(reply.status!=='complete'||!opaque(reply.receipt))throw new Failure('invalid_response')
    const result=await call(options.complete,{request,receipt:reply.receipt},signal,true)
    if(stale())return {status:'cancelled'}
    if(result.status!=='complete')throw new Failure('invalid_response')
    if(result.reason==='session_changed'){
      bus.publish('session_changed')
      return {status:'session_changed',message:logoutText(2)}
    }
    if(result.reason!=='signed_out'&&result.reason!=='already_ended')throw new Failure('invalid_response')
    bus.publish('signed_out')
    return {status:'complete',reason:result.reason}
  }catch(error){
    if(stale())return {status:'cancelled'}
    const {reason,message}=resultError(error)
    return {status:'pending',reason,message:reason==='sdk_required'?message:logoutText(1)}
  }
}
