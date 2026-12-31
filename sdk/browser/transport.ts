import {upgradeError} from './messages.ts'
import {wire} from './protocol.ts'
import {environment,translate} from './text.ts'

export const issuer='https://id.dn7.cn'
export const opaque=(value:unknown):value is string=>typeof value==='string'&&/^[\w-]{43}$/.test(value)
export type Data=Record<string,unknown>
export type Endpoint=string|((data:Data)=>unknown)
export class Failure extends Error{
  reason:string
  constructor(reason:string,message?:string){
    super(message??'本次操作未完成，请稍后重试')
    this.reason=reason
  }
}
export function resultError(error:unknown){
  if(error instanceof Failure&&error.reason==='sdk_required')return upgradeError()
  const tr=translate()
  if(!(error instanceof Failure))return {reason:'failed',message:tr('本次操作未完成，请稍后重试')}
  const reason=error.reason
  return {reason,message:tr(reason==='invalid_credentials'?'登录信息不正确，请核对账号和密码。':error.message)}
}
export function decode(raw:unknown):Data{
  if(!raw||typeof raw!=='object'||Array.isArray(raw))throw new Failure('invalid_response')
  const data=raw as Data
  if(typeof data.error==='string'){
    const reason=typeof data.reason==='string'?data.reason:data.error
    throw new Failure(reason,typeof data.message==='string'?data.message:undefined)
  }
  return data
}
export async function send(url:string,body:Data,signal:AbortSignal,direct=false){
  const to=new URL(url,location.href)
  if(to.protocol!=='https:'||to.origin!==(direct?issuer:location.origin)||to.username||to.password||to.hash)throw new Failure('invalid_endpoint')
  const controller=new AbortController()
  const stop=()=>controller.abort()
  const timer=setTimeout(stop,25000)
  signal.addEventListener('abort',stop,{once:true})
  try{
    signal.throwIfAborted()
    const response=await fetch(to.href,{method:'POST',credentials:direct?'include':'same-origin',
      redirect:'error',cache:'no-store',referrerPolicy:'strict-origin',headers:{'Content-Type':'application/json'},
      body:JSON.stringify(direct?{...body,...wire}:body),signal:controller.signal})
    const parsed=decode(response.status===204?{}:await response.json())
    if(!response.ok)throw new Failure('failed')
    return parsed
  }catch(error){
    if(error instanceof Failure)throw error
    throw new Failure('network','无法连接到身份服务，请检查网络后重试')
  }finally{
    clearTimeout(timer)
    signal.removeEventListener('abort',stop)
  }
}
export async function call(to:Endpoint,data:Data,signal:AbortSignal,finish=false){
  if(typeof to==='string')return send(to,data,signal)
  const result=await to(data)
  return finish&&result===undefined?{}:decode(result)
}
export const formal=(key:string,signal:AbortSignal)=>(step:string,data:Data={})=>
  send(issuer+'/api/v1/auth/direct',{...data,...environment(),step,request:key},signal,true)

// Only registered loopback and private addresses. The ID server independently
// matches the exact callback and checks the lifetime of the debug registration.
export function site(){
  const name=location.hostname
  if(window.top!==window||location.protocol!=='https:'||name==='id.dn7.cn')throw new Failure('invalid_origin')
  if(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*dn7\.cn$/.test(name))return 'formal'
  if(name==='localhost'||name==='[::1]'||/^\[f[cd][a-f0-9]{2}:/.test(name)||
     /^(?:(?:10|127)\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}$/.test(name))return 'debug'
  throw new Failure('invalid_origin')
}

export function connectLocal(request:string,signal:AbortSignal,onClose:()=>void){
  // Call synchronously from the user's click. Never open a window on page load.
  const popup=window.open(issuer+'/login/local#'+request,'_blank','popup,width=520,height=680')
  if(!popup)throw new Failure('popup_blocked')
  let port:MessagePort|undefined,seq=0,closed=false
  type Pending={id:number;resolve:(v:Data)=>void;reject:(e:unknown)=>void}
  let pending:Pending|undefined
  let timeout:ReturnType<typeof setTimeout>|undefined
  const close=()=>{
    if(closed)return
    closed=true
    window.removeEventListener('message',handshake)
    signal.removeEventListener('abort',close)
    clearInterval(watch);clearTimeout(timeout)
    pending?.reject(new Failure('cancelled'))
    pending=undefined
    port?.close()
    if(!popup.closed)popup.close()
  }
  const watch=setInterval(()=>{if(popup.closed){close();onClose()}},550)
  function handshake(event:MessageEvent){
    if(port||closed||event.source!==popup||event.origin!==issuer||event.data?.type!=='dn7:local'||
      event.data.request!==request||event.ports.length!==1)return
    port=event.ports[0]
    window.removeEventListener('message',handshake)
    port.onmessage=({data})=>{
      if(!pending||closed||data?.id!==pending.id)return
      const callback=pending
      clearTimeout(timeout);pending=undefined
      try{callback.resolve(decode(data.reply))}catch(error){callback.reject(error)}
    }
    port.postMessage({type:'connected',...wire})
  }
  signal.addEventListener('abort',close,{once:true})
  const exchange=(step:string,data:Data={})=>new Promise<Data>((resolve,reject)=>{
    if(closed||pending||(!port&&step!=='begin'))return reject(new Failure('cancelled'))
    const id=seq++
    pending={id,resolve,reject}
    timeout=setTimeout(()=>{close();onClose()},step==='begin'?300000:27000)
    if(id!==0)port!.postMessage({id,step,data})
  })
  window.addEventListener('message',handshake)
  return {exchange,close}
}
