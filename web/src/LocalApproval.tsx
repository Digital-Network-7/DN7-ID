import {compatible} from '../../sdk/browser/protocol.ts'
import {useEffect,useRef,useState} from 'react'
import {api,message,RequestError,type Row,type Session} from './api'
import {tr} from './locale.ts'
import {Brand,Loading,Notice,RegistrationMark,formatDN7Id} from './ui'

const actions=new Set(['verify','solve','login','register','register_email','second','mail_check','continue'])
const requestId=/^[\w-]{43}$/

export async function relay(command:Row,request:string,permit:string,submit:(v:Row)=>Promise<Row>){
  if(!Number.isSafeInteger(command?.id)||command.id<1||!actions.has(command.step)||!command.data||typeof command.data!=='object')return
  const {id,step,data}=command
  try{
    const reply=await submit({...data,step,request,permit})
    return {id,reply}
  }catch(error){
    const reply:Row=error instanceof RequestError?{error:error.code,reason:error.reason,message:error.message}:{error:'failed'}
    return {id,reply}
  }
}

type Details={name:string;callback:string;origin:string;ticket:string;signed_in:boolean;account?:string}
export default function LocalApproval(){
  const [target,setTarget]=useState<Details>()
  const [active,setActive]=useState(false)
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const confirm=useRef<()=>Promise<void>>(undefined)
  useEffect(()=>{
    const opener=window.opener as Window|null
    const request=location.hash.slice(1)
    if(!opener||window.top!==window||location.origin!=='https://id.dn7.cn'||!requestId.test(request)||location.search){
      setError(tr('本次验证已过期，请重新开始'));return
    }
    history.replaceState(null,'','/login/local')
    const controller=new AbortController()
    const {signal}=controller
    const channel=new MessageChannel()
    const port=channel.port1
    let permit='',linked=false,pending=false,index=0
    const submit=(body:Row)=>api('auth/direct/local',body,signal)
    function close(){
      controller.abort();clearTimeout(timeout);clearInterval(watch);permit=''
      port.close();confirm.current=undefined
    }
    const timeout=setTimeout(()=>{close();setError(tr('本次验证已过期，请重新开始'))},300000)
    const watch=setInterval(()=>{if(opener.closed){close();window.close()}},1000)
    async function review(parent:Window){
      const info=await api<Details>('auth/direct/local',{request,step:'review'},signal)
      if(!requestId.test(info.ticket)||new URL(info.callback).origin!==info.origin)throw Error()
      if(info.signed_in){
        const me=(await api<Session>('session',undefined,signal)).user
        if(!me)throw Error()
        info.account=me.username+' · '+formatDN7Id(me.id)
      }
      if(signal.aborted)return
      // Send only to the registered local origin. Its fresh channel must
      // respond before the user can approve an account or a credential form.
      port.onmessage=async event=>{
        if(signal.aborted)return
        if(!linked){
          if(event.data?.type==='connected'&&compatible(event.data)){
            linked=true
            setTarget(info)
          }
          return
        }
        if(!permit||pending||event.data?.id!==index+1)return
        pending=true
        try{
          const response=await relay(event.data,request,permit,submit)
          if(!response||signal.aborted)return
          index++
          port.postMessage(response)
          if(['complete','access_denied','official_required'].includes(response.reply.status))permit=''
        }finally{pending=false}
      }
      parent.postMessage({type:'dn7:local',request},info.origin,[channel.port2])
      confirm.current=async()=>{
        if(!linked||pending||permit||signal.aborted)return
        pending=true;setBusy(true)
        try{
          const reply=await submit({step:'approve',request,ticket:info.ticket})
          if(signal.aborted)return
          if(reply.status==='login'){
            if(!requestId.test(reply.permit))throw Error()
            permit=reply.permit
            setActive(true)
            port.postMessage({id:0,reply:{status:'login',hint:reply.hint,contract:reply.contract,mail:reply.mail}})
            parent.focus()
          }else{
            port.postMessage({id:0,reply:{status:reply.status,receipt:reply.receipt}})
          }
        }catch(error){if(!signal.aborted){setError(message(error));close()}}
        finally{pending=false}
      }
    }
    void review(opener).catch(e=>{if(!signal.aborted){setError(message(e));close()}})
    window.addEventListener('pagehide',close,{once:true})
    return ()=>{window.removeEventListener('pagehide',close);close()}
  },[])
  return <div className="auth-shell">
    <header className="auth-head"><Brand/></header>
    <main className="card stack local-confirm">
      <div><strong className="debug-warning">{tr('本地调试')}</strong></div>
      {error?<Notice>{error}</Notice>:!target?<Loading/>:<>
        <h1>{target.name}</h1>
        {target.account&&<strong>{target.account}</strong>}
        <section className="debug-target">
          <strong>{tr('登录回调地址')}</strong><bdi dir="ltr">{target.callback}</bdi>
          <p>{tr('本地调试仅使用基础账号信息。退出调试应用不会退出 DN7 ID 或其他应用。')}</p>
        </section>
        {active?<p role="status">{tr('请返回本地应用完成登录。登录完成前请保留此窗口。')}</p>:<>
          {!target.signed_in&&<p>{tr('自定义登录页面可以读取你输入的密码和验证码。请确认应用和回调地址可信。')}</p>}
          <button type="button" className="primary" disabled={busy} onClick={e=>{if(e.isTrusted)void confirm.current?.()}}>{tr('确认登录')}</button>
        </>}
      </>}
      <button type="button" className="ghost" onClick={()=>window.close()}>{tr('取消登录')}</button>
    </main>
    <footer><RegistrationMark/></footer>
  </div>
}
