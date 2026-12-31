import {useEffect,useRef,useState,type FormEvent} from 'react'
import {api,formObject,RequestError,useAction,useDN7,type Row,type User} from './api'
import {tr} from './locale.ts'
import {Dialog,Notice,Submit,Verify} from './ui'

type Prompt={signal:AbortSignal;done:(ok:boolean)=>void}

// Only retry a request explicitly declined before any mutation by the server.
// Keep password and OTP in the verification form, never in the operation body.
export function useAdminAction(){
  const task=useAction()
  const user=useDN7().session?.user
  const [prompt,setPrompt]=useState<Prompt>()
  const active=useRef<AbortController|null>(null)
  useEffect(()=>{
    setPrompt(undefined)
    return ()=>active.current?.abort()
  },[user?.id,user?.system_admin])
  async function post(path:string,data:Row):Promise<Row|null>{
    if(active.current)return null
    const controller=new AbortController()
    const {signal}=controller
    active.current=controller
    try{
      try{return await api(path,data,signal)}
      catch(error){
        if(signal.aborted)return null
        if(!user?.system_admin||!(error instanceof RequestError&&error.status===401&&error.code==='admin_verification_required'))throw error
      }
      const verified=await new Promise<boolean>(done=>{
        signal.addEventListener('abort',()=>done(false),{once:true})
        setPrompt({signal,done})
      })
      if(!verified||signal.aborted)return null
      setPrompt(undefined)
      return await api(path,data,signal)
    }finally{
      if(!signal.aborted)setPrompt(undefined)
      controller.abort()
      active.current=null
    }
  }
  return {...task,post,verification:prompt&&user?.system_admin&&<AdminVerification user={user} {...prompt}/>}
}

function AdminVerification({signal,done,user}:Prompt&{user:User}){
  const task=useAction()
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const {password,otp}=formObject(e.currentTarget)
    void task.run(async()=>{
      await api('admin/verify',{password,otp},signal)
      if(!signal.aborted)done(true)
    })
  }
  return <Dialog title={tr('验证管理员身份')} close={()=>{if(!task.busy)done(false)}}>
    <form className="stack" onSubmit={submit}>
      <p>{tr('敏感操作需要验证身份，验证后在当前会话内 5 分钟有效。')}</p>
      <Verify user={user}/>
      <Notice>{task.error}</Notice>
      <Submit busy={task.busy}>{tr('验证并继续')}</Submit>
    </form>
  </Dialog>
}
