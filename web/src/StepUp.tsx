import {useEffect,useRef,useState,type FormEvent} from 'react'
import {ChevronRight,Fingerprint,KeyRound,LockKeyhole} from 'lucide-react'
import {api,formObject,RequestError,useAction,useDN7} from './api'
import {tr,UserFeedback} from './locale.ts'
import {deviceCredential,requirePasskey} from './passkeys'
import {Dialog,Field,Notice,OTP,Submit,UsernameHint} from './ui'
import './step-up.css'

type Action='username'|'email'|'totp'|'totp_remove'|'password'|'passkey_add'|'passkey_remove'|'passkey_enable'|'codes'|'delete'|'compromised'
type Method='passkey'|'password'|'password_otp'|'otp'
type Proof={verification?:string}
type Challenge={
  request:{action:Action;target?:string}
  methods:Method[]
  signal:AbortSignal
  done:(result:Proof|null)=>void
}

function supported(method:Method){
  if(method!=='passkey')return method==='otp'||method==='password'||method==='password_otp'
  try{requirePasskey('get');return true}catch{return false}
}

export function useStepUp(){
  const [challenge,setChallenge]=useState<Challenge>()
  const active=useRef<AbortController|null>(null)
  useEffect(()=>()=>active.current?.abort(),[])

  async function verify(action:Action,target?:string):Promise<Proof|null>{
    if(active.current)return null
    const controller=new AbortController()
    active.current=controller
    const {signal}=controller
    const request={action,target}
    try{
      const start=await api<{required:boolean;methods:Method[]}>('account/verify/start',request,signal)
      if(signal.aborted)return null
      if(start.required===false)return {}
      const methods=start.methods.filter(supported)
      if(!methods.length)throw new UserFeedback(tr('验证方式无效'))
      return await new Promise<Proof|null>(done=>{
        signal.addEventListener('abort',()=>done(null),{once:true})
        setChallenge({request,methods,signal,done})
      })
    }finally{
      if(!signal.aborted)setChallenge(undefined)
      controller.abort()
      active.current=null
    }
  }
  return {verify,verification:challenge&&<StepUp {...challenge}/>}
}

async function passkey(request:Challenge['request'],signal:AbortSignal){
  const {ticket,options}=await api('account/verify/passkey',request,signal)
  const credential=await deviceCredential('get',options,signal).catch(()=>{
    throw new UserFeedback(tr('通行密钥验证未完成，请重试或使用其他方式。'))
  })
  return {ticket,credential}
}

function StepUp({request,methods,signal,done}:Challenge){
  const [method,select]=useState<Method|undefined>(methods[0])
  const [passwordError,setPasswordError]=useState(false)
  const {session}=useDN7()
  const task=useAction()
  const labels={passkey:tr('使用通行密钥验证'),password:tr('当前密码'),password_otp:tr('密码和动态验证码'),otp:tr('动态验证码')}
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(!method)return
    const {password,otp}=formObject(e.currentTarget)
    void task.run(async()=>{
      setPasswordError(false)
      const fields=method==='passkey'?await passkey(request,signal):
        method==='password'?{password}:method==='otp'?{otp}:{password,otp}
      if(signal.aborted)return
      const {verification}=await api('account/verify/finish',{...request,method,...fields},signal).catch(error=>{
        if(error instanceof RequestError&&error.reason==='current_password_incorrect')setPasswordError(true)
        throw error
      })
      if(typeof verification!=='string'||!verification)throw new UserFeedback(tr('请重新验证身份'))
      if(!signal.aborted)done({verification})
    })
  }
  return <Dialog title={tr('确认是你本人')} close={()=>done(null)}>
    {method?<form className="stack step-up" onSubmit={submit}>
      {(method==='password'||method==='password_otp')&&
        <><UsernameHint username={session.user?.username} id="step-up-username"/>
        <Field id="step-up-password" label={tr('当前密码')} type="password" name="password" icon={<KeyRound/>} autoComplete="current-password"
          aria-invalid={passwordError||undefined} required/></>}
      {passwordError&&<Notice>{task.error}</Notice>}
      {(method==='otp'||method==='password_otp')&&<OTP id="step-up-otp"/>}
      {!passwordError&&<Notice>{task.error}</Notice>}
      <Submit busy={task.busy}>{method==='passkey'?<><Fingerprint/>{labels.passkey}</>:tr('验证并继续')}</Submit>
      {methods.length>1&&<button className="text-btn" type="button" disabled={task.busy}
        onClick={()=>{task.clear();setPasswordError(false);select(undefined)}}>{tr('使用其他方式')}</button>}
    </form>:<div className="step-up step-up-methods">
      {methods.map(option=>{
        const Icon=option==='passkey'?Fingerprint:option==='otp'?LockKeyhole:KeyRound
        return <button key={option} type="button" className="secondary" onClick={()=>select(option)}>
          <Icon/><span className="grow">{labels[option]}</span><ChevronRight/>
        </button>
      })}
    </div>}
  </Dialog>
}
