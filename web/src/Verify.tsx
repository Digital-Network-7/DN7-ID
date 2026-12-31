import {canSuggestPasskey} from './passkeys'
import {challengeText,tr} from './locale.ts'
import {useCallback,useEffect,useRef,useState} from 'react'
import {CheckCircle2,ChevronRight,RefreshCw,ShieldCheck,ShieldAlert} from 'lucide-react'
import {api,message} from './api'
import {Dialog,Notice,Spinner} from './ui'
import {useInitialWait} from './launch'
import {answerToggle,proofStatus,type Verification,type Purpose} from './protection'

export function useVerification(action?:Purpose){
  const [step,setStep]=useState<Verification>()
  const [busy,setBusy]=useState(false)
  const [error,setError]=useState('')
  const [open,setOpen]=useState(false)
  const version=useRef(0)
  const send=useCallback(async(ticket?:string,answer?:unknown,alternative=false)=>{
    if(!action)return
    const id=++version.current
    const started=Date.now()
    setBusy(true);setError('')
    if(!ticket){setOpen(false);setStep(undefined)}
    try{
      const conditional=action==='login'&&!ticket&&canSuggestPasskey()?true:undefined
      const next=await api<Verification>('auth/verify/'+(ticket?'solve':'start'),{action,ticket,answer,alternative,conditional})
      if(id!==version.current)return
      setStep({...next,expires:started+300000,action})
      setOpen(next.stage==='challenge')
    }catch(e){
      if(id===version.current){setStep(undefined);setOpen(false);setError(message(e))}
    }finally{if(id===version.current)setBusy(false)}
  },[action])
  useEffect(()=>{
    if(action)void send()
    else{setOpen(false);setStep(undefined);setBusy(false);setError('')}
    return ()=>{version.current++}
  },[send,action])
  useEffect(()=>{
    if(!step)return
    const expired=()=>{
      if(Date.now()>=step.expires&&!busy){
        setOpen(false);setStep(undefined);setError(tr('验证已过期，请重新验证'))
      }
    }
    const timer=setTimeout(expired,Math.max(0,step.expires-Date.now())+10)
    document.addEventListener('visibilitychange',expired)
    return ()=>{clearTimeout(timer);document.removeEventListener('visibilitychange',expired)}
  },[step,busy])
  const current=step?.action===action?step:undefined
  useInitialWait(!!action&&!current&&!error)
  const ready=!!action&&!busy&&proofStatus(current,action)
  return {ready,error,busy,open,setOpen,step:current,ticket:ready?current?.ticket:undefined,
    reset:()=>send(),solve:(answer?:unknown,alternative=false)=>send(current?.ticket,answer,alternative)}
}
type Controller=ReturnType<typeof useVerification>

export function HumanCheck({check}:{check:Controller}){
  const {step,busy,error,ready,setOpen,open,solve,reset}=check
  const challenge=step?.stage==='challenge'
  const label=ready?tr('安全验证已通过'):error?tr('重新验证'):busy||!step?tr('正在检查当前环境'):challenge?tr('完成安全验证'):tr('点击进行安全验证')
  return <div className="human-check">
    <div className={'verify-line '+(ready?'passed':error?'failed':'')} role="status">
      {ready?<CheckCircle2/>:error?<ShieldAlert/>:busy||!step?<Spinner/>:<ShieldCheck/>}
      {ready||busy||(!step&&!error)?<strong>{label}</strong>:
        <button type="button" onClick={()=>error?reset():challenge?setOpen(true):solve()}>
          {label}{error?<RefreshCw/>:<ChevronRight/>}
        </button>}
      <span className="verify-mark" lang="en">DN7 Verify</span>
    </div>
    <Notice>{error}</Notice>
    {challenge&&step&&open&&<Dialog title={tr("安全验证")} close={()=>{if(!busy)setOpen(false)}}>
      <VerificationTask key={step.ticket} step={step} busy={busy} submit={solve}/>
    </Dialog>}
  </div>
}

export function VerificationTask({step,busy,submit}:{step:Verification;busy:boolean;submit:(v?:unknown,alternative?:boolean)=>void}){
  const [order,setOrder]=useState<number[]>([])
  const [n,setN]=useState(0)
  const [code,setCode]=useState('')
  const rotate=step.method==='rotate'
  const pick=step.method==='pick'
  const audio=step.method==='audio'
  const invalid=audio?code.length!==4:pick?order.length!==3:n===0
  return <div className="security-puzzle stack">
    {step.retry&&<Notice>{tr("上次未通过，请完成新的验证。")}</Notice>}
    <strong aria-live="polite">{challengeText(step.instruction)}</strong>
    {audio?<>
      <audio controls preload="none" src={step.audio} aria-label={challengeText(step.instruction)}/>
      <label className="field">{tr("依次输入四个数字")}
        <input autoComplete="off" inputMode="numeric" value={code} maxLength={4} onChange={e=>setCode(e.target.value.replace(/[^1-6]/g,''))}
          onKeyDown={e=>{if(e.key==='Enter'){e.preventDefault();if(!busy&&!invalid)submit(code)}}}/>
      </label>
    </>:<>
      <div className={'question-image '+step.method}>
        <img alt="" draggable={false} src={step.image} style={rotate?{transform:'rotate('+n+'deg)'}:undefined}/>
        {pick?<div className="point-grid">{Array.from({length:6},(_,i)=>
          <button key={i} type="button" disabled={busy} aria-label={tr('位置 ')+(i+1)} aria-pressed={order.includes(i)}
            onClick={()=>setOrder(old=>answerToggle(old,i))}>
            {order.includes(i)&&<b>{order.indexOf(i)+1}</b>}
          </button>)}</div>:!rotate&&<i style={{left:(86*n/100)+'%'}}/>}
      </div>
      {pick?<div className="between">
          <small>{tr("已选")} {order.length} {tr("/ 3，点击已选位置可撤销")}</small>
          <button className="text-btn" type="button" onClick={()=>setOrder([])}>{tr("重选")}</button>
        </div>:<input type="range" className="desk-range" aria-label={rotate?tr('旋转图案'):tr('移动滑块')} min={0}
          max={rotate?350:100} step={rotate?10:1} value={n} onChange={e=>setN(e.target.valueAsNumber)}/>}
    </>}
    <div className="between">
      <button className="text-btn" type="button" disabled={busy} onClick={()=>submit(undefined,true)}>{audio?tr('改用图形题'):tr('改用听音题')}</button>
      <button type="button" className="primary" disabled={busy||invalid}
        onClick={()=>submit(audio?code:pick?order:n)}>{busy&&<Spinner/>}{tr("确认验证")}</button>
    </div>
  </div>
}
