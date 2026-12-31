import {interpolate,UserFeedback,chinaMonth,labels as uiLabels,tr} from './locale.ts'
import {Select} from './Select'
import {useEffect,useState,type FormEvent} from 'react'
import {ArrowLeft,ArrowRight,Check,Mail,ShieldAlert} from 'lucide-react'
import {api,date,formObject,RequestError,useAction,useDN7,type User} from './api'
import {Clip,Confirm,Field,Notice,OTP,Submit,Verify} from './ui'
import {HumanCheck,useVerification} from './Verify'

const steps=uiLabels(['验证联系邮箱','核对账号资料','选择使用过的应用','填写申诉说明'])
const note='请描述无法登录的原因和需要核实的情况。请勿在说明中填写密码、验证码、恢复码或证件号码。'
function Description({supplement=false}:{supplement?:boolean}){
  return <label className="field">{supplement?tr('补充说明'):tr('申诉说明')}
    <textarea name={supplement?'supplement':'reason'} required minLength={10} maxLength={1200} rows={5} placeholder={tr(note)}/>
    <small>{tr("10 至 1200 字，管理员会看到这段说明。")}</small>
  </label>
}
function Ownership({user,supplement=false}:{user?:User|null;supplement?:boolean}){
  const [method,setMethod]=useState('')
  return <div className="proof-choice stack">
    <label className="field">{tr("账号归属验证")}
      <Select value={method} onChange={e=>setMethod(e.target.value)}>
        <option value="">{supplement?tr('仅补充说明（已核验且无异议时）'):tr('暂时无法验证')}</option>
        <option value="code">{tr("使用一枚恢复码")}</option>
        <option value="otp">{tr("使用原验证器")}</option>
        {supplement&&user&&<option value="device">{tr("使用此账号的原登录设备")}</option>}
      </Select>
    </label>
    {method==='otp'&&<OTP/>}
    {method==='code'&&<Field label={tr("一次性恢复码")} name="recovery_code" type="password" required autoComplete="off" maxLength={72} hint={tr("验证成功后会立即消耗这枚恢复码。")}/>}
    {method==='device'&&user&&<><input type="hidden" name="device" value="yes"/><Verify user={user}/></>}
    {!method&&<small>{tr("使用原验证器或恢复码可帮助确认归属。仅有申诉说明无法恢复账号。")}</small>}
  </div>
}
export function Evidence(){
  const [count,setCount]=useState(1)
  return <>
    <small>{tr("只填写记得的资料。历史密码仅用于本次核对，管理员无法查看。")}</small>
    {Array.from({length:count},(_,i)=><Field key={i} label={tr('历史密码 ')+(i+1)} type="password" name={'retired'+i}
      placeholder={tr("选填，请勿输入当前密码")} autoComplete="off" maxLength={128}/>)}
    {count<3&&<button type="button" className="text-btn align-start" onClick={()=>setCount(n=>n+1)}>{tr("＋ 添加历史密码")}</button>}
    <Field label={tr("注册年月（北京时间）")} name="month" type="month" max={chinaMonth(new Date())} placeholder={tr("例如 2024-03")}/>
    <Field label={tr("曾绑定的邮箱")} type="email" name="prior_email" id="appeal-prior-email" autoComplete="off" maxLength={254}/>
    <Field label={tr("曾用用户名")} name="names" id="appeal-prior-usernames" autoComplete="off" maxLength={64} placeholder={tr("最多 3 个，用空格或逗号分隔")}/>
    <Ownership/>
  </>
}
type Choices={id:string;name:string}[]
export function ApplicationQuestion({apps,selected,change}:{apps:Choices;selected:string[];change:(v:string[])=>void}){
  return <fieldset className="app-choices">
    <legend>{tr("请选择你实际使用过的应用，可多选")}</legend>
    {apps.map(app=><label key={app.id} className="check">
      <input type="checkbox" checked={selected.includes(app.id)}
        onChange={e=>change(e.target.checked?[...selected.filter(id=>id!=='none'&&id!=='unknown'),app.id]:selected.filter(id=>id!==app.id))}/>
      <span>{app.name}</span>
    </label>)}
    {['none','unknown'].map(value=><label key={value} className="check">
      <input type="checkbox" checked={selected.includes(value)} onChange={e=>change(e.target.checked?[value]:[])}/>
      {value==='none'?tr('都没有用过'):tr('不记得了')}
    </label>)}
  </fieldset>
}
function Return(){return <div className="auth-links"><a href="/"><ArrowLeft size={14}/>{tr("返回登录")}</a></div>}
function NewAppeal(){
  const {session,toast}=useDN7()
  const [verified,setVerified]=useState<string>()
  const [step,setStep]=useState(0)
  const [ticket,setTicket]=useState('')
  const [apps,setApps]=useState<Choices>([])
  const [selected,setSelected]=useState<string[]>([])
  const [receipt,setReceipt]=useState('')
  const task=useAction()
  const check=useVerification(step===0&&!verified&&session.mail?'appeal':undefined)
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const form=e.currentTarget
    const v=formObject(form)
    void task.run(async()=>{
      switch(step){
        case 0:{
          if(!verified){
            if(!check.ready||!session.mail)return
            try{
              const r=await api('auth/appeal/start',{login:v.login,contact:v.contact,human_ticket:check.ticket})
              setVerified(r.email_ticket)
              toast(tr('验证码已加入发送队列'),'info')
            }catch(e){void check.reset();throw e}
          }else{
            const r=await api('auth/appeal/confirm',{email_ticket:verified,email_code:v.email_code}).catch(e=>{
              if(e instanceof RequestError&&['email_expired','email_limit'].includes(e.reason||''))setVerified(undefined)
              throw e
            })
            setTicket(r.ticket);setStep(1)
          }
          break
        }
        case 1:{
          const names=v.names.split(/[\s,，]+/).filter(Boolean)
          if(names.length>3)throw new UserFeedback(tr('曾用用户名最多填写 3 个'))
          const passwords=[v.retired0,v.retired1,v.retired2].filter(Boolean)
          const r=await api('auth/appeal/evidence',{ticket,passwords,names,month:v.month,prior_email:v.prior_email,otp:v.otp,recovery_code:v.recovery_code})
          form.reset()
          setTicket(r.ticket);setApps(r.apps);setStep(r.apps.length?2:3)
          break
        }
        case 2:if(selected.length)setStep(3);break
        case 3:{
          const r=await api('auth/appeal',{ticket,apps:selected.filter(id=>id!=='none'&&id!=='unknown'),none:selected.includes('none'),reason:v.reason})
          setTicket('');setReceipt(r.id)
          break
        }
      }
    })
  }
  if(receipt)return <div className="stack">
    <div className="checkmark"><Check/></div><h1>{tr("申诉已提交")}</h1>
    <p>{tr("请留意联系邮箱，后续补充核验和处理结果会通过邮件通知。请保存受理编号。")}</p>
    <div className="case-number"><code>{receipt}</code><Clip text={receipt} subject={tr("受理编号")}/></div>
    <Return/>
  </div>
  const titles=[verified?tr('验证联系邮箱'):tr('发送验证码'),tr('下一步'),tr('下一步'),tr('提交申诉')]
  const blocked=step===0&&(!session.mail||!verified&&!check.ready)||step===2&&!selected.length
  return <div className="auth-inner">
    <div className="intro">
      <div className="appeal-progress" aria-label={interpolate('第 {step} 步，共四步',{step:step+1})}>{steps.map((name,i)=><i key={name} data-active={i<=step}/>)}</div>
      <small>{tr("账号申诉 ·")} {step+1} / 4</small>
      <h1>{steps[step]}</h1>
      {step===0&&<p>{tr("联系邮箱用于接收核验和处理结果，可以与原邮箱不同。")}</p>}
    </div>
    <form key={step} className="stack" onSubmit={submit} autoComplete="off">
      {step===0&&<>
        <Field name="login" id="appeal-login" autoComplete="off" required label={tr("用户名或数字 ID")} maxLength={20} readOnly={!!verified}/>
        <Field name="contact" id="appeal-contact" autoComplete="email" label={tr("可联系的邮箱")} icon={<Mail/>} type="email" required maxLength={254} readOnly={!!verified}/>
        {!session.mail?<Notice>{tr("邮件服务尚未配置，暂不能核验联系邮箱，请联系系统管理员。")}</Notice>:
          verified?<><OTP name="email_code" label={tr("邮箱验证码")}/>
            <div className="between"><small>{tr("5 分钟内有效")}</small><button type="button" className="text-btn" disabled={task.busy}
              onClick={()=>{task.clear();setVerified(undefined)}}>{tr("修改信息或重发")}</button></div></>:<HumanCheck check={check}/>}
      </>}
      {step===1&&<Evidence/>}
      {step===2&&<ApplicationQuestion apps={apps} selected={selected} change={setSelected}/>}
      {step===3&&<Description/>}
      <Notice>{task.error}</Notice>
      <Submit busy={task.busy} disabled={blocked}>{titles[step]}<ArrowRight/></Submit>
      {step===3&&apps.length>0&&<button className="text-btn" type="button" disabled={task.busy} onClick={()=>{task.clear();setStep(2)}}>{tr("重新选择应用")}</button>}
      {task.error&&step>0&&<a href="/appeal">{tr("重新开始申诉")}</a>}
    </form><Return/>
  </div>
}
function Followup({mode,ticket}:{mode:string;ticket:string}){
  const {session,refresh}=useDN7()
  const task=useAction()
  const [done,setDone]=useState('')
  const objection=mode==='object'
  const extra=mode==='supplement'
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const v=formObject(e.currentTarget)
    void task.run(async()=>{
      if(objection){
        await api('auth/appeal/object',{ticket,confirm:true})
        setDone(tr('已暂停恢复并提交人工复核。请检查登录设备。'))
        await refresh()
      }else if(extra){
        const data={...v,ticket,device:!!v.device}
        await api('auth/appeal/supplement',data)
        setDone(tr('补充资料已提交，请留意联系邮箱。'))
      }else{
        await api('auth/appeal/resend',{id:ticket,contact:v.contact})
        setDone(tr('如果仍在可重发期限内，原链接已过期且邮箱匹配，我们会向该邮箱重新发送恢复链接。'))
      }
    })
  }
  return <div className="stack">
    <h1>{objection?tr('对申诉提出异议'):extra?tr('补充核验'):tr('重新获取恢复链接')}</h1>
    {done?<Notice good>{done}</Notice>:<form className="stack" onSubmit={submit}>
      {objection?<><p>{tr("如果这份申诉由本人提交，请直接关闭页面。提出异议会立即暂停账号恢复。")}</p>
        <label className="check"><input required type="checkbox"/>{tr("确认这份申诉非本人发起")}</label></>:
        extra?<><p>{tr("若原申请未核实归属或有人提出异议，请完成一次新的归属验证。")}</p><Ownership user={session.user} supplement/><Description supplement/></>:
        <Field label={tr("申诉时验证的联系邮箱")} name="contact" id="appeal-contact" autoComplete="email" required type="email" maxLength={254}/>}
      <Notice>{task.error}</Notice><Submit busy={task.busy}>{objection?tr('暂停恢复并复核'):extra?tr('提交补充资料'):tr('重新发送')}</Submit>
    </form>}
    <Return/>
  </div>
}
export function Appeal(){
  const [params]=useState(()=>new URLSearchParams(typeof location==='undefined'?'':location.hash.slice(1)))
  useEffect(()=>{if(location.hash)history.replaceState(null,'',location.pathname)},[])
  const mode=['object','supplement','resend'].find(key=>params.has(key))
  return mode?<Followup mode={mode} ticket={params.get(mode)||''}/>:<NewAppeal/>
}
export function AppealAlert(){
  const {session,refresh,broadcast}=useDN7()
  const active=session.appeal
  const [open,setOpen]=useState(false)
  const task=useAction()
  if(!active)return null
  const frozen=active.state==='disputed'
  return <div className="appeal-alert">
    <ShieldAlert/><div className="grow"><strong>{frozen?tr('账号恢复已暂停'):tr('账号申诉已通过初审')}</strong>
    <p>{frozen?tr('存在异议，正在等待人工复核。'):active.state==='waiting'?tr('预计在 ')+date(active.due)+tr(' 后发送恢复链接。若非本人申请，请立即提出异议。'):tr('已发出恢复链接。若非本人申请，请立即提出异议。')} {tr("部分安全操作暂时停用。")}</p></div>
    {!frozen&&<button className="secondary" onClick={()=>setOpen(true)}>{tr("不是我操作")}</button>}
    {open&&<Confirm title={tr("提出申诉异议")} label={tr("暂停恢复")} busy={task.busy} error={task.error} close={()=>setOpen(false)}
      accept={()=>task.run(async()=>{
        await api('auth/appeal/object',{id:active.id,confirm:true})
        setOpen(false);broadcast('profile');await refresh()
      })}>{tr("确认后将暂停本次账号恢复，并转交管理员复核。")}</Confirm>}
  </div>
}
