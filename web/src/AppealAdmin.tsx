import {labels as uiLabels,separator,tr} from './locale.ts'
import {AdminList,useAdminSource} from './AdminList'
import {Select} from './Select'
import {useEffect,useState,type FormEvent} from 'react'
import {LockKeyhole,RefreshCw,Search,ShieldCheck} from 'lucide-react'
import {api,date,formObject,RequestError,useAction,useDN7,type Row,type User} from './api'
import {ActionReason,Dialog,Notice,Setting,Submit,Verify,searchForm} from './ui'
import {scoreLabel} from './protection'

const states:Record<string,string>=uiLabels({
  pending:'待审核',supplement:'待补充',scheduled:'自动处理中',disputed:'存在异议',
  waiting:'异议期',ready:'等待恢复',denied:'已拒绝',recovered:'已恢复',closed:'已结束',approved:'已同意'
})
const labels:Record<string,string>=uiLabels({password:'历史密码',apps:'应用使用情况',email:'曾绑定邮箱',month:'注册年月',username:'曾用用户名',device:'常用设备',network:'常用网络'})
const methods:Record<string,string>=uiLabels({otp:'原验证器',code:'一次性恢复码',email:'原绑定邮箱',device:'原登录设备'})
const reviewable=['pending','disputed','supplement','waiting','ready']
export function CaseDetails({item:r,system=false}:{item:Row;system?:boolean}){
  return <article className="case-detail">
    <div className="between"><strong>{r.login}</strong><span className="badge">{states[r.state]||r.state}</span></div>
    <small>{r.user_id?'DN7-ID: '+r.user_id:tr('未关联账号')} · {date(r.created_at)}</small>
    <p>{system?r.contact:r.verified_contact?tr('邮箱已验证'):tr('未绑定')}</p>
    <div className="score-bar">
      <div className="between"><span>{tr("资料匹配度")}</span><strong>{scoreLabel(r.score,r.possible)}</strong></div>
      {r.possible>0&&<><progress value={r.score} max={r.possible}/><small>{r.score} / {r.possible} {tr("分 · 只统计可核验项")}</small></>}
    </div>
    <dl className="evidence-grid">
      {Object.entries(labels).map(([key,n])=>{
        const field=r.evidence?.[key]
        return <div key={key}><dt>{n}</dt><dd>{field?.possible?field.score+' / '+field.possible:tr('无记录')}</dd></div>
      })}
    </dl>
    {system&&r.evidence?.apps?.selected?.length>0&&<small>{tr("选择的应用 ·")} {r.evidence.apps.selected.join(separator())}</small>}
    <div className="case-proof"><ShieldCheck/>{methods[r.proof]||tr('尚未核实归属')}</div>
    <h3>{tr("申诉说明")}</h3><p dir="auto">{r.reason}</p>
    {r.supplement&&<><h3>{tr("补充说明")}</h3><p dir="auto">{r.supplement}</p></>}
    {r.disputed_at&&<small>{tr("异议记录 ·")} {date(r.disputed_at)}</small>}
    {r.due&&<small>{tr("处理期限 ·")} {date(r.due)}</small>}
    {r.handled_at&&<small>{tr("处理时间 ·")} {date(r.handled_at)}</small>}
    <small>{tr("受理编号 ·")} {r.id}</small>
  </article>
}
function Review({item,admin,close,updated,openCase}:{item:Row;admin:User;close:()=>void;updated:()=>void;openCase:(id:string)=>void}){
  const [until,setUntil]=useState<number>(item.unlocked_until||0)
  const [checked,setChecked]=useState(false)
  const [denying,deny]=useState(false)
  const [index,setIndex]=useState(0)
  const other=item.others?.[index]
  const conflict=item.others?.some((c:Row)=>['pending','disputed','waiting','ready'].includes(c.state))
  const allowed=item.state==='pending'&&item.verified_contact&&item.proof&&!conflict
  const task=useAction()
  const {toast}=useDN7()
  useEffect(()=>{
    if(!until)return
    const timer=setTimeout(()=>{setUntil(0);setChecked(false);deny(false)},Math.max(0,until*1000-Date.now()))
    return ()=>clearTimeout(timer)
  },[until])
  function unlock(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    const v=formObject(event.currentTarget)
    void task.run(async()=>{
      const r=await api('admin/appeals/unlock',v)
      setUntil(r.unlocked_until);toast(tr('审核身份已验证，60 分钟内有效'))
    })
  }
  function decide(decision:string,reason?:string){
    void task.run(async()=>{
      try{
        await api('admin/appeals/decide',{id:item.id,decision,reason,verified:decision==='approve'&&checked})
        updated()
        toast(decision==='approve'?tr('已进入 24 小时异议期'):decision==='deny'?tr('申诉已拒绝'):tr('已通知申请人补充核验'))
      }catch(err){
        if(err instanceof RequestError&&err.code==='review_locked'){setUntil(0);setChecked(false);deny(false)}
        throw err
      }
    })
  }
  return <Dialog title={tr("审核账号申诉")} wide close={()=>{if(!task.busy)close()}}>
    <div className="review-body stack">
      {other&&<div className="between">
        <label className="case-select">{tr("对比同账号申诉")}
          <Select value={index} onChange={e=>setIndex(Number(e.target.value))}>
            {item.others.map((o:Row,i:number)=><option key={o.id} value={i}>{admin.system_admin?o.contact:o.id.slice(0,8)} · {states[o.state]}</option>)}
          </Select>
        </label>
        <button type="button" className="text-btn" disabled={task.busy} onClick={()=>openCase(other.id)}>{tr("切换审核对象")}</button>
      </div>}
      <div className={other?'case-grid compare':'case-grid'}>
        <CaseDetails item={item} system={admin.system_admin}/>{other&&<CaseDetails item={other} system={admin.system_admin}/>}
      </div>
      {admin.id!==item.user_id&&reviewable.includes(item.state)&&<>
        {!item.verified_contact&&<Notice>{tr("升级前提交的申请未验证联系邮箱，不能直接恢复。请让申请人重新申诉。")}</Notice>}
        {conflict&&<Notice>{tr("同一账号还有待审申请或异议。请对比资料，先处理有冲突的申请。")}</Notice>}
        {item.state==='disputed'&&<Notice>{tr("恢复已暂停，请复核并要求重新举证，或拒绝该申诉。")}</Notice>}
        {item.state==='waiting'&&<p>{tr("异议期内暂停部分安全操作。期间收到异议会冻结恢复链接。")}</p>}
        {until>Date.now()/1000?<div className="review-actions stack">
          <small>{tr("本次审核验证有效至")} {date(new Date(until*1000))}</small>
          {denying?<form className="stack" onSubmit={e=>{e.preventDefault();decide('deny',formObject(e.currentTarget).reason)}}>
            <ActionReason/>
            <div className="end"><button type="button" className="secondary" onClick={()=>deny(false)} disabled={task.busy}>{tr('取消')}</button>
              <Submit kind="danger" busy={task.busy}>{tr('确认拒绝')}</Submit></div>
          </form>:<>
          {allowed&&<>
            <p>{tr("同意后进入 24 小时异议期。完成恢复会更换邮箱、清除原验证方式并退出所有设备。")}</p>
            <label className="check"><input type="checkbox" checked={checked} onChange={e=>setChecked(e.target.checked)}/>{tr("我已了解该用户信息符合申诉情况")}</label>
          </>}
          <div className="between">
            <button type="button" className="text-btn negative" disabled={task.busy} onClick={()=>{task.clear();deny(true)}}>{tr("拒绝")}</button>
            <div className="actions">
              {item.verified_contact&&['pending','disputed'].includes(item.state)&&<button type="button" className="secondary" disabled={task.busy} onClick={()=>decide('supplement')}>{tr("要求补充")}</button>}
              {allowed&&<button type="button" className="primary" disabled={task.busy||!checked} onClick={()=>decide('approve')}>{tr("同意")}</button>}
            </div>
          </div>
          </>}
        </div>:<form className="stack" onSubmit={unlock}>
          <p>{tr("首次审核需验证管理员身份，同一会话内 60 分钟有效。")}</p>
          <Verify user={admin}/><Submit busy={task.busy}><LockKeyhole/>{tr("开启审核")}</Submit>
        </form>}
      </>}
      <Notice>{task.error}</Notice>
    </div>
  </Dialog>
}
export function AppealAdmin({admin}:{admin:User}){
  const [view,filter]=useState('')
  const {source,reload,search}=useAdminSource('appeals',view)
  const [item,set]=useState<Row>()
  const task=useAction()
  function open(id:string){void task.run(async()=>{set(await api('admin/appeals/view',{id}))})}
  return <>
    <div className="between"><h1>{tr("账号申诉")}</h1>
      <div className="actions"><Select aria-label={tr("查看范围")} value={view} onChange={e=>filter(e.target.value)}>
        <option value="">{tr("处理中")}</option><option value="history">{tr("已处理")}</option><option value="all">{tr("全部记录")}</option>
      </Select><button className="secondary" onClick={reload}><RefreshCw/>{tr("刷新")}</button></div>
    </div>
    <form className="search" onSubmit={e=>searchForm(e,search)}><Search/>
      <input name="q" placeholder={tr("用户名、数字 ID 或受理编号")} aria-label={tr("查询申诉")}/><button>{tr("查询")}</button>
    </form>
    <Notice>{task.error}</Notice>
    <AdminList source={source} empty={tr("暂无申诉记录")}>{items=>
      items.map(r=><Setting key={r.id} title={r.login+(r.competition>1?tr(' · 同账号 ')+r.competition+tr(' 份'):'')} description={date(r.created_at)+' · '+r.id.slice(0,8)}
        action={<><strong>{scoreLabel(r.score,r.possible)}</strong><span className="badge">{states[r.state]}</span></>} go={()=>open(r.id)}/>)}</AdminList>
    {item&&<Review key={item.id} item={item} admin={admin} close={()=>set(undefined)} openCase={open}
      updated={()=>{set(undefined);reload()}}/>}
  </>
}
