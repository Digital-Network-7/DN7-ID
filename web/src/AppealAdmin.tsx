import {useEffect,useState,type FormEvent} from 'react'
import {LockKeyhole,RefreshCw,Search,ShieldCheck} from 'lucide-react'
import {api,date,formObject,proof,RequestError,useAction,useData,useDN7,type Items,type Row,type User} from './api'
import {Dialog,Loading,Notice,Pager,Setting,Submit,Verify,searchForm} from './ui'
import {scoreLabel} from './protection'

const states:Record<string,string>={
  pending:'待审核',supplement:'待补充',scheduled:'自动处理中',disputed:'存在异议',
  waiting:'异议期',ready:'等待恢复',denied:'已拒绝',recovered:'已恢复',closed:'已结束',approved:'已同意'
}
const labels:Record<string,string>={password:'历史密码',apps:'应用使用情况',email:'曾绑定邮箱',month:'注册年月',username:'曾用用户名',device:'常用设备',network:'常用网络'}
const methods:Record<string,string>={otp:'原验证器',code:'一次性恢复码',email:'原绑定邮箱',device:'原登录设备'}
const reviewable=['pending','disputed','supplement','waiting','ready']
export function CaseDetails({item:r}:{item:Row}){
  return <article className="case-detail">
    <div className="between"><strong>{r.login}</strong><span className="badge">{states[r.state]||r.state}</span></div>
    <small>{r.user_id?'DN7-ID: '+r.user_id:'未关联账号'} · {date(r.created_at)}</small>
    <p>{r.contact}</p>
    <div className="score-bar">
      <div className="between"><span>资料匹配度</span><strong>{scoreLabel(r.score,r.possible)}</strong></div>
      {r.possible>0&&<><progress value={r.score} max={r.possible}/><small>{r.score} / {r.possible} 分 · 只统计可核验项</small></>}
    </div>
    <dl className="evidence-grid">
      {Object.entries(labels).map(([key,n])=>{
        const field=r.evidence?.[key]
        return <div key={key}><dt>{n}</dt><dd>{field?.possible?field.score+' / '+field.possible:'无记录'}</dd></div>
      })}
    </dl>
    {r.evidence?.apps?.selected?.length>0&&<small>选择的应用 · {r.evidence.apps.selected.join('、')}</small>}
    <div className="case-proof"><ShieldCheck/>{methods[r.proof]||'尚未核实归属'}</div>
    <h3>申诉说明</h3><p dir="auto">{r.reason}</p>
    {r.supplement&&<><h3>补充说明</h3><p dir="auto">{r.supplement}</p></>}
    {r.disputed_at&&<small>异议记录 · {date(r.disputed_at)}</small>}
    {r.due&&<small>处理期限 · {date(r.due)}</small>}
    {r.handled_at&&<small>处理时间 · {date(r.handled_at)}</small>}
    <small>受理编号 · {r.id}</small>
  </article>
}
function Review({item,admin,close,updated,openCase}:{item:Row;admin:User;close:()=>void;updated:()=>void;openCase:(id:string)=>void}){
  const [until,setUntil]=useState<number>(item.unlocked_until||0)
  const [checked,setChecked]=useState(false)
  const [index,setIndex]=useState(0)
  const other=item.others?.[index]
  const conflict=item.others?.some((c:Row)=>['pending','disputed','waiting','ready'].includes(c.state))
  const allowed=item.state==='pending'&&item.verified_contact&&item.proof&&!conflict
  const task=useAction()
  const {toast}=useDN7()
  useEffect(()=>{
    if(!until)return
    const timer=setTimeout(()=>{setUntil(0);setChecked(false)},Math.max(0,until*1000-Date.now()))
    return ()=>clearTimeout(timer)
  },[until])
  function unlock(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    const v=formObject(event.currentTarget)
    void task.run(async()=>{
      const r=await api('admin/appeals/unlock',await proof(admin,v))
      setUntil(r.unlocked_until);toast('审核身份已验证，60 分钟内有效')
    })
  }
  function decide(decision:string){
    void task.run(async()=>{
      try{
        await api('admin/appeals/decide',{id:item.id,decision,verified:decision==='approve'&&checked})
        updated()
        toast(decision==='approve'?'已进入 24 小时异议期':decision==='deny'?'申诉已拒绝':'已通知申请人补充核验')
      }catch(err){
        if(err instanceof RequestError&&err.code==='review_locked'){setUntil(0);setChecked(false)}
        throw err
      }
    })
  }
  return <Dialog title="审核账号申诉" wide close={()=>{if(!task.busy)close()}}>
    <div className="review-body stack">
      {other&&<div className="between">
        <label className="case-select">对比同账号申诉
          <select value={index} onChange={e=>setIndex(Number(e.target.value))}>
            {item.others.map((o:Row,i:number)=><option key={o.id} value={i}>{o.contact} · {states[o.state]}</option>)}
          </select>
        </label>
        <button type="button" className="text-btn" disabled={task.busy} onClick={()=>openCase(other.id)}>切换审核对象</button>
      </div>}
      <div className={other?'case-grid compare':'case-grid'}>
        <CaseDetails item={item}/>{other&&<CaseDetails item={other}/>}
      </div>
      {reviewable.includes(item.state)&&<>
        {!item.verified_contact&&<Notice>升级前提交的申请未验证联系邮箱，不能直接恢复。请让申请人重新申诉。</Notice>}
        {conflict&&<Notice>同一账号还有待审申请或异议。请对比资料，先处理有冲突的申请。</Notice>}
        {item.state==='disputed'&&<Notice>恢复已暂停，请复核并要求重新举证，或拒绝该申诉。</Notice>}
        {item.state==='waiting'&&<p>异议期内暂停部分安全操作。期间收到异议会冻结恢复链接。</p>}
        {until>Date.now()/1000?<div className="review-actions stack">
          <small>本次审核验证有效至 {date(new Date(until*1000))}</small>
          {allowed&&<>
            <p>同意后进入 24 小时异议期。完成恢复会更换邮箱、清除原验证方式并退出所有设备。</p>
            <label className="check"><input type="checkbox" checked={checked} onChange={e=>setChecked(e.target.checked)}/>我已了解该用户信息符合申诉情况</label>
          </>}
          <div className="between">
            <button type="button" className="text-btn negative" disabled={task.busy} onClick={()=>decide('deny')}>拒绝</button>
            <div className="actions">
              {item.verified_contact&&['pending','disputed'].includes(item.state)&&<button type="button" className="secondary" disabled={task.busy} onClick={()=>decide('supplement')}>要求补充</button>}
              {allowed&&<button type="button" className="primary" disabled={task.busy||!checked} onClick={()=>decide('approve')}>同意</button>}
            </div>
          </div>
        </div>:<form className="stack" onSubmit={unlock}>
          <p>首次审核需验证管理员身份，同一会话内 60 分钟有效。</p>
          <Verify user={admin}/><Submit busy={task.busy}><LockKeyhole/>开启审核</Submit>
        </form>}
      </>}
      <Notice>{task.error}</Notice>
    </div>
  </Dialog>
}
export function AppealAdmin({admin}:{admin:User}){
  const [page,setPage]=useState(1)
  const [view,filter]=useState('')
  const [q,query]=useState('')
  const [item,set]=useState<Row>()
  const task=useAction()
  const {data,error,reload}=useData<Items>('admin/appeals?page='+page+'&view='+view+'&q='+encodeURIComponent(q))
  function open(id:string){void task.run(async()=>{set(await api('admin/appeals/view',{id}))})}
  return <>
    <div className="between"><h1>账号申诉</h1>
      <div className="actions"><select aria-label="查看范围" value={view} onChange={e=>{filter(e.target.value);setPage(1)}}>
        <option value="">处理中</option><option value="history">已处理</option><option value="all">全部记录</option>
      </select><button className="secondary" onClick={reload}><RefreshCw/>刷新</button></div>
    </div>
    <form className="search" onSubmit={e=>searchForm(e,v=>{query(v);setPage(1)})}><Search/>
      <input name="q" placeholder="用户名、数字 ID 或受理编号" aria-label="查询申诉"/><button>查询</button>
    </form>
    <Notice>{task.error}</Notice>
    <div className="card">{!data?<Loading error={error} retry={reload}/>:!data.items.length?<div className="empty">暂无申诉记录</div>:
      data.items.map(r=><Setting key={r.id} title={r.login+(r.competition>1?' · 同账号 '+r.competition+' 份':'')} description={date(r.created_at)+' · '+r.id.slice(0,8)}
        action={<><strong>{scoreLabel(r.score,r.possible)}</strong><span className="badge">{states[r.state]}</span></>} go={()=>open(r.id)}/>)}</div>
    <Pager page={page} more={data?.more} set={setPage}/>
    {item&&<Review key={item.id} item={item} admin={admin} close={()=>set(undefined)} openCase={open}
      updated={()=>{set(undefined);if(page>1&&data?.items.length===1)setPage(page-1);else reload()}}/>}
  </>
}
