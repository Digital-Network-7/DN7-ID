import {interpolate,UserFeedback,labels as uiLabels,separator,tr} from './locale.ts'
import {Select} from './Select'
import {useState,type FormEvent} from 'react'
import {RefreshCw,Settings2,ShieldCheck} from 'lucide-react'
import {api,date,formObject,useAction,useData,useDN7,type Row,type User} from './api'
import {ActionReason,Dialog,Field,Loading,Notice,Pager,Setting,Submit,Verify} from './ui'

const settings=uiLabels([
  ['limit','每个环境的注册上限',2,10],['days','滚动周期（天）',1,90],
  ['click','点击验证起点',1,200],['puzzle','交互验证起点',2,499],
  ['block','请求上限',3,500],['retries','连续失败限制',2,8]
] as const)
const methods:Record<string,string>=uiLabels({slide:'滑动对齐',rotate:'旋转图案',pick:'按序点选'})
const results:Record<string,string>=uiLabels({passed:'通过',click:'点击验证',challenge:'交互验证',failed:'验证失败',blocked:'限制'})
const reasons:Record<string,string>=uiLabels({ordinary:'常规检查',frequency:'请求较频繁',elevated:'需加强核验',registration:'注册加强核验',
  similar:'相似注册环境',quota:'注册次数已达上限',answer:'未通过交互',cooldown:'多次验证失败',network:'网络请求达上限'})
const actions:Record<string,string>=uiLabels({login:'登录',register:'注册',appeal:'申诉',forgot:'找回密码'})
export function PolicyFields({policy}:{policy:Row}){
  return <>
    <h3>{tr("注册")}</h3>
    <div className="policy-fields">{settings.slice(0,2).map(([key,label,min,max])=>
      <Field type="number" required key={key} label={label} name={key} min={min} max={max} defaultValue={policy[key]}/>)}</div>
    <small>{tr("最后一次需交互验证和可用邮箱，达到上限后将暂停该环境的注册。只有成功注册会占用名额。")}</small>
    <h3>{tr("验证策略")}</h3>
    <div className="policy-fields">{settings.slice(2).map(([key,label,min,max])=>
      <Field type="number" required key={key} label={label} name={key} min={min} max={max} defaultValue={policy[key]}/>)}</div>
    <small>{tr("请求频率按 10 分钟统计。点击、交互、请求上限必须逐级递增。多次验证失败会延长等待时间。")}</small>
    <div className="actions">{Object.entries(methods).map(([k,label])=><label key={k} className="check">
      <input type="checkbox" name="method" value={k} defaultChecked={policy.methods.includes(k)}/>{label}
    </label>)}</div>
    <small>{tr("至少保留一种交互方式，始终提供可使用键盘完成的听音题。")}</small>
  </>
}
function Edit({policy,admin,close,save}:{policy:Row;admin:User;close:()=>void;save:()=>void}){
  const task=useAction()
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const fields=formObject(e.currentTarget)
    const list=new FormData(e.currentTarget).getAll('method')
    const values=Object.fromEntries(settings.map(([k])=>[k,Number(fields[k])]))
    void task.run(async()=>{
      if(!list.length)throw new UserFeedback(tr('至少选择一种交互方式'))
      if(!(values.click<values.puzzle&&values.puzzle<values.block))throw new UserFeedback(tr('请检查点击、交互和请求上限的顺序'))
      await api('admin/risk',{policy:{...values,methods:list},otp:fields.otp,password:fields.password})
      save()
    })
  }
  return <Dialog title={tr("编辑风险策略")} close={()=>{if(!task.busy)close()}}>
    <form className="stack" onSubmit={submit}>
      <PolicyFields policy={policy}/><Verify user={admin}/><Notice>{task.error}</Notice>
      <Submit busy={task.busy}>{tr("保存策略")}</Submit>
    </form>
  </Dialog>
}
export function RiskAdmin({admin}:{admin:User}){
  const [edit,setEdit]=useState(false)
  const [view,filter]=useState('')
  const [page,setPage]=useState(1)
  const [item,set]=useState<Row>()
  const settings=useData<Row>(admin.system_admin?'admin/risk':null)
  const events=useData('admin/risk/events?page='+page+'&view='+view)
  const task=useAction()
  const {toast}=useDN7()
  if(admin.system_admin&&!settings.data)return <Loading error={settings.error} retry={settings.reload}/>
  const p=settings.data?.policy
  function release(r:Row,reason:string){
    void task.run(async()=>{
      await api('admin/risk/release',{id:r.id,reason})
      events.reload();set(undefined);toast(r.reason==='quota'?tr('已增加一次注册机会'):tr('已解除本次等待限制'))
    })
  }
  return <div className="stack section-stack risk-admin">
    <div className="section-heading between"><div><h1>{tr("风险控制")}</h1>{admin.system_admin&&<p>{tr("管理注册限制和 DN7 Verify 的验证强度。")}</p>}</div>
      {admin.system_admin&&<button className="secondary" onClick={()=>setEdit(true)}><Settings2/>{tr("编辑策略")}</button>}
    </div>
    {admin.system_admin&&p&&<div className="card">
      <Setting title={tr("每个注册环境")} action={interpolate('注册上限为 {days} 天内 {limit} 次',{days:p.days,limit:p.limit})} description={tr('第 ')+p.limit+tr(' 次需通过交互和邮箱验证，之后提示环境异常')}/>
      <Setting title={tr("每 10 分钟请求次数")} action={tr('上限 ')+p.block} description={interpolate('第 {click} 次起点击验证，第 {puzzle} 次起交互验证',{click:p.click,puzzle:p.puzzle})}/>
      <Setting title={tr("交互验证")} action={tr('失败 ')+p.retries+tr(' 次后暂时限制')} description={p.methods.map((k:string)=>methods[k]).join(separator())+tr('，支持听音题')}/>
    </div>}
    {admin.system_admin&&!settings.data?.mail&&<Notice>{tr("邮件服务尚未配置，需要验证邮箱的注册暂时无法完成。")}</Notice>}
    <div className="between">
      <h2>{tr("风险记录")}</h2><div className="event-filter">
        <Select aria-label={tr("按验证结果筛选")} value={view} onChange={e=>{filter(e.target.value);setPage(1)}}>
          <option value="">{tr("全部结果")}</option>{Object.entries(results).map(([k,v])=><option key={k} value={k}>{v}</option>)}
        </Select><button className="secondary" onClick={events.reload}><RefreshCw/>{tr("刷新")}</button>
      </div>
    </div>
    <div className="card">
      {!events.data?<Loading error={events.error} retry={events.reload}/>:!events.data.items.length?<div className="empty"><ShieldCheck/>{tr("暂无相关风险记录")}</div>:
        events.data.items.map(r=>{
          const active=r.result==='blocked'&&!r.released&&Date.parse(r.until)>Date.now()
          const available=active&&(r.reason==='cooldown'||admin.system_admin&&r.reason==='quota')
          return <Setting key={r.id} title={actions[r.action]+' · '+(reasons[r.reason]||r.reason)}
            description={<>{date(r.at)} · {r.platform} · {r.short}{active&&<> {tr("· 截至")} {date(r.until)}</>}</>}
            action={available?(r.reason==='quota'?tr('放行一次'):tr('解除限制')):<span className="badge">{r.released?tr('已解除'):results[r.result]}</span>}
            go={available?()=>{task.clear();set(r)}:undefined}/>
        })}
    </div>
    <Pager page={page} set={setPage} more={events.data?.more}/>
    {admin.system_admin&&edit&&<Edit policy={p} admin={admin} close={()=>setEdit(false)} save={()=>{settings.reload();setEdit(false);toast(tr('风险策略已更新'))}}/>}
    {item&&<Dialog title={item.reason==='quota'?tr('放行一次注册'):tr('解除等待限制')} close={()=>{if(!task.busy)set(undefined)}}>
      <form className="stack" onSubmit={e=>{e.preventDefault();release(item,formObject(e.currentTarget).reason)}}>
      <p>{item.platform} · {item.short}</p><p>{item.reason==='quota'?tr('为此环境增加一次注册机会，24 小时内有效，仍需通过交互和邮箱验证。'):tr('允许此环境重新尝试验证。注册额度和其他安全检查继续生效。')}</p>
      <ActionReason/><Notice>{task.error}</Notice><Submit busy={task.busy}>{tr("确认放行")}</Submit>
      </form>
    </Dialog>}
  </div>
}
