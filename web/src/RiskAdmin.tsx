import {useState,type FormEvent} from 'react'
import {RefreshCw,Settings2,ShieldCheck} from 'lucide-react'
import {api,date,formObject,proof,useAction,useData,useDN7,type Row,type User} from './api'
import {Confirm,Dialog,Field,Loading,Notice,Pager,Setting,Submit,Verify} from './ui'

const settings=[
  ['limit','每个环境的注册上限',2,10],['days','滚动周期（天）',1,90],
  ['click','点击验证起点',1,200],['puzzle','交互验证起点',2,499],
  ['block','请求上限',3,500],['retries','连续失败限制',2,8]
] as const
const methods:Record<string,string>={slide:'滑动对齐',rotate:'旋转图案',pick:'按序点选'}
const results:Record<string,string>={passed:'通过',click:'点击验证',challenge:'交互验证',failed:'验证失败',blocked:'限制'}
const reasons:Record<string,string>={ordinary:'常规检查',frequency:'请求较频繁',elevated:'需加强核验',registration:'注册加强核验',
  similar:'相似注册环境',quota:'注册次数已达上限',answer:'未通过交互',cooldown:'多次验证失败',network:'网络请求达上限'}
const actions:Record<string,string>={login:'登录',register:'注册',appeal:'申诉',forgot:'找回密码'}
export function PolicyFields({policy}:{policy:Row}){
  return <>
    <h3>注册</h3>
    <div className="policy-fields">{settings.slice(0,2).map(([key,label,min,max])=>
      <Field type="number" required key={key} label={label} name={key} min={min} max={max} defaultValue={policy[key]}/>)}</div>
    <small>最后一次需交互验证和可用邮箱，达到上限后将暂停该环境的注册。只有成功注册会占用名额。</small>
    <h3>验证策略</h3>
    <div className="policy-fields">{settings.slice(2).map(([key,label,min,max])=>
      <Field type="number" required key={key} label={label} name={key} min={min} max={max} defaultValue={policy[key]}/>)}</div>
    <small>请求频率按 10 分钟统计。点击、交互、请求上限必须逐级递增。多次验证失败会延长等待时间。</small>
    <div className="actions">{Object.entries(methods).map(([k,label])=><label key={k} className="check">
      <input type="checkbox" name="method" value={k} defaultChecked={policy.methods.includes(k)}/>{label}
    </label>)}</div>
    <small>至少保留一种交互方式，始终提供可使用键盘完成的文字题。</small>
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
      if(!list.length)throw new Error('至少选择一种交互方式')
      if(!(values.click<values.puzzle&&values.puzzle<values.block))throw new Error('请检查点击、交互和请求上限的顺序')
      await api('admin/risk',await proof(admin,{policy:{...values,methods:list},otp:fields.otp,password:fields.password}))
      save()
    })
  }
  return <Dialog title="编辑风险策略" close={()=>{if(!task.busy)close()}}>
    <form className="stack" onSubmit={submit}>
      <PolicyFields policy={policy}/><Verify user={admin}/><Notice>{task.error}</Notice>
      <Submit busy={task.busy}>保存策略</Submit>
    </form>
  </Dialog>
}
export function RiskAdmin({admin}:{admin:User}){
  const [edit,setEdit]=useState(false)
  const [view,filter]=useState('')
  const [page,setPage]=useState(1)
  const [item,set]=useState<Row>()
  const settings=useData<Row>('admin/risk')
  const events=useData('admin/risk/events?page='+page+'&view='+view)
  const task=useAction()
  const {toast}=useDN7()
  if(!settings.data)return <Loading error={settings.error} retry={settings.reload}/>
  const p=settings.data.policy
  function release(r:Row){
    void task.run(async()=>{
      await api('admin/risk/release',{id:r.id})
      events.reload();set(undefined);toast(r.reason==='quota'?'已增加一次注册机会':'已解除本次等待限制')
    })
  }
  return <div className="stack section-stack risk-admin">
    <div className="section-heading between"><div><h1>风险控制</h1><p>管理注册限制和 DN7 Verify 的验证强度。</p></div>
      <button className="secondary" onClick={()=>setEdit(true)}><Settings2/>编辑策略</button>
    </div>
    <div className="card">
      <Setting title="每个注册环境" action={p.days+' 天内 '+p.limit+' 次'} description={'第 '+p.limit+' 次需通过交互和邮箱验证，之后提示环境异常'}/>
      <Setting title="每 10 分钟请求次数" action={'上限 '+p.block} description={'第 '+p.click+' 次起点击验证，第 '+p.puzzle+' 次起交互验证'}/>
      <Setting title="交互验证" action={'失败 '+p.retries+' 次后暂时限制'} description={p.methods.map((k:string)=>methods[k]).join('、')+'，支持文字题'}/>
    </div>
    {!settings.data.mail&&<Notice>邮件服务尚未配置，需要验证邮箱的注册暂时无法完成。</Notice>}
    <div className="between">
      <h2>风险记录</h2><div className="event-filter">
        <select aria-label="按验证结果筛选" value={view} onChange={e=>{filter(e.target.value);setPage(1)}}>
          <option value="">全部结果</option>{Object.entries(results).map(([k,v])=><option key={k} value={k}>{v}</option>)}
        </select><button className="secondary" onClick={events.reload}><RefreshCw/>刷新</button>
      </div>
    </div>
    <div className="card">
      {!events.data?<Loading error={events.error} retry={events.reload}/>:!events.data.items.length?<div className="empty"><ShieldCheck/>暂无相关风险记录</div>:
        events.data.items.map(r=>{
          const active=r.result==='blocked'&&!r.released&&Date.parse(r.until)>Date.now()
          const available=active&&['cooldown','quota'].includes(r.reason)
          return <Setting key={r.id} title={actions[r.action]+' · '+(reasons[r.reason]||r.reason)}
            description={<>{date(r.at)} · {r.platform} · {r.short}{active&&<> · 截至 {date(r.until)}</>}</>}
            action={available?(r.reason==='quota'?'放行一次':'解除限制'):<span className="badge">{r.released?'已解除':results[r.result]}</span>}
            go={available?()=>{task.clear();set(r)}:undefined}/>
        })}
    </div>
    <Pager page={page} set={setPage} more={events.data?.more}/>
    {edit&&<Edit policy={p} admin={admin} close={()=>setEdit(false)} save={()=>{settings.reload();setEdit(false);toast('风险策略已更新')}}/>}
    {item&&<Confirm title={item.reason==='quota'?'放行一次注册':'解除等待限制'} accept={()=>release(item)} close={()=>set(undefined)}
      label="确认放行" busy={task.busy} error={task.error}>
      <p>{item.platform} · {item.short}</p><p>{item.reason==='quota'?'为此环境增加一次注册机会，24 小时内有效，仍需通过交互和邮箱验证。':'允许此环境重新尝试验证。注册额度和其他安全检查继续生效。'}</p>
    </Confirm>}
  </div>
}
