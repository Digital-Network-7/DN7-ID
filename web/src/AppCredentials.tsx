import {useEffect,useState,type FormEvent} from 'react'
import {Clock3,KeyRound,Laptop} from 'lucide-react'
import {api,date,type Row,useAction,useDN7} from './api'
import {language,tr} from './locale'
import {Clip,Confirm,Dialog,Notice,Submit} from './ui'

type DebugClient={id:string;enabled:boolean;expires_at:string;callbacks:string[]}
type DebugAction='enable'|'disable'|'renew'|'reveal'|'save'|'rotate'
// Refresh only at the expiry boundary or the displayed minute. A 30-day
// delay exceeds the browser timer limit, so cap each wait at one day.
function useRemaining(until?:string,interval=86400000){
  const [,tick]=useState(0)
  const ms=until?Date.parse(until)-Date.now():0
  useEffect(()=>{
    if(!(ms>0))return
    const timer=setTimeout(()=>tick(n=>n+1),Math.min(ms,interval))
    return ()=>clearTimeout(timer)
  },[ms,interval])
  return ms>0?ms:0
}
const expired=(debug:DebugClient)=>!(Date.parse(debug.expires_at)>Date.now())
export function debugStatus(debug?:DebugClient){
  return debug&&expired(debug)?tr('已过期'):debug?.enabled?tr('已启用'):tr('未启用')
}

function Value({value,name='Client ID'}:{value:string;name?:string}){
  return <div className="app-value">
    <small>{name}</small>
    <code>{value}</code>
    <Clip text={value} subject={name}/>
  </div>
}

function DebugCredentials({app,reload}:{app:Row;reload:()=>void}){
  const {toast}=useDN7()
  const debug:DebugClient|undefined=app.debug
  const task=useAction()
  const [urls,change]=useState<string|null>(null)
  const [secret,show]=useState<string>()
  const [confirm,ask]=useState<'disable'|'rotate'>()
  const original=debug?.callbacks.join('\n')??''
  const callbacks=(urls??original).split('\n').map(line=>line.trim()).filter(Boolean)
  const modified=callbacks.join('\n')!==original
  const remaining=useRemaining(debug?.expires_at)
  const needsRenewal=!!debug&&!remaining
  const action=confirm==='disable'?tr('关闭调试'):tr('轮换调试密钥')
  // Keep the value in this dialog only. Reopening always requires a fresh disclosure.
  useEffect(()=>{
    if(!secret)return
    const clear=()=>show(undefined)
    const timeout=setTimeout(clear,60000)
    window.addEventListener('pagehide',clear)
    return ()=>{clearTimeout(timeout);window.removeEventListener('pagehide',clear)}
  },[secret])
  function run(action:DebugAction){
    const withUrls=action==='save'||(action==='enable'&&!debug)
    if(action!=='reveal')show(undefined)
    void task.run(async()=>{
      const result=await api('admin/apps/debug',{id:app.id,action,...(withUrls?{callbacks}:{})})
      ask(undefined)
      if(action==='reveal'){show(result.secret);return}
      if(withUrls)change(null)
      toast(tr('应用设置已更新'))
      reload()
    })
  }
  function submit(e:FormEvent){
    e.preventDefault()
    if(callbacks.length&&(!debug||modified))run(debug?'save':'enable')
  }
  return <section className="app-credential-section">
    <div className="between">
      <h3><Laptop size={17}/>{tr('本地调试')}</h3>
      <span className={'badge '+(needsRenewal?'warning':debug?.enabled?'success':'')}>{debugStatus(debug)}</span>
    </div>
    <small>{tr('使用真实账号和独立凭据，仅可读取基础资料和身份组。调试退出不影响正式登录。')}</small>
    {!app.enabled&&<Notice>{tr('应用已暂停，启用应用后才能登录。')}</Notice>}
    {debug&&<>
      <Value value={debug.id}/>
      <div className="app-disclosure">
        {secret?<Value value={secret} name="Client Secret"/>:<span className="muted">Client Secret · ••••••••</span>}
        <button type="button" className="text-btn" disabled={task.busy} onClick={()=>secret?show(undefined):run('reveal')}>
          {secret?tr('隐藏'):tr('查看')}
        </button>
      </div>
      <div className="between app-expiry">
        <small><Clock3 size={14}/>{tr('有效期至')} <time dateTime={debug.expires_at}>{date(debug.expires_at)}</time></small>
        <button type="button" className="text-btn" disabled={task.busy} onClick={()=>run('renew')}>{tr('续期 30 天')}</button>
      </div>
    </>}
    <form className="stack" onSubmit={submit}>
      <label className="field">{tr('登录回调地址')}
        <textarea required value={urls??original} rows={2} onInput={e=>{change(e.currentTarget.value);task.clear()}}
          disabled={task.busy} placeholder="https://localhost:8443/callback" autoComplete="off" spellCheck={false}/>
        <small>{tr('请登记 1 至 32 个本机或局域网 HTTPS 回调地址')} · {tr('每行一个完整地址')}</small>
      </label>
      {debug&&modified&&<small>{tr('保存新地址后，此前签发的调试令牌将失效。')}</small>}
      {debug?<div className="actions">
        <button type="button" className="secondary" disabled={task.busy||(!debug.enabled&&(needsRenewal||modified))}
          onClick={()=>{if(debug.enabled){task.clear();show(undefined);ask('disable')}else run('enable')}}>
          {debug.enabled?tr('关闭调试'):tr('启用调试')}
        </button>
        <button type="button" className="text-btn" disabled={task.busy} onClick={()=>{task.clear();show(undefined);ask('rotate')}}>{tr('轮换调试密钥')}</button>
        {modified&&<Submit busy={task.busy} disabled={!callbacks.length}>{tr('保存')}</Submit>}
      </div>:<div className="between">
        <small>{tr('有效期 30 天，可续期。')}</small>
        <Submit busy={task.busy} disabled={!callbacks.length}>{tr('启用调试')}</Submit>
      </div>}
    </form>
    {!confirm&&<Notice>{task.error}</Notice>}
    {confirm&&<Confirm title={action} label={action} danger busy={task.busy} error={task.error}
      close={()=>{if(!task.busy){task.clear();ask(undefined)}}} accept={()=>run(confirm)}>
      <p>{confirm==='disable'?tr('关闭后将停止本地调试登录，已有调试令牌立即失效。'):tr('旧调试密钥和调试令牌将立即失效。')}</p>
    </Confirm>}
  </section>
}

export function AppCredentials({app,close,ask,reload}:{
  app:Row;close:()=>void;ask:(action:'rotate'|'revoke')=>void;reload:()=>void
}){
  const previous=useRemaining(app.previous_until,60000)
  return <Dialog title={tr('管理凭据')} close={close} wide>
    <div className="app-credentials">
      <section className="app-credential-section">
        <h3><KeyRound size={17}/>{tr('正式凭据')} · <bdi>{app.name}</bdi></h3>
        <Value value={app.id}/>
        <div className="between app-expiry">
          <small>{tr('正式密钥仅在创建或轮换时显示一次。')}</small>
          <button type="button" className="text-btn" onClick={()=>ask('rotate')}>{tr('轮换密钥')}</button>
        </div>
        {previous>0&&<div className="between app-expiry">
          <small><Clock3 size={14}/>{tr('旧密钥有效期至')} <time dateTime={app.previous_until}>{date(app.previous_until)} · {new Intl.RelativeTimeFormat(language).format(Math.ceil(previous/60000),'minute')}</time></small>
          <button type="button" className="text-btn negative" onClick={()=>ask('revoke')}>{tr('吊销旧密钥')}</button>
        </div>}
      </section>
      {app.app_type==='internal'&&<DebugCredentials app={app} reload={reload}/>}
    </div>
  </Dialog>
}
