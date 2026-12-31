import {useEffect,useId,useRef,useState,type FormEvent,type KeyboardEvent} from 'react'
import {Clock3,KeyRound,Laptop,LockKeyhole} from 'lucide-react'
import {date,type Row,useDN7} from './api'
import {useAdminAction} from './AdminVerification'
import {language,tr} from './locale'
import {Clip,Confirm,Dialog,Notice,Submit} from './ui'
import './credentials.css'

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

function DebugCredentials({app,reload,active}:{app:Row;reload:()=>void;active:boolean}){
  const {toast}=useDN7()
  const debug:DebugClient|undefined=app.debug
  const task=useAdminAction()
  const [urls,change]=useState<string|null>(null)
  const [secret,show]=useState<string>()
  const disclosure=useRef(0)
  const [confirm,ask]=useState<'disable'|'rotate'>()
  const original=debug?.callbacks.join('\n')??''
  const callbacks=(urls??original).split('\n').map(line=>line.trim()).filter(Boolean)
  const modified=callbacks.join('\n')!==original
  const remaining=useRemaining(active?debug?.expires_at:undefined)
  const needsRenewal=!!debug&&!remaining
  const action=confirm==='disable'?tr('关闭调试'):tr('轮换调试密钥')
  // Keep callback edits across tabs, but discard secrets and late reveal responses.
  useEffect(()=>{
    if(!active){show(undefined);return}
    function clear(){disclosure.current++;show(undefined)}
    function visibility(){if(document.hidden)clear()}
    window.addEventListener('pagehide',clear)
    document.addEventListener('visibilitychange',visibility)
    return ()=>{
      disclosure.current++
      window.removeEventListener('pagehide',clear)
      document.removeEventListener('visibilitychange',visibility)
    }
  },[active])
  useEffect(()=>{
    if(!secret)return
    const timeout=setTimeout(()=>show(undefined),60000)
    return ()=>clearTimeout(timeout)
  },[secret])
  function run(action:DebugAction){
    const withUrls=action==='save'||(action==='enable'&&!debug)
    if(action!=='reveal')show(undefined)
    void task.run(async()=>{
      const request=disclosure.current
      const result=await task.post('admin/apps/debug',{id:app.id,action,...(withUrls?{callbacks}:{})})
      if(!result)return
      ask(undefined)
      if(action==='reveal'){
        if(request===disclosure.current&&!document.hidden)show(result.secret)
        return
      }
      if(withUrls)change(null)
      toast(tr('应用设置已更新'))
      reload()
    })
  }
  function submit(e:FormEvent){
    e.preventDefault()
    if(callbacks.length&&(!debug||modified))run(debug?'save':'enable')
  }
  if(!active)return null
  return <section className="app-credential-section">
    <div className="between credential-summary">
      <small>{tr('使用真实账号和独立凭据，仅可读取基础资料和身份组。调试退出不影响正式登录。')}</small>
      <span className={'badge '+(needsRenewal?'warning':debug?.enabled?'success':'')}>{debugStatus(debug)}</span>
    </div>
    {!app.enabled&&<Notice>{tr('应用已暂停，启用应用后才能登录。')}</Notice>}
    {debug&&<>
      <Value value={debug.id}/>
      <div className="app-disclosure">
        {secret?<Value value={secret} name="Client Secret"/>:<div className="app-value"><small>Client Secret</small><code aria-hidden="true">••••••••</code></div>}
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
    {task.verification}
  </section>
}

export function AppCredentials({app,close,ask,reload}:{
  app:Row;close:()=>void;ask:(action:'rotate'|'revoke')=>void;reload:()=>void
}){
  const internal=app.app_type==='internal'
  const [debug,selectDebug]=useState(false)
  const id=useId()
  const productionTab=useRef<HTMLButtonElement>(null)
  const debugTab=useRef<HTMLButtonElement>(null)
  const previous=useRemaining(debug?undefined:app.previous_until,60000)
  function navigate(e:KeyboardEvent<HTMLDivElement>){
    if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return
    e.preventDefault()
    const next=e.key==='Home'?false:e.key==='End'?true:!debug
    const target=next?debugTab:productionTab
    selectDebug(next)
    target.current?.focus()
  }
  return <Dialog title={tr('管理凭据')} close={close} wide>
    <div className="app-credentials">
      <div className="between credential-heading">
        <h3 className="grow"><bdi>{app.name}</bdi></h3>
        <span className="badge">{internal?tr('内部应用'):tr('授权应用')}</span>
      </div>
      {internal&&<div className="app-types credential-tabs" role="tablist" aria-label={tr('管理凭据')} onKeyDown={navigate}>
        <button type="button" role="tab" ref={productionTab} id={id+'-production'} aria-controls={id+'-production-panel'}
          aria-selected={!debug} tabIndex={debug?-1:0} onClick={()=>selectDebug(false)}>
          <KeyRound aria-hidden/>{tr('正式凭据')}
        </button>
        <button type="button" role="tab" ref={debugTab} id={id+'-debug'} aria-controls={id+'-debug-panel'}
          aria-selected={debug} tabIndex={debug?0:-1} onClick={()=>selectDebug(true)}>
          <Laptop aria-hidden/>{tr('本地调试')}
        </button>
      </div>}
      <div id={id+'-production-panel'} hidden={debug} role={internal?'tabpanel':undefined} aria-labelledby={internal?id+'-production':undefined}>
        {!debug&&<section className="app-credential-section">
          {!internal&&<h3><KeyRound size={17} aria-hidden/>{tr('正式凭据')}</h3>}
          <Value value={app.id}/>
          <div className="between credential-secret">
            <div className="grow">
              <strong><LockKeyhole size={14} aria-hidden/>Client Secret</strong>
              <small>{tr('正式密钥仅在创建或轮换时显示一次。')}</small>
            </div>
            <button type="button" className="secondary" onClick={()=>ask('rotate')}>{tr('轮换密钥')}</button>
          </div>
          {previous>0&&<div className="between app-expiry">
            <small><Clock3 size={14}/>{tr('旧密钥有效期至')} <time dateTime={app.previous_until}>{date(app.previous_until)} · {new Intl.RelativeTimeFormat(language).format(Math.ceil(previous/60000),'minute')}</time></small>
            <button type="button" className="text-btn negative" onClick={()=>ask('revoke')}>{tr('吊销旧密钥')}</button>
          </div>}
        </section>}
      </div>
      {internal&&<div id={id+'-debug-panel'} role="tabpanel" aria-labelledby={id+'-debug'} hidden={!debug}>
        <DebugCredentials app={app} reload={reload} active={debug}/>
      </div>}
    </div>
  </Dialog>
}
