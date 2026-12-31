import {useCallback,useEffect,useLayoutEffect,useRef,useState,type CSSProperties} from 'react'
import {ShieldCheck} from 'lucide-react'
import {AppIdentity,Auth,RequiredEmail} from './Auth'
import {api,Context,formObject,message,RequestError,type Row,type Session} from './api'
import {tr} from './locale.ts'
import {logoutNotice} from './rules'
import {useToasts} from './Toasts'
import {Avatar,formatDN7Id,Loading,Notice,Submit,Verify} from './ui'

import {compatible} from '../../sdk/browser/protocol.ts'
const opaque=(value:unknown)=>typeof value==='string'&&/^[a-zA-Z0-9_-]{43}$/.test(value)
function firstParty(origin:string){
  try{
    const url=new URL(origin)
    return origin===url.origin&&url.hostname!=='id.dn7.cn'&&url.protocol==='https:'&&
      /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*dn7\.cn$/.test(url.hostname)
  }catch{return false}
}
function luminance(hex:string){
  const [r,g,b]=[1,3,5].map(i=>{
    const n=parseInt(hex.slice(i,i+2),16)/255
    return n<=.04045?n/12.92:((n+.055)/1.055)**2.4
  })
  return .2126*r+.7152*g+.0722*b
}
const contrast=(color:string)=>luminance(color)>.179?'#000000':'#ffffff'

// The application can bypass the SDK. Accept only a small set of primitive
// values, and keep the form legible even when colors coincide.
export function safeTheme(value:unknown){
  const clean:Record<string,string>={}
  if(!value||typeof value!=='object'||Array.isArray(value))return clean
  const input=value as Row
  for(const key of ['--dn7-accent','--dn7-text','--dn7-surface']){
    const color=input[key]
    if(typeof color==='string'&&/^#[a-f0-9]{6}$/i.test(color))clean[key]=color
  }
  for(const [key,min,max] of [['--dn7-radius',0,24],['--dn7-gap',8,24],['--dn7-font-size',14,20]] as const){
    const size=input[key]
    if(typeof size!=='string'||!/^(0|[1-9]\d?)px$/.test(size))continue
    const px=parseInt(size,10)
    if(px>=min&&px<=max)clean[key]=size
  }
  const surface=clean['--dn7-surface'],text=clean['--dn7-text'],accent=clean['--dn7-accent']
  if(accent)clean['--dn7-button-ink']=contrast(accent)
  if(surface){
    const a=luminance(surface)+.05,b=text?luminance(text)+.05:a
    if(Math.max(a/b,b/a)<4.5)clean['--dn7-text']=contrast(surface)
  }else if(text)clean['--dn7-surface']=contrast(text)
  return clean
}

type Endpoint='embed/login'|'embed/logout'
type Connection={endpoint:Endpoint;request:string;origin:string;initial:Row;session:Session}
type Terminal='dn7:cancel'|'dn7:fallback'|'dn7:denied'|'dn7:complete'
type Finish=(type:Terminal,receipt?:string)=>void

// No top-level navigation, workspace routing, or background account refresh
// in a frame. Both the actual parent and the server must name the same origin.
export function Embedded(){
  const [connection,setConnection]=useState<Connection>()
  const [theme,setTheme]=useState<CSSProperties>({})
  const [failed,setFailed]=useState(false)
  const closed=useRef(false)
  const box=useRef<HTMLElement>(null)
  const peer=useRef<{request:string;origin:string}|undefined>(undefined)
  const send=useCallback((type:string,values:Row={})=>{
    const target=peer.current
    if(!target||closed.current)return
    window.parent.postMessage({type,request:target.request,...values},target.origin)
  },[])
  const finish=useCallback<Finish>((type,receipt)=>{
    if(type==='dn7:complete'&&!opaque(receipt))type='dn7:fallback'
    send(type,type==='dn7:complete'?{receipt}:{})
    closed.current=true
    setConnection(undefined)
  },[send])

  useEffect(()=>{
    const request=new URLSearchParams(location.search).get('request')
    const endpoint=location.pathname==='/embed/login'?'embed/login':'embed/logout'
    if(window===window.parent||window.top!==window.parent||location.origin!=='https://id.dn7.cn'||
       location.pathname!=='/'+endpoint||!request||!opaque(request)||location.search!=='?request='+request||location.hash){
      setFailed(true)
      return
    }
    const controller=new AbortController()
    const {signal}=controller
    let started=false
    async function connect(origin:string,request:string,endpoint:Endpoint){
      try{
        const initial=await api(endpoint,endpoint==='embed/login'?{request}:{request,confirmed:false},signal)
        if(signal.aborted)return
        if(initial.origin!==origin){setFailed(true);return}
        peer.current={origin,request}
        send('dn7:ready')
        if(initial.status==='access_denied'||initial.status==='denied'){finish('dn7:denied');return}
        if(endpoint==='embed/login'&&initial.status==='complete'){finish('dn7:complete',initial.receipt);return}
        const session=await api<Session>('session',undefined,signal)
        if(signal.aborted||closed.current)return
        if(session.setup_required||
          (endpoint==='embed/logout'?initial.status!=='confirm'||typeof initial.app!=='string':
            !['login','select_account','reauth','verify_email'].includes(initial.status)||
            initial.app?.app_type!=='internal'||initial.app.debug)||
          (initial.status==='login'?!!session.user:!session.user||initial.current!==session.user.current)){
          finish('dn7:denied')
          return
        }
        setConnection({endpoint,origin,request,initial,session})
      }catch{
        if(signal.aborted)return
        if(peer.current)finish('dn7:fallback')
        else setFailed(true)
      }
    }
    const receive=(event:MessageEvent)=>{
      if(closed.current||event.source!==window.parent||event.data?.request!==request)return
      if(!started&&event.data.type==='dn7:init'&&compatible(event.data)&&firstParty(event.origin)){
        started=true
        void connect(event.origin,request,endpoint)
      }else if(endpoint==='embed/login'&&event.data.type==='dn7:theme'&&peer.current?.origin===event.origin){
        setTheme(safeTheme(event.data.theme))
      }
    }
    const expired=()=>{if(peer.current)finish('dn7:denied')}
    window.addEventListener('message',receive)
    window.addEventListener('session-expired',expired)
    return ()=>{
      controller.abort()
      window.removeEventListener('message',receive)
      window.removeEventListener('session-expired',expired)
    }
  },[finish,send])
  useLayoutEffect(()=>{
    const el=box.current
    if(!connection||!el||typeof ResizeObserver==='undefined')return
    let previous=0
    const observer=new ResizeObserver(()=>{
      const height=Math.min(4096,Math.ceil(el.getBoundingClientRect().height))
      if(height>0&&height!==previous){send('dn7:resize',{height});previous=height}
    })
    observer.observe(el)
    return ()=>observer.disconnect()
  },[connection,send])

  return <main className="dn7-widget" ref={box}>
    <header><div className="brand"><img src="/mark.svg" width="26" height="26" alt=""/><span>DN7 <b>ID</b></span></div>
      <span className="secure-note"><ShieldCheck size={15}/>{tr("DN7 ID 安全认证")}</span></header>
    {connection?<Interaction connection={connection} theme={theme} finish={finish}/>:
      failed?<Notice>{tr("返回链接已失效，请直接打开原应用")}</Notice>:<Loading/>}
  </main>
}

function broadcast(event:string){
  try{
    const channel=new BroadcastChannel('dn7-auth')
    channel.postMessage(event)
    channel.close()
  }catch{
    try{localStorage.setItem('dn7-event',event+'-'+Date.now());localStorage.removeItem('dn7-event')}catch{/* optional */}
  }
}

function Interaction({connection,theme,finish}:{connection:Connection;theme:CSSProperties;finish:Finish}){
  const {endpoint,request,origin,initial}=connection
  const {toast}=useToasts()
  const [session,setSession]=useState(connection.session)
  const [reply,setReply]=useState(initial)
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const user=session.user
  const logout=endpoint==='embed/logout'
  const cancel=()=>finish('dn7:cancel')
  const standalone=()=>finish('dn7:fallback')
  const denied=()=>finish('dn7:denied')
  const working=useRef(false)
  const selected=useRef(false)
  async function submit(values:Row){
    if(working.current)return
    working.current=true
    setBusy(true)
    setError('')
    try{
      const next=await api(endpoint,{request,...values})
      if(next.origin!==origin){denied();return}
      if(logout){
        if(next.status!=='done'||next.ended!==true||!values.confirmed){denied();return}
        broadcast('logout')
        finish('dn7:complete',next.receipt)
      }else if(next.status==='complete'){
        finish('dn7:complete',next.receipt)
      }else if(next.status==='access_denied'||next.status==='denied'){denied()}
      else if(['verify_email','reauth','select_account'].includes(next.status)&&next.current===values.current&&
          next.app?.app_type==='internal'&&!next.app.debug)setReply(next)
      else standalone()
    }catch(e){
      if(e instanceof RequestError&&(e.code==='access_denied'||e.code==='login_required'))denied()
      else if(!logout&&reply.status==='reauth'&&e instanceof RequestError&&(e.status??500)<500)setError(message(e))
      else standalone()
    }finally{working.current=false;setBusy(false)}
  }
  function authenticated(data:Row){
    if(!data.user?.current){denied();return}
    setSession({...session,user:data.user})
    if(data.verify_email?.ticket||data.email_pending){
      setReply({...reply,status:'verify_email',current:data.user.current,ticket:data.verify_email?.ticket})
    }else void submit({current:data.user.current})
  }
  const account=user&&<div className="auth-account">
    <Avatar user={user}/><div className="grow"><strong>{user.nickname}</strong><small>{formatDN7Id(user.id)}</small></div>
  </div>
  return <Context.Provider value={{session,toast,broadcast,refresh:async()=>{},signOut:cancel}}>
    {logout?<div className="stack">
      <h1>{tr("退出 DN7 ID 和内部应用？")}</h1>
      <p><bdi>{reply.app}</bdi> {tr("请求退出登录。")}</p>
      {account}<p>{tr(logoutNotice)}</p>
      <button type="button" className="danger" disabled={busy} onClick={event=>{
        if(event.isTrusted)void submit({confirmed:true,current:reply.current})
      }}>{tr("确认全域退出")}</button>
      <button type="button" className="secondary" disabled={busy} onClick={cancel}>{tr('取消')}</button>
    </div>:<>
      <AppIdentity app={reply.app}/>
      <div className="widget-form" style={theme}>
        {busy?<Loading/>:reply.status==='login'?
          <Auth app={reply.app} hint={reply.screen_hint} embedded={{authenticated,standalone}} cancel={cancel}/>:
          reply.status==='verify_email'?
            <RequiredEmail app={reply.app} account={account} cancel={cancel}
              embedded={{ticket:reply.ticket,resume:()=>void submit({current:reply.current,selected:selected.current})}}/>:
          <form className="stack" onSubmit={event=>{
            event.preventDefault()
            if(reply.status==='select_account')selected.current=true
            const verification=reply.status==='reauth'?formObject(event.currentTarget):undefined
            void submit({current:reply.current,selected:selected.current,verification})
          }}>
            <h1>{reply.status==='reauth'?tr("确认你的身份"):tr("选择登录账号")}</h1>
            {account}
            {reply.status==='reauth'&&user&&<Verify user={user}/>}
            <Notice>{error}</Notice>
            <Submit>{reply.status==='reauth'?tr("验证并继续"):tr("使用当前账号继续")}</Submit>
            <button type="button" className="text-btn" onClick={standalone}>{tr('在独立页面登录')}</button>
            <button type="button" className="ghost" onClick={cancel}>{tr('取消登录')}</button>
          </form>}
      </div>
    </>}
    <footer><a href="/appeal" target="_blank" rel="noopener noreferrer">{tr('账号申诉')}</a>
      <a href="/account/security" target="_blank" rel="noopener noreferrer">{tr('账号安全管理')}</a></footer>
  </Context.Provider>
}
