import {interpolate,tr} from './locale.ts'
import {createPortal} from 'react-dom'
import { createContext, useContext, useLayoutEffect, useMemo, useId, useRef, useState, type ReactNode, type FormEvent, type InputHTMLAttributes } from 'react'
import { AlertCircle, Check, ChevronDown, ChevronRight, Copy, Eye, EyeOff, Fingerprint, KeyRound, LoaderCircle, LogOut, ShieldCheck, UserRound, X } from 'lucide-react'
import { copy, message, type User, type Row } from './api'
import {useToasts} from './Toasts'
import {useInitialWait} from './launch'
import {appTypes,nicknameError,nicknamePattern,type AppType} from './rules'

export function AppTypes({value,change}:{value:AppType;change:(v:AppType)=>void}){
  return <div className="app-types" role="group" aria-label={tr("应用类型")}>
    {(Object.keys(appTypes) as AppType[]).map(k=><button key={k} type="button" aria-pressed={value===k}
      onClick={()=>change(k)}>{appTypes[k]}</button>)}
  </div>
}

export function RegistrationMark(){
  return <a className="icp" href="https://beian.miit.gov.cn/" target="_blank" rel="noopener noreferrer">沪ICP备2026021336号</a>
}
export function Brand({admin=false}:{admin?:boolean}) {
  return <a className="brand" href={admin?'/admin/':'/'}>
    <img src="/mark.svg" alt="" width="35" height="35" />
    <span>DN7 <b>ID</b></span>{admin && <small>{tr("控制台")}</small>}
  </a>
}
export function Avatar({user,large=false}:{user:Row;large?:boolean}) {
  return <span className={'avatar'+(large?' large':'')}>{user.avatar?<img src={user.avatar} alt={tr("头像")}/>:<UserRound strokeWidth={1.6}/>}</span>
}
export function formatDN7Id(id:number){
  return 'DN7-ID: '+id
}
export function UserMenu({user,logout}:{user:User;logout:()=>void}){
  return <details className="popup user-menu"><summary aria-label={tr("账号菜单")}><Avatar user={user}/><span>{user.nickname}</span><ChevronDown size={14}/></summary>
    <div className="dropdown">
      <div className="user-label"><strong>{user.nickname}</strong><small>{formatDN7Id(user.id)}</small></div>
      <a href="/account/"><UserRound/>{tr("账号中心")}</a>
      {(user.system_admin||user.operator)&&<a href="/admin/"><ShieldCheck/>{tr("管理后台")}</a>}
      <button className="negative" onClick={logout}><LogOut/>{tr("退出登录")}</button>
    </div></details>
}

export function Notice({children,good=false}:{children?:ReactNode;good?:boolean}) {
  return children?<div className={good?'notice good':'notice'} role={good?'status':'alert'}>
    {good?<Check size={17}/>:<AlertCircle size={17}/>}<span>{children}</span></div>:null
}
export function Spinner(){return <span className="spinner" role="status" aria-label={tr("加载中")}><LoaderCircle size={21}/></span>}
export function Loading({error,retry}:{error?:string;retry?:()=>void}){
  useInitialWait(!error)
  return <div className="empty">{error?<><Notice>{error}</Notice>{retry&&<button className="secondary" onClick={retry}>{tr("重新加载")}</button>}</>:<Spinner/>}</div>
}
const ignoreManager={'data-1p-ignore':'true','data-bwignore':'true','data-lpignore':'true',autoComplete:'off'}
const exactInput={autoCapitalize:'none',autoCorrect:'off',spellCheck:false}
// Password rules guide generators. HTML maxlength would count UTF-16 units instead of characters.
const generationRules={passwordrules:'minlength: 6; maxlength: 128;'}

export function Field({label,hint,icon,id:providedId,...props}:InputHTMLAttributes<HTMLInputElement>&{label:string;hint?:string;icon?:ReactNode}){
  const generatedId=useId()
  const [show,setShow]=useState(false)
  const password=props.type==='password'
  const secret=/^(?:bootstrap|recovery_code|retired\d+)$/.test(props.name??'')
  const id=providedId??(secret?'dn7-'+props.name:generatedId)
  const exact=password||secret||props.type==='email'||props.name==='login'||props.name==='username'||props.autoComplete==='one-time-code'
  const control=<div className="input-wrap">{icon}
    <input {...(exact&&exactInput)} {...props} id={id} type={show?'text':props.type}
      {...(secret&&ignoreManager)} {...(props.autoComplete==='new-password'&&generationRules)}/>
  </div>
  return <div className="field"><label htmlFor={id}>{label}</label>
    {password?<div className="password-control">{control}
      <button type="button" className="eye" aria-label={show?tr('隐藏密码'):tr('显示密码')} aria-controls={id}
        onClick={()=>setShow(!show)}>{show?<EyeOff/>:<Eye/>}</button>
    </div>:control}
    {hint&&<small>{hint}</small>}
  </div>
}
export function NicknameField({defaultValue}:{defaultValue?:string}){
  // Native maxLength counts UTF-16 units. Validate without rewriting pasted or composing text.
  return <Field label={tr('昵称')} name="nickname" required defaultValue={defaultValue}
    autoComplete={defaultValue===undefined?'nickname':undefined} pattern={nicknamePattern.source}
    onInput={e=>e.currentTarget.setCustomValidity(nicknameError(e.currentTarget.value))}/>
}
export function ActionReason({onChange}:{onChange?:(value:string)=>void}){
  return <Field label={tr('操作原因')} name="reason" required maxLength={200} pattern=".*\S.*"
    onChange={e=>onChange?.(e.currentTarget.value)} autoComplete="off"/>
}
function codeDigits(raw:string){
  if(/^[0-9]{0,6}$/.test(raw))return raw
  // Accept only delimited digits. Never extract a substring from prose or a longer number.
  const value=raw.length<=32?raw.trim():''
  return /^[0-9](?:[\s‐‑–—−－-]*[0-9]){0,5}$/u.test(value)?value.replace(/[^0-9]/g,''):''
}
function normalizeCode(input:HTMLInputElement){
  const digits=codeDigits(input.value)
  if(input.value!==digits)input.value=digits
}
export function OTP({name='otp',id='dn7-'+name,label=tr('动态验证码'),optional=false}:{name?:string;id?:string;label?:string;optional?:boolean}){
  // A six-character maxlength would truncate formatted codes before the input event.
  return <Field label={label} name={name} id={id} icon={<Fingerprint/>} autoComplete="one-time-code"
    inputMode="numeric" pattern="[0-9]{6}" placeholder={tr("输入 6 位验证码")} required={!optional}
    onPaste={e=>{
      // Let native paste handle undo and input events. A complete code replaces a partial entry.
      if(e.currentTarget.value&&codeDigits(e.clipboardData?.getData('text/plain')??'').length===6)e.currentTarget.select()
    }}
    onBeforeInput={e=>{
      const input=e.currentTarget
      if(e.nativeEvent.isComposing||e.data?.length!==1)return
      if(!/[0-9]/.test(e.data)||(input.value.length>=6&&input.selectionStart===input.selectionEnd))e.preventDefault()
    }}
    onInput={e=>{if(!(e.nativeEvent as InputEvent).isComposing)normalizeCode(e.currentTarget)}}
    onCompositionEnd={e=>normalizeCode(e.currentTarget)}/>
}
// A missing name keeps this credential hint out of FormData and the operation payload.
export function UsernameHint({username,id='account-username'}:{username?:string;id?:string}){
  return username?<input type="text" id={id} autoComplete="username" value={username} hidden readOnly/>:null
}
export function Verify({user}:{user:User}){
  return <div className="verify">
    <UsernameHint username={user.username} id="verify-username"/>
    <Field label={tr("当前密码")} type="password" id="verify-current-password" name="password" icon={<KeyRound/>} autoComplete="current-password" required/>
    {user.totp_enabled&&<OTP id="verify-otp"/>}
  </div>
}
export function Submit({busy=false,children,kind='primary',disabled=false}:{busy?:boolean;children:ReactNode;kind?:string;disabled?:boolean}){
  return <button type="submit" className={kind} disabled={busy||disabled}>{busy&&<Spinner/>}{children}</button>
}
const DialogPath=createContext<readonly string[]>([])
export function Dialog({title,children,close,wide=false}:{title:string;children:ReactNode;close:()=>void;wide?:boolean}){
  const ref=useRef<HTMLDialogElement>(null)
  const id=useId()
  const parents=useContext(DialogPath)
  const path=useMemo(()=>[...parents,id],[parents,id])
  const {attachDialog}=useToasts()
  useLayoutEffect(()=>{
    const el=ref.current!,root=document.getElementById('root')
    let detach:(()=>void)|undefined
    const open=()=>{detach=attachDialog(el,path)}
    // Native dialogs escape inert ancestors. Wait for the first page to be interactive.
    if(root?.inert)root.addEventListener('dn7-ready',open,{once:true})
    else open()
    return ()=>{root?.removeEventListener('dn7-ready',open);detach?.()}
  },[attachDialog,path])
  const content=<dialog ref={ref} aria-labelledby={id} className={wide?'wide':''} onCancel={e=>{e.preventDefault();e.stopPropagation();close()}}
    onSubmit={parents.length?e=>e.stopPropagation():undefined}>
    <div className="modal-title"><h2 id={id}>{title}</h2><button type="button" className="icon" onClick={close} aria-label={tr("关闭")}><X/></button></div>
    <DialogPath.Provider value={path}>{children}</DialogPath.Provider>
  </dialog>
  // A native dialog inside a closed ancestor is hidden even in the top layer.
  return parents.length&&typeof document!=='undefined'?createPortal(content,document.body):content
}
export function Confirm({title,children,accept,close,label=tr('确认'),danger=false,busy,error}:{title:string;children:ReactNode;accept:()=>void;close:()=>void;label?:string;danger?:boolean;busy?:boolean;error?:string}){
  return <Dialog title={title} close={close}><div className="body-copy">{children}</div>
    <Notice>{error}</Notice><div className="end"><button type="button" className="secondary" onClick={close}>{tr("取消")}</button>
    <button className={danger?'danger':'primary'} disabled={busy} onClick={accept}>{label}</button></div></Dialog>
}
export function Clip({text,label,subject}:{text:string;label?:string;subject?:string}){
  const {toast}=useToasts()
  const title=subject?tr('复制')+subject:tr('复制')
  return <button type="button" className="text-btn" title={title} aria-label={subject||!label?title:undefined} onClick={async()=>{
    try{await copy(text);toast(tr('已复制'))}catch(e){toast(message(e),'error')}
  }}><Copy/>{label}</button>
}
export function Setting({icon,title,description,action,href,go,onRemove,negative=false}:{
  icon?:ReactNode;title:string;description?:ReactNode;action?:ReactNode;href?:string;go?:()=>void;onRemove?:()=>void;negative?:boolean
}){
  const details=<>{icon&&<span className="setting-icon">{icon}</span>}
    <div className="grow"><strong>{title}</strong>{description&&<small>{description}</small>}</div></>
  const arrow=(go||href)&&<ChevronRight className="arrow" size={17}/>
  if(go&&onRemove&&typeof action==='string')return <div className="setting link-row split-setting">
    {details}
    <button type="button" className="text-btn negative" aria-label={tr('移除')+title} onClick={onRemove}>{tr("移除")}</button>
    <button type="button" className="actions setting-action" aria-label={action+title} onClick={go}>{action}</button>{arrow}
  </div>
  const content=<>{details}{action&&<div className="actions">{action}</div>}{arrow}</>
  const className='setting link-row'+(negative?' negative':'')
  if(href)return <a className={className} href={href}>{content}</a>
  return go?<button type="button" className={className} onClick={go}>{content}</button>:<div className="setting">{content}</div>
}
export function QR({data}:{data:Row}){
  return <div className="qr"><img src={'data:image/png;base64,'+data.image} alt={tr("验证器绑定二维码")}/>
   <div><strong>{tr("使用验证器扫描二维码")}</strong><p>{tr("也可以手动输入下方密钥。请勿分享给其他人。")}</p>
   <code>{data.secret}</code><Clip text={data.secret} label={tr("复制密钥")}/></div></div>
}
export function searchForm(e:FormEvent<HTMLFormElement>,change:(q:string)=>void){
  e.preventDefault();change(String(new FormData(e.currentTarget).get('q')??'').trim())
}
export function Pager({page,more,set}:{page:number;more?:boolean;set:(p:number)=>void}){
  return page>1||more?<div className="pager"><button disabled={page<=1} onClick={()=>set(page-1)}>{tr("上一页")}</button>{interpolate("第 {page} 页",{page})}<button disabled={!more} onClick={()=>set(page+1)}>{tr("下一页")}</button></div>:null
}
