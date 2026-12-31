import {interpolate,language,tr} from './locale.ts'
import {useEffect,useId,useRef,useState,type FormEvent} from 'react'
import {ArrowLeft,Ellipsis,KeyRound,Plus} from 'lucide-react'
import {api,date,formObject,message,RequestError,useData,useDN7,type Items,type User} from './api'
import {Confirm,Dialog,Field,Loading,Notice,Setting,Spinner,Submit} from './ui'
import {deviceCredential,requirePasskey} from './passkeys'
import {useStepUp} from './StepUp'

type KeyInfo={id:string;label:string;created_at:string;last_used_at:string|null;skip_second:boolean;current:boolean;current_skipped:boolean}
type Operation={kind:'rename';key:Pick<KeyInfo,'id'|'label'>;created?:boolean}|{kind:'details'|'switch'|'remove';key:KeyInfo}

function passkeyName(attachment?:string){
  // A roaming authenticator may be on a different device. Never infer the
  // provider or name such a key after the browser's host.
  const fallback=tr('默认通行密钥')
  if(attachment!=='platform')return fallback
  const {platform,userAgent,maxTouchPoints}=navigator
  const hint=(navigator as Navigator&{userAgentData?:{platform?:string}}).userAgentData?.platform
  if(platform==='iPhone')return tr('iPhone 上的通行密钥')
  if(platform==='iPad')return tr('iPad 上的通行密钥')
  if(hint==='Android'||/\bAndroid\b/i.test(userAgent))return tr('Android 上的通行密钥')
  if(hint==='Windows'||/^Win(32|64)$/.test(platform))return tr('Windows 上的通行密钥')
  // A tablet in desktop mode can report MacIntel.
  if(hint==='macOS'||(platform==='MacIntel'&&maxTouchPoints===0))return tr('Mac 上的通行密钥')
  return fallback
}

function relativeTime(value:string){
  const minutes=Math.floor((Date.now()-Date.parse(value))/60000)
  if(!Number.isFinite(minutes))return '—'
  if(minutes<1)return tr('刚刚')
  const format=new Intl.RelativeTimeFormat(language)
  if(minutes<60)return format.format(-minutes,'minute')
  if(minutes<1440)return format.format(-Math.floor(minutes/60),'hour')
  return format.format(-Math.floor(minutes/1440),'day')
}

function PasskeyRow({item,open,disabled}:{item:KeyInfo;open:()=>void;disabled:boolean}){
  const name=useId()
  return <div className="setting passkey-row" role="group" aria-labelledby={name}>
    <span className="setting-icon"><KeyRound/></span>
    <div className="grow">
      <div className="passkey-summary">
        <strong id={name}><bdi>{item.label}</bdi></strong>
        {item.current&&<span className="badge success">{tr('当前登录')}</span>}
      </div>
      <small className="passkey-usage">
        <span>{item.last_used_at?<>{tr('最近使用')} <time dateTime={item.last_used_at}>{relativeTime(item.last_used_at)}</time></>:tr('尚未使用')}</span>
        <span>{item.skip_second?tr('可跳过二次验证'):tr('不跳过二次验证')}</span>
      </small>
    </div>
    <button type="button" className="icon" aria-label={tr('更多操作')} aria-describedby={name} aria-haspopup="dialog"
      disabled={disabled} onClick={open}><Ellipsis/></button>
  </div>
}

function PasskeyDetails({item,user,open,close}:{item:KeyInfo;user:User;open:(op:Operation)=>void;close:()=>void}){
  const name=useId(),setting=useId(),hint=useId()
  return <Dialog title={tr('通行密钥')} close={close}>
    <div className="stack passkey-details">
      <div className="between">
        <strong id={name}><bdi>{item.label}</bdi></strong>
        <button type="button" className="text-btn" aria-describedby={name} onClick={()=>open({kind:'rename',key:item})}>{tr('重命名')}</button>
      </div>
      <div className="passkey-dates">
        <small>{tr('添加于')} <time dateTime={item.created_at}>{date(item.created_at)}</time></small>
        <small>{item.last_used_at?<>{tr('最近使用')} <time dateTime={item.last_used_at}>{date(item.last_used_at)}</time></>:tr('尚未使用')}</small>
      </div>
      {user.system_admin||user.operator?<small>{tr('管理员登录时必须完成二次验证。')}</small>:<label className="passkey-toggle">
        <span>
          <span id={setting}>{tr('登录时跳过二次验证')}</span>
          <small id={hint}>{user.totp_enabled?tr('同步到其他设备的同一把密钥沿用此设置。异常登录仍需验证。'):tr('请先设置验证器。')}</small>
        </span>
        <input type="checkbox" role="switch" aria-labelledby={setting+' '+name} aria-describedby={hint}
          checked={item.skip_second} disabled={!user.totp_enabled} onChange={()=>open({kind:'switch',key:item})}/>
      </label>}
      <button type="button" className="text-btn negative" aria-describedby={name} onClick={()=>open({kind:'remove',key:item})}>{tr('移除')}</button>
    </div>
  </Dialog>
}

function usePasskeyActions(user:User,reload?:()=>void){
  const {refresh,toast,broadcast}=useDN7()
  const {verify,verification}=useStepUp()
  const [op,open]=useState<Operation>()
  const [busy,setBusy]=useState(false)
  const pending=useRef<AbortController|null>(null)
  useEffect(()=>()=>pending.current?.abort(),[])
  function close(){if(!pending.current)open(undefined)}
  async function run(work:(signal:AbortSignal)=>Promise<void>){
    if(pending.current)return
    const controller=new AbortController()
    pending.current=controller
    setBusy(true)
    try{await work(controller.signal)}
    catch(error){
      if(controller.signal.aborted||error instanceof RequestError&&error.code==='login_required')return
      toast(message(error),'error')
    }
    finally{pending.current=null;setBusy(false)}
  }
  function changed(){
    reload?.()
    broadcast('profile')
    void refresh()
  }
  function add(){
    void run(async signal=>{
      requirePasskey('create')
      const proof=await verify('passkey_add')
      if(!proof||signal.aborted)return
      const challenge=await api('account/passkeys/start',proof,signal)
      const credential=await deviceCredential('create',challenge.options,signal)
      if(signal.aborted)return
      const label=passkeyName(credential.authenticatorAttachment)
      const {id}=await api<{id:string}>('account/passkeys/finish',{ticket:challenge.ticket,credential,label},signal)
      open({kind:'rename',key:{id,label},created:true})
      changed()
    })
  }
  function rename(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(op?.kind!=='rename')return
    const label=formObject(e.currentTarget).label.trim()
    if(!label)return
    if(label===op.key.label){close();return}
    void run(async signal=>{
      await api('account/passkeys/update',{id:op.key.id,label},signal)
      open(undefined)
      changed()
      toast(tr('通行密钥设置已更新'))
    })
  }
  function confirm(){
    if(!op||(op.kind!=='switch'&&op.kind!=='remove'))return
    const {key,kind}=op
    void run(async signal=>{
      const proof=kind==='remove'?await verify('passkey_remove',key.id):
        key.skip_second?{}:await verify('passkey_enable',key.id)
      if(!proof||signal.aborted)return
      const reply=kind==='remove'
        ?await api('account/passkeys/remove',{id:key.id,...proof},signal)
        :await api('account/passkeys/update',{id:key.id,skip_second:!key.skip_second,...proof},signal)
      if(reply.signed_out){broadcast('logout');location.replace('/');return}
      open(undefined)
      changed()
      toast(tr('通行密钥设置已更新'))
    })
  }
  const removing=op?.kind==='remove'
  const disabling=op?.kind==='switch'&&op.key.skip_second
  const exits=removing&&op.key.current||disabling&&op.key.current_skipped
  const dialogs=<>
    {op?.kind==='details'&&<PasskeyDetails item={op.key} user={user} open={open} close={close}/>}
    {op?.kind==='rename'&&<Dialog title={op.created?tr('已添加通行密钥'):tr('重命名通行密钥')} close={close}>
      <form className="stack" onSubmit={rename}>
        <Field label={tr('密钥名称')} name="label" required pattern=".*\S.*" maxLength={48} defaultValue={op.key.label}/>
        <div className="end">
          <button type="button" className="secondary" disabled={busy} onClick={close}>{tr('取消')}</button>
          <Submit busy={busy}>{tr('保存')}</Submit>
        </div>
      </form>
    </Dialog>}
    {(removing||op?.kind==='switch')&&<Confirm close={close} accept={confirm} danger={removing} busy={busy}
      title={removing?tr('移除通行密钥'):disabling?tr('关闭免二次验证'):tr('开启免二次验证')}
      label={removing?tr('确认移除'):disabling?tr('确认关闭'):tr('确认开启')}>
      <strong><bdi>{op.key.label}</bdi></strong>
      <p>{removing?tr('将退出使用这把密钥登录的会话。设备上的副本请在密钥管理器中删除。'):
        disabling?tr('将退出使用这把密钥免二次验证登录的会话。'):
        tr('使用此通行密钥登录时，无需再次输入动态验证码。此设置适用于同步后的同一把通行密钥。异常登录仍需额外验证。')}</p>
      {exits&&<Notice>{tr('当前会话也将退出。')}</Notice>}
    </Confirm>}
    {verification}
  </>
  return {add,busy,adding:busy&&!op,dialogs,details:(key:KeyInfo)=>open({kind:'details',key})}
}

export function Passkeys({user}:{user:User}){
  const {add,busy,dialogs}=usePasskeyActions(user)
  const count=user.passkeys
  return <>
    <Setting title={tr('通行密钥')} icon={<KeyRound/>}
      description={count?interpolate('已添加 {count} 把通行密钥',{count}):tr('使用面容、指纹或设备 PIN 登录')}
      action={count?tr('管理'):busy?<Spinner/>:tr('添加')}
      href={count?'/account/security/passkeys':undefined} go={count||busy?undefined:add}/>
    {dialogs}
  </>
}

export function PasskeyManager({user}:{user:User}){
  const {data,error,reload}=useData<Items<KeyInfo>>('account/passkeys')
  const {add,busy,adding,details,dialogs}=usePasskeyActions(user,reload)
  const items=data?.items.map(key=>user.system_admin||user.operator?{...key,skip_second:false}:key)
  const full=(items?.length??user.passkeys)>=10
  return <div className="stack section-stack">
    <a className="back" href="/account/security"><ArrowLeft/>{tr('返回账号安全')}</a>
    <div className="between passkey-heading">
      <h1>{tr('通行密钥')}</h1>
      <button className="primary" type="button" disabled={busy||full||!data} onClick={add}>
        {adding?<Spinner/>:!full&&<Plus/>}{full?tr('已达 10 把上限'):tr('添加通行密钥')}
      </button>
    </div>
    <p>{tr('通行密钥登录与勾选「记住我」的登录有效期相同。')}</p>
    <div className="card">
      {!items?<Loading error={error} retry={reload}/>:items.length?
        items.map(item=><PasskeyRow key={item.id} item={item} disabled={busy} open={()=>details(item)}/>):
        <div className="empty">{tr('尚未添加通行密钥')}</div>}
    </div>
    {dialogs}
  </div>
}
