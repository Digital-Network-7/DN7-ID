import {tr} from './locale.ts'
import {useEffect,useRef,useState,type FormEvent} from 'react'
import {KeyRound} from 'lucide-react'
import {api,date,formObject,useAction,useData,useDN7,type Items,type User} from './api'
import {Dialog, Field, Notice, Setting, Submit, Verify} from './ui'
import {deviceCredential,requirePasskey} from './passkeys'

type KeyInfo={id:string;label:string;created_at:string;last_used_at:string|null;skip_second:boolean;current:boolean;current_skipped:boolean}
type Operation={kind:'add'}|{kind:'rename'|'switch'|'remove';key:KeyInfo}

export function Passkeys({user}:{user:User}){
  const {refresh,toast,broadcast}=useDN7()
  const {data,error,reload}=useData<Items<KeyInfo>>('account/passkeys')
  const [op,set]=useState<Operation>()
  const action=useAction()
  const pending=useRef<AbortController|null>(null)
  useEffect(()=>()=>pending.current?.abort(),[])
  const count=data?.items.length??user.passkeys
  function open(operation?:Operation){action.clear();set(operation)}
  function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    if(!op||pending.current)return
    const {password,otp,label}=formObject(e.currentTarget)
    const auth={password,otp}
    void action.run(async()=>{
      const controller=new AbortController()
      pending.current=controller
      const {signal}=controller
      try{
        if(op.kind==='add'){
          requirePasskey('create')
          const challenge=await api('account/passkeys/start',auth,signal)
          const credential=await deviceCredential('create',challenge.options,signal)
          if(signal.aborted)return
          await api('account/passkeys/finish',{ticket:challenge.ticket,credential,label},signal)
        }else{
          const {key,kind}=op
          const reply=await api('account/passkeys/'+(kind==='remove'?'remove':'update'),
            {...auth,id:key.id,...(kind==='switch'?{skip_second:!key.skip_second}:kind==='rename'?{label}:{})},signal)
          if(reply.signed_out){broadcast('logout');location.replace('/');return}
        }
        open();reload();broadcast('profile');await refresh();toast(tr('通行密钥设置已更新'))
      }finally{pending.current=null}
    })
  }
  const removing=op?.kind==='remove'
  const disabling=op?.kind==='switch'&&op.key.skip_second
  const exits=removing&&op.key.current||disabling&&op.key.current_skipped
  return <>
    <Setting title={tr("通行密钥")} icon={<KeyRound/>} description={tr("使用面容、指纹或设备 PIN 登录")} action={count>=10?tr('已达 10 把上限'):tr('添加')} go={count>=10?undefined:()=>open({kind:'add'})}/>
    {error&&<Notice>{error} <button type="button" className="text-btn" onClick={reload}>{tr("重试")}</button></Notice>}
    {data?.items.map(k=><div key={k.id} className="passkey-row">
      <div className="between"><strong>{k.label}</strong><div className="actions">
        <button type="button" className="text-btn" onClick={()=>open({kind:'rename',key:k})}>{tr("重命名")}</button>
        <button type="button" className="text-btn negative" onClick={()=>open({kind:'remove',key:k})}>{tr("移除")}</button>
      </div></div>
      <small>{tr("添加于")} {date(k.created_at)} {tr("· 最近使用")} {k.last_used_at?date(k.last_used_at):tr('尚未使用')}</small>
      <label className="check"><input type="checkbox" role="switch" checked={k.skip_second} disabled={!user.totp_enabled} onChange={()=>open({kind:'switch',key:k})}/>{tr("使用这把通行密钥登录时免二次验证")}</label>
      <small>{user.totp_enabled?tr('同步到其他设备的同一把密钥沿用此设置。异常登录仍需验证。'):tr('请先设置验证器。')}</small>
    </div>)}
    {op&&<Dialog title={op.kind==='add'?tr('添加通行密钥'):op.kind==='rename'?tr('重命名通行密钥'):removing?tr('移除通行密钥'):disabling?tr('关闭免二次验证'):tr('开启免二次验证')} close={()=>{if(!action.busy)open()}}>
      <form className="stack" onSubmit={submit}>
        {op.kind==='add'||op.kind==='rename'?<Field label={tr("密钥名称")} name="label" required maxLength={48} defaultValue={op.kind==='rename'?op.key.label:''} placeholder={tr("例如，我的手机")}/>:<strong>{op.key.label}</strong>}
        {op.kind==='add'&&<p>{tr("添加后可直接使用通行密钥登录。免二次验证默认关闭。")}</p>}
        {removing&&<p>{tr("将退出使用这把密钥登录的会话。设备上的副本请在密钥管理器中删除。")}</p>}
        {disabling&&<p>{tr("将退出使用这把密钥免二次验证登录的会话。")}</p>}
        {op.kind==='switch'&&!disabling&&<p>{tr("同步到其他设备的同一把密钥沿用此设置。异常登录仍需验证。")}</p>}
        {exits&&<Notice>{tr("当前会话也将退出。")}</Notice>}
        <Verify user={user}/><Notice>{action.error}</Notice>
        <Submit busy={action.busy} kind={removing?'danger':'primary'}>{removing?tr('确认移除'):op.kind==='add'?tr('验证并添加'):tr('验证并保存')}</Submit>
      </form>
    </Dialog>}
  </>
}
