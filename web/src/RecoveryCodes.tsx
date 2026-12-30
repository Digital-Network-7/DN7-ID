import {useState,type FormEvent} from 'react'
import {Copy,Download,KeySquare} from 'lucide-react'
import {api,copy,formObject,proof,useAction,useData,type User} from './api'
import {Dialog,Notice,Setting,Submit,Verify} from './ui'

export function CodeSheet({codes,done}:{codes:string[];done:()=>void}){
  const [copied,setCopied]=useState(false)
  const [confirm,setConfirm]=useState(false)
  const task=useAction()
  const text=codes.join('\n')
  function download(){
    const url=URL.createObjectURL(new Blob([text+'\n'],{type:'text/plain;charset=utf-8'}))
    const a=document.createElement('a')
    a.href=url;a.download='DN7-ID-恢复码.txt';a.click()
    window.setTimeout(()=>URL.revokeObjectURL(url),3000)
  }
  return <Dialog title="保存恢复码" close={()=>setConfirm(true)}>
    <div className="stack">
      <p>只显示这一次。请离线保管，每个恢复码只能使用一次。登录时先输入密码，再使用恢复码。</p>
      <div className="code-sheet" aria-label="一次性恢复码">{codes.map(code=><code key={code}>{code}</code>)}</div>
      <div className="actions">
        <button type="button" className="secondary" onClick={()=>task.run(async()=>{await copy(text);setCopied(true)})}><Copy/>{copied?'已复制':'全部复制'}</button>
        <button type="button" className="secondary" onClick={download}><Download/>下载文本</button>
      </div>
      <Notice>{task.error?'复制失败，请手动复制或下载。':''}</Notice>
      {confirm&&<Notice>关闭后将无法再次查看。如未保存，请先复制或下载。</Notice>}
      <button type="button" className="primary" onClick={done}>{confirm?'确认关闭':'我已保存'}</button>
    </div>
  </Dialog>
}
export function RecoverySetting({user}:{user:User}){
  const status=useData<{remaining:number}>('account/codes')
  const [open,setOpen]=useState(false)
  const [codes,setCodes]=useState<string[]>()
  const task=useAction()
  function issue(e:FormEvent<HTMLFormElement>){
    e.preventDefault()
    const v=formObject(e.currentTarget)
    void task.run(async()=>{
      const r=await api('account/codes',await proof(user,v))
      setOpen(false);setCodes(r.codes);status.reload()
    })
  }
  const remaining=status.data?.remaining
  return <>
    <Setting title="恢复码" icon={<KeySquare/>}
      description={remaining===undefined?(status.error||'用于无法使用验证器或安全密钥的情况'):remaining===0?'暂无可用恢复码，建议立即生成':'还可使用 '+remaining+' 次'}
      action={remaining===0?'生成':'重新生成'} go={()=>{task.clear();setOpen(true)}}/>
    {open&&<Dialog title="生成恢复码" close={()=>{if(!task.busy)setOpen(false)}}>
      <form className="stack" onSubmit={issue}>
        <p>生成 10 个新的恢复码，旧恢复码会立即失效。</p>
        <Verify user={user}/><Notice>{task.error}</Notice>
        <Submit busy={task.busy}>验证并生成</Submit>
      </form>
    </Dialog>}
    {codes&&<CodeSheet codes={codes} done={()=>setCodes(undefined)}/>}
  </>
}
