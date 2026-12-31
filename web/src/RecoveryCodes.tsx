import {tr} from './locale.ts'
import {useState,type FormEvent} from 'react'
import {Copy,Download,KeySquare} from 'lucide-react'
import {api,copy,formObject,useAction,useData,type User} from './api'
import {Dialog,Notice,Setting,Submit,Verify} from './ui'

export function CodeSheet({codes,done}:{codes:string[];done:()=>void}){
  const [copied,setCopied]=useState(false)
  const [confirm,setConfirm]=useState(false)
  const task=useAction()
  const text=codes.join('\n')
  function download(){
    const url=URL.createObjectURL(new Blob([text+'\n'],{type:'text/plain;charset=utf-8'}))
    const a=document.createElement('a')
    a.href=url;a.download=tr('DN7-ID-恢复码.txt');a.click()
    window.setTimeout(()=>URL.revokeObjectURL(url),3000)
  }
  return <Dialog title={tr("保存恢复码")} close={()=>setConfirm(true)}>
    <div className="stack">
      <p>{tr("只显示这一次。请离线保管，每个恢复码只能使用一次。")}</p>
      <div className="code-sheet" aria-label={tr("一次性恢复码")}>{codes.map(code=><code key={code}>{code}</code>)}</div>
      <div className="actions">
        <button type="button" className="secondary" onClick={()=>task.run(async()=>{await copy(text);setCopied(true)})}><Copy/>{copied?tr('已复制'):tr('全部复制')}</button>
        <button type="button" className="secondary" onClick={download}><Download/>{tr("下载文本")}</button>
      </div>
      <Notice>{task.error?tr('复制失败，请手动复制或下载。'):''}</Notice>
      {confirm&&<Notice>{tr("关闭后将无法再次查看。如未保存，请先复制或下载。")}</Notice>}
      <button type="button" className="primary" onClick={done}>{confirm?tr('确认关闭'):tr('我已保存')}</button>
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
      const r=await api('account/codes',v)
      setOpen(false);setCodes(r.codes);status.reload()
    })
  }
  const remaining=status.data?.remaining
  return <>
    <Setting title={tr("恢复码")} icon={<KeySquare/>}
      description={remaining===undefined?(status.error||tr('用于无法使用验证器的情况')):remaining===0?tr('暂无可用恢复码，建议立即生成'):tr('还可使用 ')+remaining+tr(' 次')}
      action={remaining===0?tr('生成'):tr('重新生成')} go={()=>{task.clear();setOpen(true)}}/>
    {open&&<Dialog title={tr("生成恢复码")} close={()=>{if(!task.busy)setOpen(false)}}>
      <form className="stack" onSubmit={issue}>
        <p>{tr("生成 10 个新的恢复码，旧恢复码会立即失效。")}</p>
        <Verify user={user}/><Notice>{task.error}</Notice>
        <Submit busy={task.busy}>{tr("验证并生成")}</Submit>
      </form>
    </Dialog>}
    {codes&&<CodeSheet codes={codes} done={()=>setCodes(undefined)}/>}
  </>
}
