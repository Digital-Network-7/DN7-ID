import {createContext,useContext,useEffect,useState,type ReactNode} from 'react'
import {createPortal} from 'react-dom'
import {AlertCircle,AlertTriangle,CheckCircle2,Info} from 'lucide-react'

const lifetime={success:2500,info:3000,warning:5000,error:5000}
const icons={success:CheckCircle2,info:Info,warning:AlertTriangle,error:AlertCircle}
export type ToastKind=keyof typeof lifetime
type Action={label:string;run:()=>void}
type Item={text:string;kind:ToastKind;action?:Action;expires:number}
type Feedback={
  toast:(text:string,kind?:ToastKind,action?:Action)=>()=>void
  attachDialog:(dialog:HTMLDialogElement)=>()=>void
}

const noop=()=>()=>{}
const ToastContext=createContext<Feedback>({toast:noop,attachDialog:noop})
export const useToasts=()=>useContext(ToastContext)

function renderItem({text,kind,action}:Item){
  const Icon=icons[kind]
  return <div key={text} className="toast" data-kind={kind}>
    <Icon size={19} aria-hidden="true"/><span>{text}</span>
    {action&&<button type="button" onClick={action.run}>{action.label}</button>}
  </div>
}

export function ToastProvider({children}:{children:ReactNode}){
  const [items,setItems]=useState<Item[]>([])
  const [dialogs,setDialogs]=useState<HTMLDialogElement[]>([])
  const [feedback]=useState<Feedback>(()=>({
    toast(text,kind='success',action){
      const item={text,kind,action,expires:action?Infinity:Date.now()+lifetime[kind]}
      setItems(previous=>{
        if(previous.some(i=>i.text===text)){
          return previous.map(i=>i.text!==text||i.action&&!action?i:item)
        }
        return [...previous.filter(i=>i.action),item,...previous.filter(i=>!i.action)].slice(0,3)
      })
      return ()=>setItems(previous=>previous.filter(i=>i!==item))
    },
    // Only the topmost native modal is interactive, including its descendants.
    attachDialog(dialog){
      setDialogs(previous=>[...previous,dialog])
      return ()=>setDialogs(previous=>previous.filter(d=>d!==dialog))
    }
  }))
  useEffect(()=>{
    const next=Math.min(...items.map(i=>i.expires))
    if(!Number.isFinite(next))return
    const timer=setTimeout(()=>{
      const now=Date.now()
      setItems(previous=>previous.filter(i=>i.expires>now))
    },Math.max(0,next-Date.now()))
    return ()=>clearTimeout(timer)
  },[items])

  const host=dialogs.at(-1)
  const stack=<div className="toasts">
    <div role="alert" aria-atomic="false">{items.filter(i=>i.kind==='warning'||i.kind==='error').map(renderItem)}</div>
    <div role="status" aria-atomic="false">{items.filter(i=>i.kind==='info'||i.kind==='success').map(renderItem)}</div>
  </div>
  return <ToastContext.Provider value={feedback}>
    {children}
    {host?createPortal(stack,host):stack}
  </ToastContext.Provider>
}
