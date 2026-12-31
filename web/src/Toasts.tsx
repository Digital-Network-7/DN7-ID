import {createContext,useContext,useEffect,useLayoutEffect,useRef,useState,type ReactNode} from 'react'
import {createPortal} from 'react-dom'
import {AlertCircle,AlertTriangle,CheckCircle2,Info} from 'lucide-react'

const lifetime={success:2500,info:3000,warning:5000,error:5000}
const icons={success:CheckCircle2,info:Info,warning:AlertTriangle,error:AlertCircle}
export type ToastKind=keyof typeof lifetime
type Action={label:string;run:()=>void}
type Item={text:string;kind:ToastKind;action?:Action;expires:number}
type Feedback={
  toast:(text:string,kind?:ToastKind,action?:Action)=>()=>void
  attachDialog:(dialog:HTMLDialogElement,path:readonly string[])=>()=>void
}

const noop=()=>()=>{}
const ToastContext=createContext<Feedback>({toast:noop,attachDialog:dialog=>{dialog.showModal();return ()=>dialog.close()}})
export const useToasts=()=>useContext(ToastContext)

type Layer={dialog:HTMLDialogElement;path:readonly string[];focus?:HTMLElement;scroll:number}

// Keep the live regions and their actions mounted when a native dialog makes
// the rest of the document inert. Only the active layer owns the backdrop.
function modalStack(host:HTMLElement,home:{current:HTMLElement|null}){
  const layers:Layer[]=[]
  const move=(target:HTMLElement|null)=>{
    if(!target||host.parentNode===target)return
    if(host.isConnected&&target.isConnected&&'moveBefore' in target&&typeof target.moveBefore==='function')target.moveBefore(host,null)
    else{host.parentNode?.removeChild(host);target.appendChild(host)}
  }
  const attachDialog=(dialog:HTMLDialogElement,path:readonly string[])=>{
    // Child layout effects run before the parent when both first mount.
    const before=layers.findIndex(item=>item.path.includes(path[path.length-1]))
    const layer={dialog,path,scroll:0}
    const previous=layers.at(-1)
    if(before<0&&previous){
      const active=document.activeElement
      previous.focus=active&&previous.dialog.contains(active)?active as HTMLElement:undefined
      previous.scroll=previous.dialog.scrollTop
      previous.dialog.close()
    }
    if(before>=0)layers.splice(before,0,layer)
    else{
      layers.push(layer)
      dialog.showModal()
      move(dialog)
    }
    return ()=>{
      const index=layers.indexOf(layer)
      if(index===-1)return
      layers.splice(index,1)
      if(index!==layers.length)return
      dialog.close()
      const next=layers.at(-1)
      if(next&&next.dialog.isConnected!==false){
        next.dialog.showModal()
        if(next.focus&&next.dialog.contains(next.focus))next.focus.focus({preventScroll:true})
        next.dialog.scrollTop=next.scroll
      }
      move(next?.dialog??home.current)
    }
  }
  return {attachDialog,mount:()=>move(layers.at(-1)?.dialog??home.current)}
}

const entered=new WeakSet<HTMLElement>()
function enter(node:HTMLDivElement|null){
  if(!node||entered.has(node))return
  entered.add(node)
  if(window.matchMedia?.('(prefers-reduced-motion: reduce)').matches)return
  node.animate?.([
    {opacity:0,transform:'translateY(calc(-100% - 16px))'},
    {offset:.66,opacity:1,transform:'translateY(3px)'},
    {opacity:1,transform:'translateY(0)'}
  ],{duration:350,easing:'ease-out'})
}

function renderItem({text,kind,action}:Item){
  const Icon=icons[kind]
  return <div key={text} ref={enter} className="toast" data-kind={kind}>
    <Icon size={19} aria-hidden="true"/><span>{text}</span>
    {action&&<button type="button" onClick={action.run}>{action.label}</button>}
  </div>
}

export function ToastProvider({children}:{children:ReactNode}){
  const [items,setItems]=useState<Item[]>([])
  const home=useRef<HTMLDivElement>(null)
  const [host]=useState(()=>document.createElement('div'))
  const [layers]=useState(()=>modalStack(host,home))
  useLayoutEffect(()=>{
    layers.mount()
    return ()=>{host.parentNode?.removeChild(host)}
  },[host,layers])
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
    attachDialog:layers.attachDialog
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

  const stack=<div className="toasts">
    <div role="alert" aria-atomic="false">{items.filter(i=>i.kind==='warning'||i.kind==='error').map(renderItem)}</div>
    <div role="status" aria-atomic="false">{items.filter(i=>i.kind==='info'||i.kind==='success').map(renderItem)}</div>
  </div>
  return <ToastContext.Provider value={feedback}>
    {children}
    <div ref={home} style={{display:'contents'}}/>
    {createPortal(stack,host)}
  </ToastContext.Provider>
}
