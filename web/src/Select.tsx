import {useId,useLayoutEffect,useRef,useState,type KeyboardEvent,type SelectHTMLAttributes} from 'react'
import {createPortal} from 'react-dom'
import {Check,ChevronDown} from 'lucide-react'
import './select.css'

type Props=Omit<SelectHTMLAttributes<HTMLSelectElement>,'multiple'|'size'>
type Choice={name:string;disabled:boolean}

export function menuPosition(r:Pick<DOMRect,'left'|'top'|'bottom'|'width'>,width:number,height:number,content:number){
  const below=height-r.bottom-14,above=r.top-14
  const up=below<Math.min(288,content)&&above>below
  const w=Math.min(Math.max(160,r.width),width-16)
  return {width:w,left:Math.max(8,Math.min(r.left,width-w-8)),
    top:up?'auto':r.bottom+6,bottom:up?height-r.top+6:'auto',
    maxHeight:Math.max(0,Math.min(288,up?above:below))} as const
}

// Keep the native select for FormData, form reset and constraint validation.
// The button and the list never duplicate values or submit the surrounding form.
export function Select({children,disabled,required,onChange,...props}:Props){
  const button=useRef<HTMLButtonElement>(null)
  const native=useRef<HTMLSelectElement>(null)
  const list=useRef<HTMLDivElement>(null)
  const search=useRef({term:'',at:0})
  const [current,setCurrent]=useState('')
  const [menuState,setMenuState]=useState<{items:Choice[];selected:number;target:HTMLElement}|null>(null)
  const [index,setIndex]=useState(-1)
  const [invalid,mark]=useState(false)
  const id=useId()
  const open=menuState!==null&&!disabled
  const close=()=>{setMenuState(null);setIndex(-1)}
  function read(){
    const el=native.current
    if(!el)return
    setCurrent(el.selectedOptions[0]?.text??'')
    if(el.validity.valid)mark(false)
  }
  useLayoutEffect(()=>{
    const el=native.current
    if(!el)return
    read()
    if(disabled)setMenuState(null)
    function reset(){queueMicrotask(()=>{if(native.current)read()})}
    el.form?.addEventListener('reset',reset)
    return ()=>el.form?.removeEventListener('reset',reset)
  },[props.value,children,disabled])
  function show(){
    const el=native.current,anchor=button.current
    if(disabled||!el||!anchor)return []
    search.current={term:'',at:0}
    const options=Array.from(el.options,o=>({name:o.text,disabled:o.disabled}))
    if(!options.length)return options
    // Keep the list inside the active dialog when the trigger is in one.
    setMenuState({items:options,selected:el.selectedIndex,target:anchor.closest('dialog')??anchor.ownerDocument.body})
    setIndex(el.selectedIndex)
    anchor.focus({preventScroll:true})
    return options
  }
  function pick(i:number){
    const el=native.current
    if(!el||i<0||disabled||!el.options[i]||el.options[i].disabled)return
    close()
    button.current?.focus({preventScroll:true})
    if(i!==el.selectedIndex){
      el.selectedIndex=i
      el.dispatchEvent(new Event('change',{bubbles:true}))
    }
  }
  function keyboard(e:KeyboardEvent<HTMLButtonElement>){
    if(e.key==='Tab'){if(open)close();return}
    if(e.key==='Escape'&&open){e.preventDefault();e.stopPropagation();close();return}
    if(e.altKey||e.ctrlKey||e.metaKey||e.nativeEvent.isComposing)return
    if(e.key==='Enter'||e.key===' '){
      e.preventDefault()
      if(open)pick(index);else show()
      return
    }
    const typed=e.key.length===1
    if(!typed&&!['ArrowDown','ArrowUp','Home','End'].includes(e.key))return
    e.preventDefault()
    const items=open?menuState.items:show()
    if(!items.length)return
    const direction=['ArrowUp','End'].includes(e.key)?-1:1
    const start=typed||e.key==='Home'?-1:e.key==='End'?items.length:open?index:(native.current?.selectedIndex??-1)
    if(typed){
      const now=Date.now()
      search.current={term:(now-search.current.at<800?search.current.term:'')+e.key.toLowerCase(),at:now}
    }
    for(let n=1;n<=items.length;n++){
      const i=(start+n*direction+items.length)%items.length
      if(!items[i].disabled&&(!typed||items[i].name.toLowerCase().includes(search.current.term))){setIndex(i);break}
    }
  }
  useLayoutEffect(()=>{
    if(!open)return
    const anchor=button.current,menu=list.current
    if(!anchor||!menu)return
    const place=()=>{
      const r=anchor.getBoundingClientRect()
      const p=menuPosition(r,document.documentElement.clientWidth,window.innerHeight,menu.scrollHeight+2)
      for(const [k,v] of Object.entries(p))menu.style.setProperty(k==='maxHeight'?'max-height':k,typeof v==='number'?v+'px':v)
    }
    const outside=(event:Event)=>{
      if(!menu.contains(event.target as Node)&&!anchor.contains(event.target as Node))close()
    }
    const scroll=(event:Event)=>{if(event.target!==menu)place()}
    place()
    document.addEventListener('pointerdown',outside,true)
    document.addEventListener('focusin',outside,true)
    window.addEventListener('scroll',scroll,true)
    window.addEventListener('resize',place)
    return ()=>{
      document.removeEventListener('pointerdown',outside,true)
      document.removeEventListener('focusin',outside,true)
      window.removeEventListener('scroll',scroll,true)
      window.removeEventListener('resize',place)
    }
  },[open])
  useLayoutEffect(()=>{
    const menu=list.current
    const row=menu?.children[index] as HTMLElement|undefined
    if(!menu||!row)return
    if(row.offsetTop<menu.scrollTop)menu.scrollTop=row.offsetTop
    if(row.offsetTop+row.offsetHeight>menu.scrollTop+menu.clientHeight)menu.scrollTop=row.offsetTop+row.offsetHeight-menu.clientHeight
  },[index,open])
  return <span className="choice">
    <button ref={button} type="button" className="choice-trigger" role="combobox" disabled={disabled}
      aria-expanded={open} aria-controls={open?id:undefined} aria-required={required} aria-invalid={invalid||undefined}
      aria-activedescendant={open&&index>=0?id+'-'+index:undefined} aria-label={props['aria-label']}
      onKeyDown={keyboard} onClick={()=>open?close():show()}>
      <span>{current}</span><ChevronDown size={16} aria-hidden/>
    </button>
    <select {...props} aria-hidden tabIndex={-1} ref={native} disabled={disabled} required={required}
      onChange={e=>{read();onChange?.(e)}} onInvalid={e=>{e.preventDefault();mark(true);button.current?.focus()}}>
      {children}
    </select>
    {open&&createPortal(<div className="choice-list" id={id} role="listbox" ref={list}
      onMouseDown={e=>e.preventDefault()}>
      {menuState.items.map((o,i)=><div key={i} role="option" id={id+'-'+i} aria-disabled={o.disabled}
        aria-selected={menuState.selected===i} data-focus={i===index}
        onClick={e=>{e.preventDefault();pick(i)}}>
        <span>{o.name}</span>{menuState.selected===i&&<Check size={16} aria-hidden/>}
      </div>)}
    </div>,menuState.target)}
  </span>
}
