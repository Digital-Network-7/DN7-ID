import {tr} from './locale.ts'
import {useLayoutEffect} from 'react'

const minimum=1200
const handoffKey='dn7-launch-at'
const visitKey='dn7-tab-visit'
type Tab=Pick<Storage,'setItem'|'getItem'|'removeItem'>

// The minimum runs alongside the actual work. The initial hold covers session
// lookup and Suspense until the page has committed, including its child effects.
export function createLaunchGate(elapsed:number,reveal:()=>void){
  let pending=0,finished=false,minimumMet=false
  let commit:ReturnType<typeof setTimeout>|undefined
  const timer=setTimeout(()=>{
    minimumMet=true
    finish()
  },Math.max(0,minimum-elapsed))
  function stop(){
    finished=true
    clearTimeout(timer)
    clearTimeout(commit)
  }
  function finish(){
    if(finished||pending||!minimumMet)return
    stop()
    reveal()
  }
  function hold(){
    if(finished)return ()=>{}
    pending++
    let held=true
    return ()=>{
      if(!held||finished)return
      held=false
      // A replacement task may mount during the same commit.
      if(--pending===0&&minimumMet){
        clearTimeout(commit)
        commit=setTimeout(finish,0)
      }
    }
  }
  return {hold,ready:hold(),stop}
}

function currentTab(){
  try{return window.sessionStorage}catch{return undefined}
}
export function saveHandoff(tab:Tab|undefined,started:number){
  try{tab?.setItem(handoffKey,String(started))}catch{/* Storage is optional. */}
}
export function takeHandoff(tab:Tab|undefined,type:string,now:number){
  try{
    const value=tab?.getItem(handoffKey)
    if(!value)return null
    tab?.removeItem(handoffKey)
    const age=now-Number(value)
    return type==='navigate'&&Number.isSafeInteger(age)&&age>=0&&age<30000?age:null
  }catch{return null}
}

type Screen={
  started:number
  gate:ReturnType<typeof createLaunchGate>
  phase:(message:string)=>void
  stop:()=>void
}
let active:Screen|undefined
let initial:Screen|undefined
let crossing:number|undefined

function reveal(){
  document.getElementById('dn7-launch')!.hidden=true
  const root=document.getElementById('root')!
  root.inert=false
  active=initial=undefined
  crossing=undefined
  root.dispatchEvent(new Event('dn7-ready'))
}

// Start in the navigation handler, before session revalidation. Only the
// winning revision may release this hold, including during popstate races.
export function switchArea(target:'admin'|'account'|null,revision:number){
  if(crossing!==undefined){
    initial?.stop()
    if(!target){reveal();return}
  }else if(!target||active)return
  crossing=revision
  initial=active=show(destination('/'+target))
}
export function releasePage(message:string,revision:number,failed=false){
  if(crossing!==undefined){
    if(crossing!==revision)return
    if(failed){initial?.stop();reveal();return}
  }
  initial?.phase(message)
  initial?.gate.ready()
}

function show(message:string,elapsed=0,continuing=false){
  const screen=document.getElementById('dn7-launch')!
  const root=document.getElementById('root')!
  const status=document.getElementById('dn7-phase')!
  const started=Date.now()-elapsed
  const phase=(text:string)=>{
    const label=Date.now()-started>=4000?text+' · '+tr('请稍候'):text
    if(status.textContent!==label)status.textContent=label
  }
  active?.stop()
  screen.hidden=false
  screen.removeAttribute('data-error')
  root.inert=true
  screen.style.setProperty('--dn7-offset',continuing?-elapsed+'ms':'0ms')
  phase(message)
  const slow=setTimeout(()=>{phase(message)},Math.max(0,4000-elapsed))
  const gate=createLaunchGate(elapsed,()=>{
    clearTimeout(slow)
    reveal()
  })
  return {
    started,gate,
    phase:(text:string)=>{message=text;phase(text)},
    stop:()=>{clearTimeout(slow);gate.stop()}
  }
}

// In-app routing keeps the current document. For full navigations across auth
// and public pages, remember only whether this tab has already entered.
function shouldLaunch(tab:Tab|undefined,type:string){
  let previous:string|null|undefined
  try{
    const value=tab?.getItem(visitKey)
    if(value!=='seen')tab?.setItem(visitKey,'seen')
    previous=value
  }catch{/* With storage disabled, use the navigation type and history length. */}
  if(type==='back_forward')return false
  if(type==='reload')return previous!=='sync'
  return previous===undefined?window.history.length<=1:previous===null
}

// Keep the original session recheck on a cache restore or a cross-tab state change.
export function syncPage(){
  try{currentTab()?.setItem(visitKey,'sync')}catch{/* The reload must still run. */}
  location.reload()
}

export function startPage(path:string){
  if(path==='/docs'&&window.self!==window.top)return
  const nav=performance.getEntriesByType('navigation')[0] as PerformanceNavigationTiming|undefined
  const type=nav?.type??'navigate'
  const tab=currentTab()
  const age=takeHandoff(tab,type,Date.now())
  const continuing=age!==null&&/^\/(account|admin|authorize)(\/|$)/.test(path)
  if(!shouldLaunch(tab,type)&&!continuing)return

  const message=path==='/docs'?tr('正在载入技术文档'):continuing?destination(path):tr('正在检查登录状态')
  initial=active=show(message,continuing?age:0,continuing)
  const screen=initial
  return ()=>{if(screen===initial&&crossing===undefined)screen.phase(tr(message))}
}

export function pageFailed(){
  initial?.stop()
  initial=active=undefined
  crossing=undefined
  const screen=document.getElementById('dn7-launch')!
  screen.setAttribute('data-error','')
  screen.hidden=false
  document.getElementById('dn7-phase')!.textContent=tr('页面加载失败，请检查网络后重试')
}

// Hooks registering after the first reveal (polling, search, pagination)
// never reopen this screen.
export function useInitialWait(waiting:boolean){
  useLayoutEffect(()=>{if(waiting)return initial?.gate.hold()},[waiting])
}

export function PageReady({message,revision=0,failed=false}:{message:string;revision?:number;failed?:boolean}){
  useLayoutEffect(()=>releasePage(message,revision,failed),[message,revision,failed])
  return null
}

// Let fast validation errors and OTP prompts stay in the form. If checking
// takes longer, give the user the full animation even before navigation.
export function checkingLogin(){
  let check:Screen|undefined
  const timer=setTimeout(()=>{check=active=show(tr('正在验证登录信息'))},180)
  return ()=>{
    clearTimeout(timer)
    check?.gate.ready()
  }
}
function destination(target:string){
  return target.startsWith('/authorize')?tr('正在继续应用登录'):
    target.startsWith('/admin')?tr('正在打开管理后台'):tr('正在打开账号中心')
}
export function enteringPage(target:string){
  const message=destination(target)
  const screen=active??(active=show(message))
  screen.phase(message)
  screen.gate.stop()
  saveHandoff(currentTab(),screen.started)
}
