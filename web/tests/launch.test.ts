import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import {switchArea,releasePage,checkingLogin, createLaunchGate, enteringPage, pageFailed, startPage, syncPage, takeHandoff, saveHandoff} from '../src/launch.ts'

test('a fast page stays covered for 1200 ms from the start of the animation', t=>{
  t.mock.timers.enable({apis:['setTimeout']})
  let reveals=0
  const gate=createLaunchGate(0,()=>reveals++)
  gate.ready()
  t.mock.timers.tick(1199)
  assert.equal(reveals,0)
  t.mock.timers.tick(1)
  assert.equal(reveals,1)
  gate.ready()
  gate.hold()()
  t.mock.timers.tick(3000)
  assert.equal(reveals,1)
})

test('the shell, session and concurrent first-page data share a single minimum', t=>{
  t.mock.timers.enable({apis:['setTimeout']})
  let visible=false
  const gate=createLaunchGate(230,()=>{visible=true})
  const devices=gate.hold(), recent=gate.hold()
  gate.ready()
  t.mock.timers.tick(700)
  devices(); devices()
  t.mock.timers.tick(2000)
  assert.equal(visible,false)
  recent()
  t.mock.timers.tick(0)
  assert.equal(visible,true)
})

test('a late task can replace the previous task in the same React commit', t=>{
  t.mock.timers.enable({apis:['setTimeout']})
  let reveals=0
  const gate=createLaunchGate(1300,()=>reveals++)
  gate.ready()
  const page=gate.hold()
  t.mock.timers.tick(12)
  page()
  const account=gate.hold()
  t.mock.timers.tick(100)
  assert.equal(reveals,0)
  account()
  t.mock.timers.tick(0)
  assert.equal(reveals,1)
})

test('a failed or replaced launch cannot later hide the retry message', t=>{
  t.mock.timers.enable({apis:['setTimeout']})
  let reveals=0
  const gate=createLaunchGate(0,()=>reveals++)
  const waiting=gate.hold()
  gate.ready()
  gate.stop()
  waiting()
  t.mock.timers.tick(30000)
  assert.equal(reveals,0)
})

function tab(){
  const data=new Map<string,string>()
  return {data,getItem:(key:string)=>data.get(key)??null,setItem:(key:string,value:string)=>data.set(key,value),
    removeItem:(key:string)=>{data.delete(key)}}
}

test('successful local login carries only elapsed time once across the redirect', t=>{
  t.mock.timers.enable({apis:['setTimeout']})
  const storage=tab()
  saveHandoff(storage,100000)
  assert.deepEqual([...storage.data.values()],['100000'])
  const elapsed=takeHandoff(storage,'navigate',100850)
  assert.equal(elapsed,850)
  assert.equal(takeHandoff(storage,'navigate',100850),null)
  assert.equal(storage.data.size,0)
  let revealed=false
  const gate=createLaunchGate(elapsed!,()=>{revealed=true})
  gate.ready()
  t.mock.timers.tick(349)
  assert.equal(revealed,false)
  t.mock.timers.tick(1)
  assert.equal(revealed,true)
})

test('reload, back/forward and stale or unavailable tab storage cannot extend a login handoff',()=>{
  for(const [type,started] of [['reload',99000],['back_forward',99000],['navigate',1],['navigate',100100],['navigate',NaN]] as const){
    const storage=tab()
    saveHandoff(storage,started)
    assert.equal(takeHandoff(storage,type,100000),null)
    assert.equal(storage.data.size,0)
  }
  function unavailable():never{throw new Error('storage unavailable')}
  const storage={getItem:unavailable,setItem:unavailable,removeItem:unavailable}
  assert.doesNotThrow(()=>saveHandoff(storage,90000))
  assert.equal(takeHandoff(storage,'navigate',100000),null)
})

test('HTML has an accessible launch screen hidden until the navigation is classified',async()=>{
  const file=(name:string)=>readFile(new URL('../'+name,import.meta.url),'utf8')
  const html=await file('index.html')
  assert.match(html,/id="dn7-launch" hidden/)
  assert.match(html,/role="status"/)
  assert.doesNotMatch(html,/id="root" inert/)
  assert.match(html,/\/mark\.svg/)
  assert.match(html,/重新加载/)
  const css=await file('src/launch.css')
  assert.match(css,/prefers-reduced-motion\s*:\s*reduce/)
  assert.match(css,/prefers-color-scheme\s*:\s*dark/)
  assert.doesNotMatch(css,/url\(["']?https?:/)
})

test('login gives quick errors back to the form, holds slow checks, and hands the screen to the next page',t=>{
  t.mock.timers.enable({apis:['setTimeout','Date'],now:100000})
  const root=Object.assign(new EventTarget(),{inert:false})
  const flags=new Set<string>()
  const screen={
    hidden:true,style:{setProperty(){}},
    setAttribute:(key:string)=>flags.add(key),removeAttribute:(key:string)=>flags.delete(key)
  }
  const status={textContent:''}
  const elements:Record<string,unknown>={root,'dn7-launch':screen,'dn7-phase':status}
  const storage=tab()
  // Plain state objects only. No DOM renderer, credentials, or network requests.
  Object.assign(globalThis,{window:{sessionStorage:storage},document:{getElementById:(id:string)=>elements[id]}})
  t.after(()=>{Reflect.deleteProperty(globalThis,'document');Reflect.deleteProperty(globalThis,'window')})
  let readyEvents=0
  root.addEventListener('dn7-ready',()=>readyEvents++)

  const quick=checkingLogin()
  t.mock.timers.tick(110)
  quick()
  t.mock.timers.tick(2000)
  assert.equal(screen.hidden,true)
  assert.equal(root.inert,false)
  assert.equal(readyEvents,0)

  const slow=checkingLogin()
  t.mock.timers.tick(180)
  assert.equal(root.inert,true)
  assert.equal(screen.hidden,false)
  assert.equal(status.textContent,'正在验证登录信息')
  t.mock.timers.tick(4000)
  assert.match(status.textContent,/请稍候/)
  slow()
  t.mock.timers.tick(0)
  assert.equal(readyEvents,1)
  assert.equal(root.inert,false)
  assert.equal(screen.hidden,true)
  assert.equal(storage.data.size,0)

  const submit=checkingLogin()
  t.mock.timers.tick(180)
  const started=Date.now()
  t.mock.timers.tick(620)
  enteringPage('/account/')
  submit()
  assert.equal(status.textContent,'正在打开账号中心')
  assert.deepEqual([...storage.data.values()],[String(started)])
  t.mock.timers.tick(900)
  assert.equal(screen.hidden,false)
  assert.equal(root.inert,true)
  assert.equal(readyEvents,1)

  t.mock.method(performance,'getEntriesByType',()=>[{type:'navigate'}])
  startPage('/account/')
  pageFailed()
  t.mock.timers.tick(30000)
  assert.equal(takeHandoff(storage,'navigate',Date.now()),null)
  assert.equal(flags.has('data-error'),true)
  assert.match(status.textContent,/加载失败/)
  assert.equal(screen.hidden,false)
  assert.equal(readyEvents,1)
})

test('internal navigation stays interactive immediately, even across full document loads',t=>{
  t.mock.timers.enable({apis:['setTimeout','Date'],now:100000})
  const storage=tab()
  const root=Object.assign(new EventTarget(),{inert:false})
  let shown=0
  const screen={
    set hidden(value:boolean){if(!value)shown++},
    style:{setProperty(){}},setAttribute(){},removeAttribute(){}
  }
  const elements:Record<string,unknown>={root,'dn7-launch':screen,'dn7-phase':{textContent:''}}
  let type='navigate'
  t.mock.method(performance,'getEntriesByType',()=>[{type}])
  Object.assign(globalThis,{window:{sessionStorage:storage,history:{length:1}},document:{getElementById:(id:string)=>elements[id]}})
  t.after(()=>{Reflect.deleteProperty(globalThis,'document');Reflect.deleteProperty(globalThis,'window')})
  Object.assign(window,{top:{},self:{}})
  startPage('/docs')
  assert.equal(shown,0,'the embedded guide does not run the full page animation')
  assert.equal(root.inert,false)
  Object.assign(window,{top:window.self})
  startPage('/')
  assert.equal(shown,1)
  assert.equal(root.inert,true)
  pageFailed()
  root.inert=false
  shown=0
  for(const path of ['/account/','/account/security','/admin/risk','/admin/apps','/docs','/register','/forgot','/']){
    startPage(path)
    assert.equal(root.inert,false,path)
    assert.equal(shown,0,path)
  }
  type='back_forward'
  startPage('/account/')
  t.mock.timers.tick(5000)
  assert.equal(shown,0)
  assert.equal(root.inert,false)
  // Restoring the page from the back/forward cache still rechecks the session.
  let reloads=0
  Object.assign(globalThis,{location:{reload:()=>reloads++}})
  t.after(()=>{Reflect.deleteProperty(globalThis,'location')})
  syncPage()
  assert.equal(reloads,1)
  type='reload'
  startPage('/account/')
  assert.equal(shown,0)
  assert.equal(root.inert,false)
  // Only that one automatic reload is exempt. A manual refresh must animate.
  startPage('/account/')
  assert.equal(shown,1)
  assert.equal(root.inert,true)
  pageFailed()
  root.inert=false
  shown=0
  type='navigate'
  saveHandoff(storage,Date.now()-460)
  startPage('/account/')
  assert.equal(shown,1)
  assert.equal(root.inert,true)
  pageFailed()
})

test('workspace changes share the launch gate and never reveal on a superseded commit',t=>{
  t.mock.timers.enable({apis:['setTimeout','Date'],now:100000})
  const root=Object.assign(new EventTarget(),{inert:false})
  const status={textContent:''},screen={hidden:true,style:{setProperty(){}},removeAttribute(){}}
  const elements:Record<string,unknown>={root,'dn7-launch':screen,'dn7-phase':status}
  Object.assign(globalThis,{document:{getElementById:(id:string)=>elements[id]}})
  t.after(()=>Reflect.deleteProperty(globalThis,'document'))
  switchArea(null,1)
  assert.equal(screen.hidden,true)
  switchArea('admin',2)
  assert.match(status.textContent,/管理后台/)
  t.mock.timers.tick(400)
  switchArea('admin',3)
  releasePage('stale',2)
  t.mock.timers.tick(1300)
  assert.equal(root.inert,true)
  releasePage('ready',3)
  t.mock.timers.tick(1)
  assert.equal(root.inert,false)
  switchArea('account',4)
  assert.match(status.textContent,/账号中心/)
  releasePage('ready',4)
  t.mock.timers.tick(1199)
  assert.equal(screen.hidden,false)
  t.mock.timers.tick(2)
  assert.equal(screen.hidden,true)
  switchArea('admin',5)
  releasePage('failed',5,true)
  assert.equal(root.inert,false)
  switchArea('admin',6)
  switchArea(null,7)
  assert.equal(root.inert,false)
})

test('disabled or read-only tab storage does not lock later navigations',t=>{
  const view={history:{length:3},sessionStorage:{...tab(),setItem(){throw new Error('read only')}}}
  function rejectScreen():never{throw new Error('no loading screen expected')}
  Object.assign(globalThis,{window:view,document:{getElementById:rejectScreen}})
  t.after(()=>{Reflect.deleteProperty(globalThis,'document');Reflect.deleteProperty(globalThis,'window')})
  t.mock.method(performance,'getEntriesByType',()=>[{type:'navigate'}])
  startPage('/admin/')
  Object.defineProperty(view,'sessionStorage',{get(){throw new Error('blocked')}})
  startPage('/admin/risk')
})
