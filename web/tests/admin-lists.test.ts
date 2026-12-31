import {after,test,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {createServer} from 'vite'
import {setupHost,type Host} from './host.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Context}=await server.ssrLoadModule('/src/api.ts')
const {RouteContext}=await server.ssrLoadModule('/src/router.ts')
const {default:Admin}=await server.ssrLoadModule('/src/Admin.tsx')
const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')

function text(el:Host):string{return el.textContent+el.children.map(text).join('')}

function mount(t:TestContext,section:string,tab='',reply?:(url:URL,init:RequestInit)=>Response|Promise<Response>,path?:string,operator=false){
  const {body,doc}=setupHost(t)
  if(section==='groups'||path){
    const create=doc.createElement.bind(doc)
    Object.assign(doc,{getElementById:()=>null,createElement:(tag:string)=>{
      const el=create(tag)
      if(tag==='dialog')Object.assign(el,{showModal(){},close(){}})
      return el
    }})
  }
  const container=body.appendChild(doc.createElement('div'))
  const root=createRoot(container as unknown as HTMLElement)
  const user={id:10001,nickname:'Test',system_admin:!operator,operator,totp_enabled:true}
  const personal=section==='history'
  const route={path:path??(personal?'/account/':'/admin/')+section,search:tab?'?tab='+tab:'',revision:1}
  const requests:URL[]=[]
  let bottom:(()=>void)|undefined
  class Observer{
    signal:()=>void
    constructor(callback:(entries:{isIntersecting:boolean}[])=>void){
      this.signal=()=>callback([{isIntersecting:true}])
    }
    observe(){bottom=this.signal}
    disconnect(){if(bottom===this.signal)bottom=undefined}
  }
  Object.assign(globalThis,{IntersectionObserver:Observer})
  t.after(()=>{Reflect.deleteProperty(globalThis,'IntersectionObserver')})
  t.mock.method(globalThis,'fetch',(path:string,init:RequestInit)=>{
    const url=new URL(path,'http://localhost')
    requests.push(url)
    if(reply)return Promise.resolve(reply(url,init))
    const first=url.searchParams.get('page')==='1'
    const items=Array.from({length:first?20:1},(_,i)=>({
      id:String(first?i+1:21),username:'Example',action:'login',login:'user',state:'pending',kind:'notice'
    }))
    return Promise.resolve(Response.json({items,more:first}))
  })
  const render=()=>act(async()=>root.render(h(Context.Provider,{value:{session:{user},toast:()=>{}}},
    h(RouteContext.Provider,{value:route},h(personal?Account:Admin,{user,section})))))
  const end=()=>{assert.ok(bottom);return bottom}
  const rows=()=>container.all('tbody')[0]?.children.length??
    container.all('main')[0].all('div').find(el=>el.attrs.get('class')==='card')?.children.length
  return {requests,render,rows,end,container,observing:()=>!!bottom,close:()=>act(()=>root.unmount())}
}

for(const [section,tab,path,view] of [
  ['users','','users',''],['records','','audit','auth'],['security','events','audit','security'],
  ['security','appeals','appeals',''],['security','jobs','jobs',''],['security','manual','jobs','manual']
]){
  test('admin '+section+' '+tab+' appends at the bottom and stops at the last batch',async t=>{
    const list=mount(t,section,tab)
    await list.render()
    assert.equal(list.requests.length,1)
    assert.equal(list.requests[0].searchParams.get('page_size'),'20')
    assert.equal(list.requests[0].searchParams.get('cursor'),'start')
    assert.equal(list.rows(),20)
    assert.equal(list.container.all('button').some(b=>b.textContent==='下一页'),false)
    const trigger=list.end()
    await act(async()=>{trigger();trigger()})
    assert.equal(list.rows(),21)
    assert.equal(list.requests.length,2)
    for(const [i,url] of list.requests.entries()){
      assert.equal(url.pathname,'/api/v1/admin/'+path)
      assert.equal(url.searchParams.get('view')||'',view)
      assert.equal(url.searchParams.get('page'),String(i+1))
      assert.equal(url.searchParams.get('page_size'),'20')
    }
    assert.equal(list.observing(),false)
    await list.close()
  })
}

test('overview shows one event even when a previous server sends a longer list',async t=>{
  const list=mount(t,'overview','',()=>Response.json({users:1,apps:2,sessions:3,alerts:0,trend:[],
    recent:['test.latest','test.previous'].map((action,id)=>({action,id,at:'2026-01-01T00:00:00Z'}))}))
  await list.render()
  const main=list.container.all('main')[0]
  assert.match(text(main),/test\.latest/)
  assert.doesNotMatch(text(main),/test\.previous/)
  assert.ok(main.all('a').some(a=>a.attrs.get('href')==='/admin/audit'))
  await list.close()
})

test('the overview labels both historical and current system administrator recovery events',async t=>{
  for(const [action,label] of [
    ['maintenance.owner_requested','申请恢复系统管理员账号'],
    ['maintenance.system_admin_requested','申请恢复系统管理员账号'],
    ['maintenance.owner_failed','系统管理员账号恢复验证失败'],
    ['maintenance.system_admin_failed','系统管理员账号恢复验证失败'],
  ]){
    const list=mount(t,'overview','',()=>Response.json({users:1,apps:2,sessions:3,alerts:0,trend:[],
      recent:[{action,id:3,at:'2026-01-01T00:00:00Z'}]}))
    try{
      await list.render()
      const page=text(list.container.all('main')[0])
      assert.ok(page.includes(label),action)
      assert.ok(!page.includes(action))
    }finally{await list.close()}
  }
})

test('group creation needs only a name and details show its UUID',async t=>{
  const id='1ceaa141-9e95-4ead-8e1a-5e3a9249f88e'
  const list=mount(t,'groups','',url=>Response.json(url.pathname.endsWith('/groups')?
    {items:[{id,name:'设计组',members:0,apps:0}]}:{items:[],apps:[]}))
  await list.render()
  const button=(name:string)=>list.container.all('button').find(b=>text(b).includes(name))!
  await act(async()=>button('设计组').fire('click'))
  assert.ok(text(list.container.all('main')[0]).includes(id))
  for(const label of ['改名','创建身份组']){
    await act(async()=>button(label).fire('click'))
    const dialog=list.container.all('dialog')[0]
    assert.deepEqual(dialog.all('input').map(i=>(i as Host&{name:string}).name),['name'])
    await act(async()=>dialog.all('button')[0].fire('click'))
  }
  await list.close()
})

test('sensitive actions wait for separate verification and retry only the original request',async t=>{
  const original=globalThis.FormData
  const fields={password:'fixture',otp:'123456'}
  Object.assign(globalThis,{FormData:class {entries(){return Object.entries(fields)}}})
  t.after(()=>Object.assign(globalThis,{FormData:original}))
  const calls:[string,unknown][]=[]
  let verified=false
  const list=mount(t,'records','',(url,init)=>{
    if(init.method==='GET')return Response.json({items:[{id:10,at:new Date().toISOString(),action:'login'}]})
    const path=url.pathname.split('/').at(-1)!
    calls.push([path,JSON.parse(String(init.body))])
    if(path==='verify'){
      if(fields.otp==='123456')return Response.json({error:'invalid_credentials',message:'验证方式无效'},{status:401})
      verified=true
      return Response.json({unlocked_until:Date.now()/1000+300})
    }
    if(!verified)return Response.json({error:'admin_verification_required',message:'请先验证管理员身份'},{status:401})
    return Response.json({value:'192.0.2.1'})
  },'/admin/records')
  await list.render()
  const click=()=>act(async()=>list.container.all('button').find(b=>text(b)==='查看')!.fire('click'))
  const dialog=()=>list.container.all('dialog').at(-1)!
  await click()
  assert.match(text(dialog()),/5 分钟/)
  assert.deepEqual(dialog().all('input').map(i=>Reflect.get(i,'name')),['password','otp'])
  await act(async()=>dialog().all('button')[0].fire('click'))
  const reveal=['reveal',{id:10,kind:'ip'}]
  assert.deepEqual(calls,[reveal])
  await click()
  const submit=()=>act(async()=>dialog().all('form')[0].fire('submit'))
  await submit()
  assert.match(text(dialog()),/验证方式无效/)
  assert.deepEqual(calls,[reveal,reveal,['verify',{...fields}]])
  fields.otp='654321'
  await submit()
  assert.deepEqual(calls.slice(3),[['verify',fields],reveal])
  assert.equal(list.container.all('dialog').length,0)
  assert.match(text(list.container),/192\.0\.2\.1/)
  await list.close()
})

test('built-in groups validate staff changes and lock only the last system administrator',async t=>{
  const system='1ceaa141-9e95-4ead-8e1a-5e3a9249f88e'
  const operator='18550a48-6a59-4edd-af6c-f84121c4b107'
  const original=globalThis.FormData
  const fields={reason:'role change',password:'sample',otp:'123456'}
  Object.assign(globalThis,{FormData:class {entries(){return Object.entries(fields)}}})
  t.after(()=>Object.assign(globalThis,{FormData:original}))
  const updates:unknown[]=[]
  const list=mount(t,'groups','',(url,init)=>{
    if(url.pathname.endsWith('/groups'))return Response.json({items:[
      {id:system,name:'系统管理员',builtin:true,members:1,apps:0},
      {id:operator,name:'DN7-ID 管理员',builtin:true,members:1,apps:0},
    ]})
    if(url.pathname.endsWith('/member')){updates.push(JSON.parse(String(init.body)));return Response.json({ok:true})}
    return Response.json({apps:[],items:url.pathname.endsWith(system)?[
      {id:10001,nickname:'阿东',locked:true,expires_at:null}
    ]:[{id:10002,nickname:'小林',locked:false,expires_at:'2099-04-01T00:00:00Z'}]})
  })
  await list.render()
  const main=list.container.all('main')[0]
  const choose=async(name:string)=>act(async()=>main.all('button').find(b=>text(b).includes(name))!.fire('click'))
  const row=(name:string)=>main.all('div').find(el=>el.attrs.get('class')==='setting'&&text(el).includes(name))!
  const inputs=()=>list.container.all('dialog')[0].all('input').map(i=>(i as Host&{name:string}).name)
  await choose('系统管理员')
  assert.match(text(row('阿东')),/至少保留一名系统管理员/)
  assert.equal(row('阿东').all('button').length,0)
  await choose('添加成员')
  assert.deepEqual(inputs().sort(),['otp','password','reason','uid'])
  await act(async()=>list.container.all('dialog')[0].all('button')[0].fire('click'))
  await choose('DN7-ID 管理员')
  assert.match(text(row('小林')),/2099/)
  const actions=row('小林').all('button')
  assert.deepEqual(actions.map(text),['修改期限','移除'])
  await act(async()=>actions[1].fire('click'))
  const dialog=list.container.all('dialog')[0]
  assert.match(text(dialog),/小林/)
  assert.deepEqual(inputs().sort(),['otp','password','reason'])
  await act(async()=>dialog.all('form')[0].fire('submit'))
  assert.deepEqual(updates,[{id:operator,user_id:10002,remove:true,expires_at:null,...fields}])
  await list.close()
})

test('operator never mounts restricted console sections even on a direct visit',async t=>{
  for(const section of ['groups','settings','apps']){
    const list=mount(t,section,'',undefined,undefined,true)
    await list.render()
    assert.deepEqual(list.requests,[])
    await list.close()
  }
})
test('operator console renders a limited overview and no links to privileged operations',async t=>{
  const list=mount(t,'overview','',()=>Response.json({users:14,today:1,active:3,banned:2,pending:1,
    trend:[{day:'12/30',registered:2,count:10}],recent:[]}),undefined,true)
  await list.render()
  const page=text(list.container)
  assert.doesNotMatch(page,/应用管理|身份组|启用应用|接入应用|注销处理|投递失败|系统设置|NaN/)
  assert.match(page,/今日注册/)
  assert.match(page,/今日活跃/)
  assert.match(page,/账号申诉/)
  assert.ok(list.container.all('a').some(el=>el.attrs.get('href')==='/admin/security'))
  assert.ok(list.container.all('main')[0].all('a').some(el=>el.attrs.get('href')==='/admin/security'&&text(el).includes('安全中心')))
  assert.match(page,/技术文档/)
  assert.ok(!list.container.all('a').some(a=>/\/admin\/(?:apps|settings|groups)|tab=(?:manual|jobs)/.test(a.attrs.get('href')??'')))
  await list.close()
})

for(const tab of ['jobs','manual']){
  test('operator security tab cannot even load '+tab,async t=>{
    const list=mount(t,'security',tab,()=>Response.json({items:[{id:123,action:'login',ip:'10.0.0.*'}]}),undefined,true)
    await list.render()
    assert.deepEqual(list.requests.map(url=>url.pathname),['/api/v1/admin/audit'])
    const page=text(list.container)
    assert.doesNotMatch(page,/通知投递|注销处理|查看/)
    assert.match(page,/10\.0\.0\.\*/)
    await list.close()
  })
}
test('operator risk events omit policy requests and quota releases',async t=>{
  const list=mount(t,'risk','',()=>Response.json({items:['quota','cooldown'].map((reason,id)=>({
    id,reason,action:'register',result:'blocked',until:'2099-04-01T00:00:00Z',
  }))}),undefined,true)
  await list.render()
  assert.deepEqual(list.requests.map(url=>url.pathname),['/api/v1/admin/risk/events'])
  assert.doesNotMatch(text(list.container),/放行一次|编辑策略/)
  assert.match(text(list.container),/解除限制/)
  await list.close()
})
test('operator user details limit profile and device actions and require reasons',async t=>{
  const original=globalThis.FormData
  Object.assign(globalThis,{FormData:class {entries(){return [['reason','moderation']]}}})
  t.after(()=>Object.assign(globalThis,{FormData:original}))
  const commands:unknown[]=[]
  const list=mount(t,'users','',(url,init)=>{
    if(url.pathname.endsWith('/change')){commands.push(JSON.parse(String(init.body)));return Response.json({ok:true})}
    return Response.json({user:{id:10002,nickname:'用户',username:'new',mfa:true,avatar:'avatar',
      email:'s***@example.invalid',sessions:[{id:'session-ref',browser:'Safari',os:'Mac'}],created_at:'2026-04-01T00:00:00Z'}})
  },'/admin/users/10002',true)
  await list.render()
  const main=list.container.all('main')[0]
  const find=(label:string)=>main.all('button').find(b=>text(b)===label)!
  assert.doesNotMatch(text(main),/身份组|修改昵称|查看|移交|上传头像/)
  assert.match(text(main),/邮箱已验证/)
  assert.match(text(main),/重置昵称/)
  assert.match(text(main),/恢复默认头像/)
  assert.equal(main.all('input').length,0)
  await act(async()=>find('退出此设备').fire('click'))
  const dialog=list.container.all('dialog')[0]
  assert.match(text(dialog),/操作原因/)
  await act(async()=>dialog.all('form')[0].fire('submit'))
  assert.deepEqual(commands,[{action:'exit',id:10002,sid:'session-ref',reason:'moderation',until:null}])
  await list.close()
})
test('operators cannot unban accounts banned by another administrator',async t=>{
  const list=mount(t,'users','',()=>Response.json({user:{id:10002,nickname:'用户',username:'new',banned:true,can_unban:false,
    until:'2099-01-01T00:00:00Z',sessions:[],created_at:'2026-04-01T00:00:00Z'}}),'/admin/users/10002',true)
  await list.render()
  assert.doesNotMatch(text(list.container),/解除封禁/)
  await list.close()
})

test('operator appeal review protects app names, requires a reason for rejection and permits approval',async t=>{
  const original=globalThis.FormData
  Object.assign(globalThis,{FormData:class {entries(){return [['reason','inconsistent evidence']]}}})
  t.after(()=>Object.assign(globalThis,{FormData:original}))
  const decisions:unknown[]=[]
  const item={id:'case-z',user_id:10002,login:'user-z',state:'pending',contact:'s***@example.invalid',
    verified_contact:true,proof:'code',score:90,possible:100,unlocked_until:Date.now()/1000+3600,
    evidence:{apps:{score:20,possible:20,selected:['PrivateApp']}}}
  const list=mount(t,'security','appeals',(url,init)=>{
    if(url.pathname.endsWith('/view'))return Response.json(item)
    if(url.pathname.endsWith('/decide')){decisions.push(JSON.parse(String(init.body)));return Response.json({ok:true})}
    return Response.json({items:[item]})
  },'/admin/security',true)
  try{
    await list.render()
    const button=(name:string)=>list.container.all('button').find(b=>text(b).includes(name))!
    await act(async()=>button(item.login).fire('click'))
    const review=list.container.all('dialog')[0]
    assert.doesNotMatch(text(review),/PrivateApp/)
    assert.match(text(review),/邮箱已验证/)
    assert.match(text(review),/同意/)
    await act(async()=>button('拒绝').fire('click'))
    assert.equal(decisions.length,0)
    assert.match(text(review),/操作原因/)
    await act(async()=>review.all('form')[0].fire('submit'))
    assert.deepEqual(decisions,[{id:'case-z',decision:'deny',verified:false,reason:'inconsistent evidence'}])
  }finally{await list.close()}
})

test('operation log still has its own page controls',async t=>{
  const list=mount(t,'audit')
  await list.render()
  assert.equal(list.requests[0].searchParams.has('page_size'),false)
  assert.equal(list.requests[0].searchParams.has('cursor'),false)
  assert.equal(list.observing(),false)
  assert.ok(list.container.all('button').some(b=>b.textContent==='下一页'))
  await list.close()
})

test('a new search discards an in-flight batch and preserves the submitted filter on scroll',async t=>{
  const term='甲 & 乙+1'
  const original=globalThis.FormData
  Object.assign(globalThis,{FormData:class {get(){return term}}})
  t.after(()=>{globalThis.FormData=original})
  let complete!:(r:Response)=>void
  const late=new Promise<Response>(done=>{complete=done})
  const list=mount(t,'records','',url=>{
    const page=url.searchParams.get('page')
    if(!url.searchParams.get('q')&&page==='2')return late
    return Response.json({items:[{id:page,action:'login'}],more:page==='1',next_cursor:page==='1'?(url.searchParams.has('q')?'filtered':'initial'):null})
  })
  await list.render()
  await act(async()=>list.end()())
  const form=list.container.all('form')[0]
  assert.equal(form.all('button')[0].textContent,'查询')
  await act(async()=>form.fire('submit'))
  await act(async()=>{complete(Response.json({items:[{id:9}],more:false}))})
  assert.equal(list.rows(),1)
  await act(async()=>list.end()())
  assert.equal(list.rows(),2)
  assert.deepEqual(list.requests.map(u=>u.searchParams.get('cursor')),['start','initial','start','filtered'])
  assert.deepEqual(list.requests.map(u=>[u.searchParams.get('page'),u.searchParams.get('q')||'']),
    [['1',''],['2',''],['1',term],['2',term]])
  await list.close()
})

test('retry keeps visible rows and a repeated batch after new inserts does not end the list',async t=>{
  let fail=true
  const list=mount(t,'users','',url=>{
    const page=url.searchParams.get('page')
    if(page==='2'&&fail){
      fail=false
      return Response.json({error:'busy'},{status:503})
    }
    return Response.json({items:page==='3'?[{id:2},{id:3}]:[{id:1},{id:2}],more:page!=='3',next_cursor:'after-'+page})
  })
  await list.render()
  await act(async()=>list.end()())
  assert.equal(list.rows(),2)
  assert.equal(list.observing(),false)
  const retry=list.container.all('button').find(el=>el.textContent==='重新加载')
  assert.ok(retry)
  await act(async()=>retry.fire('click'))
  assert.equal(list.rows(),2)
  assert.ok(list.observing())
  await act(async()=>list.end()())
  assert.equal(list.rows(),3)
  assert.equal(list.observing(),false)
  assert.deepEqual(list.requests.map(url=>url.searchParams.get('page')),['1','2','2','3'])
  assert.deepEqual(list.requests.map(url=>url.searchParams.get('cursor')),['start','after-1','after-1','after-2'])
  await list.close()
})

test('manual queue continues from its last sort key even when completed entries disappear',async t=>{
  const tasks=Array.from({length:21},(_,i)=>({id:String(i+1),product:'Desk',name:'task-'+(i+1)}))
  const list=mount(t,'security','manual',url=>{
    const first=url.searchParams.get('page')==='1'
    const after=url.searchParams.get('cursor')
    const items=first?tasks.slice(0,20):after==='end-of-20'?tasks.filter(r=>Number(r.id)>20):tasks.slice(20)
    return Response.json({items,more:first,next_cursor:first?'end-of-20':null})
  })
  await list.render()
  assert.equal(list.rows(),20)
  tasks.shift()
  await act(async()=>list.end()())
  const lastVisible=list.container.all('strong').some(el=>el.textContent.endsWith('task-21'))
  await list.close()
  assert.ok(lastVisible)
  assert.equal(list.requests[1].searchParams.get('cursor'),'end-of-20')
})

test('personal history does not display the same event twice when a newer one arrives',async t=>{
  const rows=Array.from({length:31},(_,i)=>({action:'login',detail:{browser:'SampleApp'+(i+1)}}))
  const list=mount(t,'history','',url=>{
    const first=url.searchParams.get('page')==='1'
    const start=first?0:url.searchParams.get('cursor')==='after-30'?31:30
    return Response.json({items:rows.slice(start,start+30),more:first,next_cursor:first?'after-30':null})
  })
  await list.render()
  rows.unshift({action:'login',detail:{browser:'new'}})
  await act(async()=>list.end()())
  const names=list.container.all('small').map(el=>el.textContent).filter(name=>name.startsWith('SampleApp'))
  await list.close()
  assert.deepEqual(names,Array.from({length:31},(_,i)=>'SampleApp'+(i+1)))
  assert.equal(list.requests[0].searchParams.get('cursor'),'start')
  assert.equal(list.requests[1].searchParams.get('cursor'),'after-30')
})
