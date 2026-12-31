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

function mount(t:TestContext,section:string,tab='',reply?:(url:URL)=>Response|Promise<Response>){
  const {body,doc}=setupHost(t)
  if(section==='groups'){
    const create=doc.createElement.bind(doc)
    Object.assign(doc,{getElementById:()=>null,createElement:(tag:string)=>{
      const el=create(tag)
      if(tag==='dialog')Object.assign(el,{showModal(){},close(){}})
      return el
    }})
  }
  const container=body.appendChild(doc.createElement('div'))
  const root=createRoot(container as unknown as HTMLElement)
  const user={id:10001,nickname:'Test',owner:true}
  const personal=section==='history'
  const route={path:(personal?'/account/':'/admin/')+section,search:tab?'?tab='+tab:'',revision:1}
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
  t.mock.method(globalThis,'fetch',(path:string)=>{
    const url=new URL(path,'http://localhost')
    requests.push(url)
    if(reply)return Promise.resolve(reply(url))
    const first=url.searchParams.get('page')==='1'
    const items=Array.from({length:first?20:1},(_,i)=>({
      id:String(first?i+1:21),username:'Example',action:'login',login:'user',state:'pending',kind:'notice'
    }))
    return Promise.resolve(Response.json({items,more:first}))
  })
  const render=()=>act(async()=>root.render(h(Context.Provider,{value:{session:{user}}},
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
