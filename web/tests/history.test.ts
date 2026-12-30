import test from 'node:test'
import assert from 'node:assert/strict'
import {historyPath, historyReducer, initialHistory, watchHistoryEnd} from '../src/history.ts'

test('security history appends all four batches in order and ignores repeat triggers',()=>{
 let state=initialHistory
 const rows=Array.from({length:110},(_,i)=>({action:'authorization',at:String(110-i)}))
 for(const [index,size] of [30,30,30,20].entries()){
   if(index) state=historyReducer(state,{type:'load'})
   assert.equal(state.phase,'loading')
   assert.equal(state.page,index+1)
   assert.equal(historyReducer(state,{type:'load'}),state)
   const data={items:rows.slice(index*30,index*30+size),more:index<3}
   state=historyReducer(state,{type:'success',data})
   assert.equal(historyReducer(state,{type:'success',data}),state)
   assert.deepEqual(state.items,rows.slice(0,index*30+size))
 }
 assert.equal(state.phase,'done')
 assert.equal(historyReducer(state,{type:'load'}),state)
})

test('failure keeps all visible rows, retries the same page and stops on an empty result',()=>{
 const first=historyReducer(initialHistory,{type:'success',data:{items:[{action:'logout'}],more:true}})
 const loading=historyReducer(first,{type:'load'})
 const failed=historyReducer(loading,{type:'failure',error:'连接失败'})
 assert.equal(failed.phase,'error')
 assert.equal(failed.items,first.items)
 const retry=historyReducer(failed,{type:'load'})
 assert.equal(retry.page,2)
 assert.equal(retry.phase,'loading')
 assert.equal(retry.error,undefined)
 const done=historyReducer(retry,{type:'success',data:{items:[],more:true}})
 assert.equal(done.phase,'done')
 assert.deepEqual(done.items,first.items)
 const empty=historyReducer(initialHistory,{type:'success',data:{items:[],more:false}})
 assert.equal(empty.phase,'done')
 assert.deepEqual(empty.items,[])
})

test('the history marker loads only when near the end, at most once, and ignores stale callbacks',()=>{
 const marker={} as HTMLElement
 let notify!:(visible:boolean)=>void
 let calls=0
 let disconnected=false
 const original=Object.getOwnPropertyDescriptor(globalThis,'IntersectionObserver')
 class Observer {
   constructor(callback:(entries:{isIntersecting:boolean}[])=>void,options:IntersectionObserverInit){
     assert.match(options.rootMargin??'',/ [1-9][0-9]+px /)
     notify=visible=>callback([{isIntersecting:visible}])
   }
   observe(element:Element){assert.equal(element,marker)}
   disconnect(){disconnected=true}
 }
 Object.defineProperty(globalThis,'IntersectionObserver',{configurable:true,value:Observer})
 try{
   const stop=watchHistoryEnd(marker,()=>{calls++})
   notify(false)
   assert.equal(calls,0)
   notify(true)
   notify(true)
   assert.equal(calls,1)
   stop()
   assert.equal(disconnected,true)
   const cancel=watchHistoryEnd(marker,()=>{calls++})
   cancel()
   notify(true)
   assert.equal(calls,1)
 }finally{
   if(original) Object.defineProperty(globalThis,'IntersectionObserver',original)
   else Reflect.deleteProperty(globalThis,'IntersectionObserver')
 }
})

test('security history keeps the exact search term across batches and drops it when cleared',()=>{
 assert.equal(historyPath(1,''),'account/history?page=1')
 assert.equal(historyPath(1,'  '),'account/history?page=1')
 const value='设置 & 退出+% #'
 for(const page of [1,2]){
   const path=new URL(historyPath(page,' '+value+' '),'https://example.org/')
   assert.equal(path.pathname,'/account/history')
   assert.deepEqual([...path.searchParams],[['page',String(page)],['q',value]])
 }
})
