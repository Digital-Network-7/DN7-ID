// The optional suffix is an independent, non-authorizing random marker.
// No user IDs, session keys, credentials or receipts cross application tabs.
type Status='unknown'|'pending'|'signed_out'|'signed_in'|'session_changed'
export type Snapshot=Readonly<{status:Status;paused:boolean}>
type Change=()=>void
const key='dn7-id:logout:v1'
const change=key+':change'
export const isTag=(v:unknown):v is string=>typeof v==='string'&&/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/.test(v)
const sessions=new WeakMap<Window,ReturnType<typeof create>>()
function create(host:Window){
  const listeners=new Set<Change>(),interrupts=new Set<Change>()
  let snapshot:Snapshot=Object.freeze({status:'unknown',paused:false})
  let generation=0,tag:string|undefined
  let channel:BroadcastChannel|undefined
  const notify=(handlers:Set<Change>)=>{
    for(const fn of [...handlers])try{fn()}catch{/* Host code cannot block another subscriber. */}
  }
  function update(status:Status,outgoing=false,marker?:string){
    // Two consecutive sign-ins can represent different accounts.
    if(snapshot.status===status&&status!=='signed_in'&&tag===marker)return
    generation++
    tag=status==='pending'&&isTag(marker)?marker:undefined
    snapshot=Object.freeze({status,paused:status==='pending'||status==='session_changed'})
    if(outgoing){
      const value=tag?'pending:'+tag:status
      try{
        if(snapshot.paused)host.localStorage.setItem(key,value)
        else {
          host.localStorage.removeItem(key)
          // Storage-only peers also need a signal when no pending key existed.
          if(!channel&&(status==='signed_in'||status==='signed_out')){
            host.localStorage.setItem(change,status)
            host.localStorage.removeItem(change)
          }
        }
      }catch{/* Private browsing can disable storage. */}
      try{channel?.postMessage(value)}catch{/* Same-tab coordination remains available. */}
    }
    if(status!=='unknown')notify(interrupts)
    notify(listeners)
  }
  function receive(value:unknown){
    if(value==='pending'||value==='session_changed'||value==='signed_in'||value==='signed_out')update(value)
    else if(typeof value==='string'&&value.startsWith('pending:')&&isTag(value.slice(8)))update('pending',false,value.slice(8))
  }
  const refresh=()=>{
    try{
      const state=host.localStorage.getItem(key)
      if(state)receive(state)
      else if(snapshot.paused)update('unknown')
    }catch{/* Use in-memory state. */}
  }
  refresh()
  host.addEventListener('storage',e=>{
    if(e.key===key||e.key===null)refresh()
    if(e.key===change&&(e.newValue==='signed_in'||e.newValue==='signed_out')){
      try{if(!host.localStorage.getItem(key))receive(e.newValue)}catch{/* Never clear pending on a storage error. */}
    }
  })
  host.addEventListener('pageshow',refresh)
  try{
    if('BroadcastChannel' in host){
      channel=new (host.BroadcastChannel as typeof BroadcastChannel)(key)
      channel.onmessage=({data})=>receive(data)
    }
  }catch{/* Storage events are an independent fallback. */}
  const listen=(set:Set<Change>,fn:Change)=>{set.add(fn);return ()=>{set.delete(fn)}}
  return {
    subscribe:(fn:Change)=>listen(listeners,fn),
    interrupt:(fn:Change)=>listen(interrupts,fn),
    getSnapshot:()=>snapshot,
    publish:(status:Status,marker?:string)=>update(status,true,marker),
    pendingTag:()=>tag,
    generation:()=>generation
  }
}
export function session(host:Window=window){
  let current=sessions.get(host)
  if(!current){current=create(host);sessions.set(host,current)}
  return current
}
