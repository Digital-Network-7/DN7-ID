// The only persisted value is a suppression marker. No IDs, cookies, tokens,
// proof challenges or receipts ever cross tabs. Backend session state wins.
type Status='unknown'|'pending'|'signed_out'|'signed_in'|'session_changed'
export type Snapshot=Readonly<{status:Status;paused:boolean}>
type Change=()=>void
const key='dn7-id:logout:v1'
const sessions=new WeakMap<Window,ReturnType<typeof create>>()
function create(host:Window){
  const listeners=new Set<Change>(),interrupts=new Set<Change>()
  let snapshot:Snapshot=Object.freeze({status:'unknown',paused:false})
  let generation=0
  let channel:BroadcastChannel|undefined
  const notify=(handlers:Set<Change>)=>{
    for(const fn of [...handlers])try{fn()}catch{/* Host code cannot block another subscriber. */}
  }
  function update(status:Status,outgoing=false){
    if(snapshot.status===status)return
    generation++
    snapshot=Object.freeze({status,paused:status==='pending'||status==='session_changed'})
    if(status!=='unknown')notify(interrupts)
    if(outgoing){
      try{
        if(snapshot.paused)host.localStorage.setItem(key,status)
        else host.localStorage.removeItem(key)
      }catch{/* Private browsing can disable storage. */}
      try{channel?.postMessage(status)}catch{/* Same-tab coordination remains available. */}
    }
    notify(listeners)
  }
  const refresh=()=>{
    try{
      const state=host.localStorage.getItem(key)
      if(state==='pending'||state==='session_changed')update(state)
      else if(snapshot.paused)update('unknown')
    }catch{/* Use in-memory state. */}
  }
  refresh()
  host.addEventListener('storage',e=>{if(e.key===key)refresh()})
  host.addEventListener('pageshow',refresh)
  try{
    if('BroadcastChannel' in host){
      channel=new (host.BroadcastChannel as typeof BroadcastChannel)(key)
      channel.onmessage=({data})=>{
        if(data==='pending'||data==='session_changed'||data==='signed_in'||data==='signed_out')update(data)
      }
    }
  }catch{/* Storage events are an independent fallback. */}
  const listen=(set:Set<Change>,fn:Change)=>{set.add(fn);return ()=>{set.delete(fn)}}
  return {
    subscribe:(fn:Change)=>listen(listeners,fn),
    interrupt:(fn:Change)=>listen(interrupts,fn),
    getSnapshot:()=>snapshot,
    publish:(status:Status)=>update(status,true),
    generation:()=>generation
  }
}
export function session(host:Window=window){
  let current=sessions.get(host)
  if(!current){current=create(host);sessions.set(host,current)}
  return current
}
