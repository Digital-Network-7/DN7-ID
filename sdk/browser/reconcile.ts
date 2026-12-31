import {signingOut} from './logout.ts'
import {isTag,session} from './state.ts'
import {call,Failure,resultError,type Endpoint,type Data} from './transport.ts'

// All instances in one window share a login. A newer check or a local
// transition supersedes an earlier response even for a non-abortable adapter.
const reads=new WeakMap<Window,AbortController>()

export function reconcile(host:Window,endpoint?:Endpoint){
  const bus=session(host)
  let destroyed=false,active:AbortController|undefined
  async function read():Promise<Data>{
    if(destroyed)return {status:'cancelled'}
    if(!endpoint)return {status:'configuration_required'}
    if(signingOut(host))return {status:'busy'}
    const generation=bus.generation()
    reads.get(host)?.abort()
    const controller=new AbortController()
    active=controller
    reads.set(host,controller)
    const stale=()=>destroyed||controller.signal.aborted||bus.generation()!==generation||signingOut(host)
    try{
      const {status,logout_tag:tag}=await call(endpoint,{},controller.signal)
      if(stale())return {status:'cancelled'}
      if(status!=='signed_in'&&status!=='signed_out'&&status!=='pending'&&status!=='session_changed')
        throw new Failure('invalid_response')
      if(status==='pending'&&tag!==undefined&&!isTag(tag))throw new Failure('invalid_response')
      // An unchanged pending result need not repeat the marker. Only a
      // continuing pending state can retain one, never a subsequent login.
      const marker=status==='pending'?(isTag(tag)?tag:bus.pendingTag()):undefined
      bus.publish(status,marker)
      return {status:'complete'}
    }catch(error){
      return stale()?{status:'cancelled'}:{status:'failed',...resultError(error)}
    }finally{
      if(active===controller)active=undefined
      if(reads.get(host)===controller)reads.delete(host)
    }
  }
  return {read,destroy(){destroyed=true;active?.abort()}}
}
