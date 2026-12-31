import {frames,type FrameOptions} from './frame.ts'
import {custom} from './custom.ts'
import {logout,type Confirm,type Logout} from './logout.ts'
import {session} from './state.ts'
import {version,wire} from './protocol.ts'
import {resultError} from './transport.ts'

type Options=FrameOptions&Logout
type ReactHooks={
  useState:<T>(initial:T)=>[T,(next:T)=>void]
  useEffect:(setup:()=>void|(()=>void),deps:readonly unknown[])=>void
  useSyncExternalStore:<T>(subscribe:(fn:()=>void)=>()=>void,getSnapshot:()=>T,getServerSnapshot:()=>T)=>T
}
export function install(host:Window){
  const create=frames(host)
  function init(options:Options){
    const bus=session(host)
    let frame:ReturnType<typeof create>|undefined
    let destroyed=false
    const widget=()=>{
      if(destroyed)throw new Error('DN7 ID instance was destroyed')
      return frame??=create(options)
    }
    const signout=(confirm:Confirm={})=>destroyed?Promise.resolve({status:'cancelled'}):logout({...options,...confirm})
    return Object.freeze({
      silent:()=>widget().init({silent:true}),
      login:()=>widget().login(),
      register:()=>widget().register(),
      officialLogout:()=>widget().logout(),
      logout:signout,
      retryLogout:()=>destroyed?Promise.resolve({status:'cancelled'}):logout(options,true),
      subscribe:bus.subscribe,getSnapshot:bus.getSnapshot,
      close:()=>frame?.close(),
      destroy:()=>{destroyed=true;frame?.destroy()}
    })
  }
  // React is injected by the host, so the classic script never ships a
  // duplicate copy of React. Instances are created only after commit.
  function react(React:ReactHooks){
    function useDN7ID(options:Options){
      const [client,setClient]=React.useState<ReturnType<typeof init>|null>(null)
      React.useEffect(()=>{
        const instance=init(options)
        setClient(instance)
        return ()=>instance.destroy()
      },[options])
      return client
    }
    function useSession(){
      const bus=session(host)
      return React.useSyncExternalStore(bus.subscribe,bus.getSnapshot,bus.getSnapshot)
    }
    function useCustomLogin(options:Parameters<typeof custom>[0]|null){
      const [form,setForm]=React.useState<ReturnType<typeof custom>|null>(null)
      React.useEffect(()=>{
        if(!options){setForm(null);return}
        const instance=custom(options)
        setForm(instance)
        return ()=>instance.destroy()
      },[options])
      return form
    }
    return Object.freeze({useDN7ID,useSession,useCustomLogin})
  }
  const sdk=Object.freeze({init,create,custom,logout,retryLogout:(options:Logout)=>logout(options,true),
    react,version,protocol:wire.protocol,error:resultError})
  Object.defineProperty(host,'DN7ID',{value:sdk,configurable:true})
  return sdk
}
// The online entry is deliberately unversioned and revalidated by the browser.
if(typeof window!=='undefined'&&typeof HTMLScriptElement!=='undefined'&&document.currentScript instanceof HTMLScriptElement&&
  document.currentScript.src==='https://id.dn7.cn/dn7-id.js')install(window)
