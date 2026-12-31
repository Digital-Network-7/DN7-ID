import {debugHost} from '../../sdk/browser/debug.ts'
import {tr} from './locale.ts'

export function DebugTarget({callback}:{callback:string}){
  let local=false
  try{
    local=debugHost(new URL(callback).hostname)==='loopback'
  }catch{ /* An unreadable destination must never be described as this device. */ }
  return <section className="debug-target">
    <strong>{tr('登录回调地址')}</strong>
    <bdi dir="ltr">{callback}</bdi>
    {!local&&<strong role="alert">{tr('这是局域网地址，换个网络可能会连接到另一台设备。请确认当前网络和目标设备都可信后再登录。')}</strong>}
    <p>{tr('本地调试仅使用基础账号信息。退出调试应用不会退出 DN7 ID 或其他应用。')}</p>
  </section>
}
