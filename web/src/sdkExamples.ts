import {version} from '../../sdk/browser/protocol.ts'
export const runtime='https://id.dn7.cn/dn7-id.js'
export const registry='sparse+https://id.dn7.cn/sdk/cargo/'
export const snippet='<script defer src="'+runtime+'"></script>\n<script defer src="/auth.js"></script>'
export const cargoConfig='[registries.dn7]\nindex = "'+registry+'"'
export const cargoDependency='[dependencies]\ndn7-id-sdk = { registry = "dn7", version = "='+version+'", features = ["axum"] }'

export type Setup={mode:'silent'|'frame'|'custom';flavor:'js'|'react';path:string}
export const validPath=(path:string)=>path.length<=96&&/^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(path)
export function initializer({mode,flavor,path}:Setup){
  if(!validPath(path))throw new Error('路径只能使用同源目录')
  const base=`start: '${path}/start',\n  complete: '${path}/complete'`
  if(flavor==='react'){
    if(mode==='custom')return `import * as React from 'react'
const { useCustomLogin } = DN7ID.react(React)
const routes = {
  ${base}
}
export function LoginPanel() {
  const [verify, mount] = React.useState(null)
  const [state, render] = React.useState({status: 'idle'})
  const options = React.useMemo(() => verify
    ? { ...routes, verify, onChange: render }
    : null, [verify])
  const form = useCustomLogin(options)
  React.useEffect(() => { if (form) void form.init() }, [form])
  return <section>
    <div ref={mount} />
    <p role="status">{state.message || state.status}</p>
    <button type="button" disabled={state.status !== 'ready'}
      onClick={() => form?.passkey()}>用通行密钥登录</button>
  </section>
}`
    return `import * as React from 'react'
const { useDN7ID, useSession } = DN7ID.react(React)
const routes = {
  ${base}
}
export function Account() {
  const [container, mount] = React.useState(null)
  return <section>
    <div ref={mount} />
    {container && <LoginActions container={container} />}
  </section>
}
function LoginActions({container}) {
  const options = React.useMemo(() => ({...routes, container}), [container])
  const client = useDN7ID(options)
  const {status} = useSession()
  ${mode==='silent'?'React.useEffect(() => { if (client) void client.silent() }, [client])':"// 点击登录后再打开 ID 小窗"}
  return <section>
    <button type="button" onClick={() => client?.login()}>登录</button>
    <output>{status}</output>
  </section>
}`
  }
  if(mode==='custom')return `// 预留一个空容器 <div id="dn7-verify"></div>
const form = DN7ID.custom({
  ${base},
  verify: document.getElementById('dn7-verify'),
  onChange({status, message}) {
    if (status === 'complete') location.replace('/')
    // ready 时启用表单，second 和 mail_check 时显示验证码输入
  }
})
void form.init()
// SPA 卸载页面时调用 form.destroy()`
  return `// 预留一个空容器 <div id="dn7-window"></div>
const client = DN7ID.init({
  ${base},
  container: document.getElementById('dn7-window')
})
${mode==='silent'?"// 访客页静默检查，不打开弹窗\nvoid client.silent().then(({status}) => {\n  if (status === 'complete') window.dispatchEvent(new Event('app:signed-in'))\n})":"// 用户点击后打开 ID 小窗"}
document.querySelector('#login')?.addEventListener('click', () => {
  void client.login().then(({status}) => {
    if (status === 'complete') window.dispatchEvent(new Event('app:signed-in'))
  })
})
// SPA 卸载页面时调用 client.destroy()`
}
