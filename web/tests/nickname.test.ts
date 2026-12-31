import {after,test} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {createServer} from 'vite'
import {setupHost} from './host.ts'
import {validateRegistration} from '../src/rules.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Context}=await server.ssrLoadModule('/src/api.ts')
const {RouteContext}=await server.ssrLoadModule('/src/router.ts')
const {AuthFields}=await server.ssrLoadModule('/src/Auth.tsx')
const {ProfileEditor}=await server.ssrLoadModule('/src/Account.tsx')
const {default:Admin}=await server.ssrLoadModule('/src/Admin.tsx')

const valid=['夜','🌊'.repeat(21),'🌊'.repeat(40),'  '+'山'.repeat(39)+'🌊  ','青 空']
const invalid=['　 ','山'.repeat(41),'🌊'.repeat(41),'山'.repeat(39)+'🌊河','a\u0001b','broken\ud800']

test('registration checks trimmed Unicode scalar counts before sending the form',()=>{
  const validate=(name:string)=>validateRegistration('Example7',name,'example','example',true)
  for(const name of valid)assert.equal(validate(name),'')
  for(const name of invalid)assert.ok(validate(name))
})

for(const mode of ['register','profile','admin']){
  test(mode+' accepts forty emoji and blocks overlong input without splitting pasted text',async t=>{
    const {body,doc}=setupHost(t)
    const create=doc.createElement.bind(doc)
    Object.assign(doc,{getElementById:()=>null,createElement:(tag:string)=>{
      const element=create(tag)
      if(tag==='dialog')Object.assign(element,{showModal(){},close(){}})
      return element
    }})
    const user={id:30123,nickname:'青空',username:'Example7',sessions:[]}
    t.mock.method(globalThis,'fetch',async()=>Response.json({user}))
    const view=mode==='register'?h(AuthFields,{mode}):mode==='profile'?
      h(ProfileEditor,{user,close:()=>{},updated:()=>{}}):
      h(RouteContext.Provider,{value:{path:'/admin/users/30123',search:'',revision:1}},h(Admin,{user:{...user,system_admin:true},section:'users'}))
    const container=body.appendChild(doc.createElement('div'))
    const root=createRoot(container as unknown as HTMLElement)
    await act(async()=>root.render(h(Context.Provider,{value:{session:{user}}},view)))
    if(mode==='admin'){
      const edit=container.all('button').find(el=>el.textContent==='修改昵称')
      assert.ok(edit)
      await act(()=>edit.fire('click'))
    }
    const field=container.all('input').find(el=>Reflect.get(el,'name')==='nickname'||el.attrs.get('name')==='nickname')
    assert.ok(field)
    const limit=Number(field.attrs.get('maxLength')??field.attrs.get('maxlength')??Infinity)
    const pattern=field.attrs.get('pattern')
    const matches=pattern?new RegExp(pattern,'v'):undefined
    let message=''
    Object.assign(field,{setCustomValidity:(error:string)=>{message=error}})
    for(const text of [...valid,...invalid,valid[2]]){
      field.value=text
      await act(()=>field.fire('input'))
      assert.equal(field.value,text)
      assert.equal(text.length<=limit&&!message,valid.includes(text))
      if(matches)assert.equal(matches.test(text),valid.includes(text))
    }
    await act(()=>root.unmount())
  })
}
