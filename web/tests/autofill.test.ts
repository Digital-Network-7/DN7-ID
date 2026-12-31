import {after,test} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {renderToStaticMarkup as render} from 'react-dom/server'
import {createServer} from 'vite'
import {setupHost} from './host.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Field,OTP,Verify}=await server.ssrLoadModule('/src/ui.tsx')
const {Evidence}=await server.ssrLoadModule('/src/Appeal.tsx')
const inputs=(html:string)=>html.match(/<input\b[^>]*>/g)??[]

test('explicit credential IDs bind their labels and typing does not alter account names',()=>{
  const markup=render(h(Field,{label:'Account',name:'login',id:'signin-username',autoComplete:'username webauthn'}))
  assert.match(markup,/for="signin-username"/)
  assert.match(markup,/id="signin-username"/)
  assert.match(markup,/autocomplete="username webauthn"/i)
  assert.match(markup,/autocapitalize="none"/i)
  assert.match(markup,/autocorrect="off"/i)
  assert.match(markup,/spellcheck="false"/i)
})

test('only new passwords advertise generation rules, without a UTF-16 length limit',()=>{
  const markup=(autoComplete:string)=>render(h(Field,{type:'password',label:'Password',autoComplete}))
  const [fresh]=inputs(markup('new-password'))
  assert.ok(fresh)
  assert.match(fresh,/passwordrules="minlength: 6; maxlength: 128;"/)
  assert.doesNotMatch(fresh,/\smaxlength=/i)
  const current=markup('current-password')
  assert.doesNotMatch(current,/passwordrules/i)
  assert.match(current,/type="button"/)
})

test('showing an autofilled password preserves its field and leaves the input edge to extensions',async t=>{
  const {doc,body}=setupHost(t)
  const box=body.appendChild(doc.createElement('div'))
  const root=createRoot(box as unknown as HTMLElement)
  await act(()=>root.render(h(Field,{id:'current-password',type:'password',label:'Password',name:'password',autoComplete:'current-password'})))
  const [input]=box.all('input')
  const [button]=box.all('button')
  assert.notEqual(button.parentNode,input.parentNode)
  assert.equal(button.attrs.get('aria-controls'),'current-password')
  input.value='demo'
  for(const type of ['text','password']){
    await act(()=>button.fire('click'))
    assert.equal(box.all('input')[0],input)
    assert.equal(Reflect.get(input,'type')??input.attrs.get('type'),type)
    assert.equal(input.value,'demo')
  }
  await act(()=>root.unmount())
})

test('verification indicates the signed-in account without submitting or guessing a username',()=>{
  const verify=(username?:string)=>inputs(render(h(Verify,{user:{username,totp_enabled:true}})))
  const [account,password,otp]=verify('ExampleUser')
  assert.ok(account&&password&&otp)
  assert.match(account,/autocomplete="username"/i)
  assert.match(account,/value="ExampleUser"/)
  assert.match(account,/readonly/i)
  assert.match(account,/hidden/)
  assert.doesNotMatch(account,/\sname=/)
  assert.match(password,/autocomplete="current-password"/i)
  assert.match(otp,/autocomplete="one-time-code"/i)
  assert.equal(verify().length,2)
})

test('bootstrap, recovery codes and historical passwords request exclusion from credential managers',()=>{
  const historical=inputs(render(h(Evidence))).find(tag=>tag.includes('name="retired0"'))
  assert.ok(historical)
  const sensitive=['bootstrap','recovery_code'].map(name=>inputs(render(h(Field,{name,label:'Secret',type:'password'})))[0])
  for(const field of [...sensitive,historical]){
    assert.ok(field)
    assert.match(field,/autocomplete="off"/i)
    assert.match(field,/data-1p-ignore="true"/)
    assert.match(field,/data-bwignore="true"/)
    assert.match(field,/data-lpignore="true"/)
  }
  assert.doesNotMatch(render(h(Field,{label:'Password',name:'password',type:'password',autoComplete:'current-password'})),/data-(1p-ignore|bwignore|lpignore)/)
})

test('a single OTP field accepts formatted codes, retains leading zeros and never extracts or submits guesses',async t=>{
  const {doc,body}=setupHost(t)
  const box=body.appendChild(doc.createElement('div'))
  const root=createRoot(box as unknown as HTMLElement)
  let submitted=false
  await act(()=>root.render(h('form',{onSubmit:()=>{submitted=true}},h(OTP,{name:'email_code'}))))
  const fields=box.all('input')
  assert.equal(fields.length,1)
  const input=fields[0]
  assert.equal(input.attrs.get('pattern'),'[0-9]{6}')
  assert.equal(input.attrs.get('inputMode')??input.attrs.get('inputmode'),'numeric')
  assert.ok(!input.attrs.has('maxLength')&&!input.attrs.has('maxlength'))
  const edit=async (value:string,inputType:string)=>{
    input.value=value
    const event=Object.assign(new Event('input',{bubbles:true}),{inputType})
    await act(()=>{input.dispatchEvent(event)})
    return input.value
  }
  for(const mode of ['insertFromPaste','insertReplacementText']){
    for(const code of ['012345',' 012 345 ','012-345','012\u202f345','012\u2011345']){
      assert.equal(await edit(code,mode),'012345')
    }
    for(const value of ['登录验证','code 012345','0123456','0123-456','012345 extra','012345 654321']){
      assert.equal(await edit(value,mode),'')
    }
  }
  for(const value of ['0','01','012','0123','01234','012345','01234','']){
    assert.equal(await edit(value,'insertText'),value)
  }
  input.value='01'
  let selected=false
  Object.assign(input,{select:()=>{selected=true}})
  const paste=Object.assign(new Event('paste',{bubbles:true,cancelable:true}),{clipboardData:{getData:()=> '012-345'}})
  await act(()=>{input.dispatchEvent(paste)})
  if(!paste.defaultPrevented)await edit((selected?'':input.value)+'012-345','insertFromPaste')
  assert.equal(input.value,'012345')
  assert.equal(submitted,false)
  await act(()=>root.unmount())
})
