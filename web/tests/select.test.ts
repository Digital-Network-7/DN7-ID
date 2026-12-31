import {test} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {createServer} from 'vite'

import {Host,setupHost} from './host.ts'

test('a select opens from its actual button, in the document and inside a dialog',async t=>{
 const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
 t.after(()=>server.close())
 const {Select}=await server.ssrLoadModule('/src/Select.tsx')
 const {doc,body}=setupHost(t)
 for(const dialog of [false,true]){
    const dest=dialog?body.appendChild(doc.createElement('dialog')):body
    const box=dest.appendChild(doc.createElement('div'))
    const root=createRoot(box as unknown as HTMLElement)
    let changes=0
    await act(()=>root.render(h(Select,{onChange:()=>{changes++}},
       h('option',{value:'a'},'A'),h('option',{value:'b'},'B'))))
    const [button,native]=box.children[0].children
    await act(()=>button.fire('click'))
    assert.equal(button.attrs.get('aria-expanded'),'true')
    assert.equal(dest.children[1]?.attrs.get('role'),'listbox')
    assert.equal((doc as Host&{activeElement:Host}).activeElement,button)
    await act(()=>button.fire('keydown','Escape'))
    assert.equal(dest.children.length,1)
    assert.equal(changes,0)
    await act(()=>button.fire('keydown','ArrowDown'))
    await act(()=>button.fire('keydown','Enter'))
    assert.equal(native.selectedIndex,1)
    assert.equal(changes,1)
    await act(()=>button.fire('click'))
    await act(()=>dest.children[1].children[0].fire('click'))
    assert.equal(native.selectedIndex,0)
    assert.equal(changes,2)
    await act(()=>button.fire('click'))
    await act(()=>root.unmount())
    assert.equal(dest.children.length,1)
    dest.removeChild(box)
    if(dialog)body.removeChild(dest)
 }
})
