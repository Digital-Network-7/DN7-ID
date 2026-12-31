import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'

const css=readFileSync(new URL('../src/style.css',import.meta.url),'utf8')
function block(selector:string){
 const start=css.indexOf(selector+'{')
 assert.notEqual(start,-1,selector)
 return css.slice(start+selector.length+1,css.indexOf('}',start))
}

test('the five account destinations fit together without a horizontal scroll port',()=>{
 const nav=block('.account-main>.tabs')
 assert.match(nav,/display:grid/)
 assert.match(nav,/grid-template-columns:repeat\(5,\s*minmax\(0,\s*1fr\)\)/)
 assert.match(nav,/overflow:visible/)
 const link=block('.account-main>.tabs a')
 assert.match(link,/white-space:normal/)
 assert.match(link,/overflow-wrap:anywhere/)
 assert.match(link,/min-height:44px/)
})

test('short, wide touch screens have room for sign-in and respect both safe areas',()=>{
 assert.match(css,/@media[^{]*pointer:coarse[^{]*max-height:640px/)
 assert.match(css,/\.auth-wrap,\.hero\{min-height:0/)
 for(const side of ['left','right','bottom'])assert.ok(css.includes('env(safe-area-inset-'+side))
})
