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

const shell=()=>readFileSync(new URL('../src/mobile-shell.css',import.meta.url),'utf8')

test('only tall installed phone windows move the five existing links to the bottom',()=>{
 const css=shell()
 const dock=css.slice(css.indexOf('@media (display-mode:standalone) and (max-width:760px) and (min-height:500px)'))
 assert.match(dock,/\.account-main>\.tabs\s*\{[^}]*order:1[^}]*position:sticky[^}]*bottom:/)
 assert.match(dock,/env\(safe-area-inset-bottom/)
 assert.match(dock,/scroll-padding-bottom:/)
 assert.match(dock,/:has\([^{}]+:focus\)[^{]*>\.tabs\s*\{[^}]*position:static/)
 assert.doesNotMatch(dock,/position:fixed|grid-template-columns|overflow:hidden/)
 assert.match(readFileSync(new URL('../src/main.tsx',import.meta.url),'utf8'),/import '\.\/mobile-shell\.css'/)
})

test('glass controls have opaque, high contrast and reduced motion alternatives',()=>{
 const css=shell()
 assert.match(css,/\.modal-title \.icon[^{]*\{[^}]*min-height:44px/)
 assert.match(css,/\.account-main>\.tabs a\[aria-current\]/)
 assert.match(css,/-webkit-backdrop-filter:blur\(/)
 assert.match(css,/@media \(prefers-reduced-motion:no-preference\)/)
 for(const preference of ['prefers-reduced-transparency:reduce','prefers-contrast:more','forced-colors:active']){
   assert.ok(css.includes(preference))
 }
 assert.match(css,/\.account-main>\.tabs[^{}]*\{[^}]*background:var\(--paper\)[^}]*backdrop-filter:none/)
})
