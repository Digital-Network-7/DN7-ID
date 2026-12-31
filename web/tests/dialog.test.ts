import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {test} from 'node:test'

const css=(name:string)=>readFileSync(new URL('../src/'+name+'.css',import.meta.url),'utf8')
const styles=css('style')
const dialog=styles.match(/^dialog\s*\{([^}]*)\}/m)?.[1]??''

test('dialogs grow down from a stable viewport anchor, including mobile verification',()=>{
  assert.match(dialog,/position:\s*fixed/)
  assert.match(dialog,/inset:\s*var\(--dialog-top\) 0 auto/)
  assert.match(dialog,/margin:\s*0 auto/)
  assert.doesNotMatch(css('protection'),/\.human-check dialog\s*\{[^}]*(?:margin|inset|top|bottom):/)
})

test('long dialogs keep their title reachable and leave room for keyboard focus',()=>{
  assert.match(dialog,/max-height:\s*calc\(100dvh - var\(--dialog-top\) - var\(--dialog-bottom\)\)/)
  assert.match(dialog,/overflow:\s*auto/)
  assert.match(dialog,/scroll-padding-block-start:/)
  assert.match(styles,/\.modal-title\s*\{[^}]*position:\s*sticky/)
})
