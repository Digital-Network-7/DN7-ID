// Execute only the project-built classic script, with no DOM or network.
import {readFileSync} from 'node:fs'
import {runInNewContext} from 'node:vm'
import assert from 'node:assert/strict'

const source=readFileSync('web/dist/dn7-id.js','utf8')
const {version}=JSON.parse(readFileSync('web/package.json','utf8'))
const url='https://id.dn7.cn/dn7-id.js'
class HTMLScriptElement {constructor(src){this.src=src}}
function context(src){
  const host={HTMLScriptElement,document:{currentScript:src?new HTMLScriptElement(src):null}}
  host.window=host
  runInNewContext(source,host,{timeout:2500})
  return host
}
for(const src of [null,'https://drive.dn7.cn/dn7-id.js',url+'?v=old','http://id.dn7.cn/dn7-id.js']){
  const host=context(src)
  assert.equal(host.DN7ID,undefined)
  assert.equal(host.DN7SDK,undefined)
}
const host=context(url)
const sdk=host.DN7ID
assert.equal(sdk.version,version)
assert.equal(host.DN7SDK,undefined)
assert.ok(Object.isFrozen(sdk))
for(const name of ['init','react','create','custom','logout','retryLogout','error'])assert.equal(typeof sdk[name],'function')
runInNewContext(source,host,{timeout:2500})
assert.equal(host.DN7ID,sdk)
console.log('Verified hosted browser SDK entry',version)
