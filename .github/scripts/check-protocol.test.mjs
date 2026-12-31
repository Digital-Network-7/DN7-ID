import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {verify} from './check-protocol.mjs'
const file=name=>JSON.parse(readFileSync('docs/protocol/'+name+'.json','utf8'))
test('release fails if a route is not described',()=>{
 const doc=file('openapi')
 delete doc.paths['/api/v1/app/state']
 assert.throws(()=>verify(doc),/routes differ/)
})
test('release fails when a required SDK field changes type',()=>{
 const doc=file('openapi')
 doc.components.schemas.Service.properties.security_version.type='string'
 assert.throws(()=>verify(doc),/Service.security_version/)
})
test('release fails for invalid sample data',()=>{
 const samples=file('examples')
 delete samples.find(v=>v.schema==='Service').body.resource
 assert.throws(()=>verify(undefined,samples),/missing property resource/)
})

test('release executes the previous packaged SDK against current ID login and logout',()=>{
 const ci=readFileSync('.github/workflows/release.yml','utf8')
 assert.ok(ci.includes('node .github/scripts/previous-sdk.mjs'),'must execute the registered SDK in CI')
})
