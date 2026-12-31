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

test('PostgreSQL can read only the isolated role fixtures from the release runner',()=>{
 const ci=readFileSync('.github/workflows/release.yml','utf8')
 const fixture=readFileSync('tests/flows.rs','utf8')
 const run=ci.split('\n').find(l=>l.includes('docker run')&&l.includes('--name dn7-pg '))
 assert.ok(run?.includes('--mount "type=bind,source=$pg_init,target=$pg_init,readonly"'),'server-side pg_read_file requires the read-only fixture mount')
 assert.ok(ci.includes('pg_init="$GITHUB_WORKSPACE/.local/pg-init-fixtures"'))
 assert.ok(ci.includes('mkdir -m 0711 "$pg_init"'))
 assert.ok(fixture.includes('.join(".local/pg-init-fixtures")'))
 assert.ok(fixture.includes('["pg-app", "pg-runtime"].map('))
 assert.ok(ci.includes('app14_ initial_sql_runtime_role_and_oidc'))
})
