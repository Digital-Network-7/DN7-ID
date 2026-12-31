import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {pathToFileURL} from 'node:url'
const read=file=>readFileSync(file,'utf8')
const json=file=>JSON.parse(read('docs/protocol/'+file+'.json'))
const base=json('compatibility')
const sources=['src/services.rs','src/services/delegations.rs'].map(read).join('\n')
const schemaName=ref=>ref?.split('/').pop()
function routes(){
 const registered=[]
 for(const [,path,body] of sources.matchAll(/\.route\(\s*"([^"]+)",\s*((?:\.?(?:get|post)\([^)]*\))+)/g)){
   for(const [,method] of body.matchAll(/(get|post)\(/g))registered.push(method.toUpperCase()+' /api/v1'+path)
 }
 return registered.sort()
}
function conforms(schemas,s,v){
 if(s.$ref)return conforms(schemas,schemas[schemaName(s.$ref)],v)
 if(s.oneOf){
   const found=s.oneOf.filter(branch=>branch.properties.active.const===v.active)
   assert.equal(found.length,1)
   return conforms(schemas,found[0],v)
 }
 const type=v===null?'null':Array.isArray(v)?'array':Number.isSafeInteger(v)?'integer':typeof v
 assert.ok([s.type].flat().includes(type),'unexpected type '+type)
 if('const' in s)assert.equal(s.const,v)
 if(s.enum)assert.ok(s.enum.includes(v))
 if(s.pattern)assert.match(v,new RegExp(s.pattern))
 if(s.minimum!==undefined)assert.ok(v>=s.minimum)
 if(s.maximum!==undefined)assert.ok(v<=s.maximum)
 if(s.format==='uuid')assert.match(v,/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i)
 if(s.format==='date-time'&&v!=null)assert.ok(Number.isFinite(Date.parse(v)))
 if(type==='array')for(const x of v)conforms(schemas,s.items,x)
 if(type==='object'){
   for(const name of s.required??[])assert.ok(Object.hasOwn(v,name),'missing property '+name)
   for(const [k,item] of Object.entries(v)){
     if(s.properties?.[k])conforms(schemas,s.properties[k],item)
     else assert.notEqual(s.additionalProperties,false,'extra field '+k)
   }
 }
}
export function verify(doc=json('openapi'),samples=json('examples')){
 // Check 1. The router and the public definition must cover the same operations.
 assert.equal(doc.openapi,'3.1.0')
 assert.equal(doc.info.version,JSON.parse(read('web/package.json')).version)
 const schemas=doc.components.schemas
 const operations={},ids=new Set()
 for(const [path,row] of Object.entries(doc.paths)){
   for(const [method,op] of Object.entries(row)){
     assert.ok(op.operationId&&!ids.has(op.operationId));ids.add(op.operationId)
     const name=method.toUpperCase()+' '+path
     const request=Object.values(op.requestBody?.content??{})[0]?.schema
     const response=op.responses['200'].content['application/json'].schema
     assert.ok(schemas[schemaName(response.$ref)])
     if(method==='post')assert.ok(op.requestBody.required&&schemas[schemaName(request.$ref)])
     assert.ok(op.security.some(m=>Object.hasOwn(m,path.includes('/app/')?'ClientBasic':'IDSession')))
     if(['/api/v1/app/token','/api/v1/app/instances/retire'].includes(path))assert.ok(op.parameters.some(p=>p.name==='DPoP'&&p.required))
     assert.ok(op.responses[401]&&op.responses[403]&&op.responses[503])
     operations[name]=[op.operationId,schemaName(request?.$ref)||'',schemaName(response.$ref)]
   }
 }
 assert.deepEqual(Object.keys(operations).sort(),routes(),'documented and implemented routes differ')
 for(const [,ref] of JSON.stringify(doc).matchAll(/"\$ref":"#\/([^"]+)"/g)){
   assert.ok(ref.split('/').reduce((obj,k)=>obj?.[k],doc),'unresolved reference '+ref)
 }
 // Check 2. Keep the prior SDK and its login routes. Freeze v1 signatures for subsequent releases.
 const oidc=read('src/oidc.rs')
 for(const route of base.legacy)assert.ok(oidc.includes('"'+route+'"'),'missing legacy path '+route)
 assert.ok(read('sdk/registry/index').split('\n').some(line=>line&&JSON.parse(line).vers===base.version))
 for(const [name,sig] of Object.entries(base.operations))assert.deepEqual(operations[name],sig,name)
 for(const [name,fields] of Object.entries(base.required)){
   for(const [k,type] of Object.entries(fields)){
     const field=schemas[name]?.properties[k]
     assert.ok(field&&schemas[name].required.includes(k),'missing required field '+name+'.'+k)
     assert.deepEqual(field.type??field.$ref,type,name+'.'+k)
   }
 }
 // Check 3. Validate the exact examples shipped with the release. The database-backed
 // app14_contract test separately checks responses emitted by the running router.
 for(const {schema,body} of samples)conforms(schemas,schemas[schema],body)
 for(const name of ['Service','TokenClaims','Events','Error','Start','Delegated','SessionResult','Snapshot'])
   assert.ok(samples.some(x=>x.schema===name),'missing example '+name)
 for(const sample of samples.filter(x=>x.schema==='Error'))assert.ok(Number.isInteger(sample.status)&&sample.status>=400)
 assert.ok(samples.some(x=>x.body.error==='delegation_revoked')&&samples.some(x=>x.body.error==='snapshot_required'))
 return [ids.size,samples.length]
}
if(import.meta.url===pathToFileURL(process.argv[1]).href){
 const [ops,samples]=verify()
 console.log('Protocol checks passed: '+ops+' operations, compatibility with v'+base.version+', '+samples+' validated examples')
}
