import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFile,readdir} from 'node:fs/promises'
import {languages} from '../src/locale.ts'

const base=new URL('../src/',import.meta.url)
async function read(path:string){return readFile(new URL(path,base),'utf8')}

test('every non-source language is local and covers the same keys, numbers and placeholders',async()=>{
 const files=(await readdir(new URL('i18n/',base))).filter(p=>p.endsWith('.json')).sort()
 assert.deepEqual(files,Object.keys(languages).filter(l=>l!=='zh-CN').map(l=>l+'.json').sort())
 const english=JSON.parse(await read('i18n/en.json'))
 const keys=Object.keys(english).sort()
 assert.ok(keys.length>=1000)
 const slots=(text:string)=>(text.match(/\{\w+\}/g)||[]).sort()
 for(const file of files){
   const dict=JSON.parse(await read('i18n/'+file))
   assert.deepEqual(Object.keys(dict).sort(),keys,file)
   for(const key of keys){
     const value=dict[key]
     assert.equal(typeof value,'string',key)
     assert.ok(value.trim(),file+' '+key)
     assert.deepEqual(slots(value),slots(key),file+' '+key)
     for(const number of key.match(/\d{2,}/g)??[])assert.ok(value.replace(/[,.\u202f\s]/g,'').includes(number),file+' '+key)
   }
 }
})

test('rendered strings, API error reasons and activity labels are present in locale resources',async()=>{
 const dict=JSON.parse(await read('i18n/en.json'))
 const verify=(key:string)=>assert.ok(Object.hasOwn(dict,key.trim()),key)
 for(const file of await readdir(base)){
   if(!/\.tsx?$/.test(file))continue
   const body=await read(file)
   for(const match of body.matchAll(/(?:\btr|\binterpolate)\(\s*['"]([^'"]*[\p{Script=Han}][^'"]*)['"]/gu))verify(match[1])
 }
 const errors=await read('../../src/error.rs')
 for(const hit of errors.matchAll(/"([^"\n]*[\p{Script=Han}][^"\n]*)"/gu))verify(hit[1])
 for(const hit of (await read('../../src/sql/account_history.sql')).matchAll(/THEN '([^']+)'/g)){
   verify(hit[1])
   assert.ok((await read('history.ts')).includes(hit[1]))
 }
})

test('all account, admin and integration forms share a single select control',async()=>{
 let count=0
 for(const file of (await readdir(base)).filter(f=>f.endsWith('.tsx')&&f!=='Select.tsx')){
   const body=await read(file)
   assert.doesNotMatch(body,/<select\b/,file)
   count+=body.match(/<Select\b/g)?.length??0
 }
 assert.equal(count,12)
})
