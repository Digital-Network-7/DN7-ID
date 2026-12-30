import {test} from 'node:test'
import assert from 'node:assert/strict'
import {fitCrop,turnCrop,scoreLabel,answerToggle,proofStatus,initialCrop} from '../src/protection.ts'

test('pan and zoom keep the whole square filled after every quarter turn',()=>{
 for(const [w,h] of [[1690,900],[819,3000],[1024,1024],[13000,512]]){
   let state=initialCrop
   for(let i=0;i<4;i++){
     const f=fitCrop(w,h,{...state,x:8,y:-10,zoom:0})
     assert.equal(f.zoom,1)
     assert.ok((f.width-1)/2>=Math.abs(f.x))
     assert.ok((f.height-1)/2>=Math.abs(f.y))
     assert.ok(Math.min(f.width,f.height)===1)
     const big=fitCrop(w,h,{...state,x:8,y:-10,zoom:12})
     assert.equal(big.zoom,5)
     state=turnCrop(state)
   }
   assert.deepEqual(state,initialCrop)
 }
 assert.throws(()=>fitCrop(0,4,initialCrop))
})
test('the UI displays the actual denominator and never rounds an insufficient match up to 60%',()=>{
 assert.equal(scoreLabel(3,5),'60%')
 assert.equal(scoreLabel(10,10),'100%')
 assert.equal(scoreLabel(25,42),'59%')
 assert.equal(scoreLabel(0,0),'资料不足')
})
test('a passed human ticket is scoped to one purpose and valid for under five minutes',()=>{
 const pass={stage:'passed' as const,ticket:'example',action:'register',expires:1000}
 assert.equal(proofStatus(pass,'login',100),false)
 assert.equal(proofStatus(pass,'register',1000),false)
 assert.equal(proofStatus(pass,'register',999),true)
 assert.equal(proofStatus({...pass,stage:'challenge'},'register',20),false)
})
test('ordered points can be undone and never exceed three unique positions',()=>{
 assert.deepEqual(answerToggle([4,2],0),[4,2,0])
 assert.deepEqual(answerToggle([4,2,0],1),[4,2,0])
 assert.deepEqual(answerToggle([4,2,0],2),[4,0])
})
