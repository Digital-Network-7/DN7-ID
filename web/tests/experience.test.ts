import {test} from 'node:test'
import assert from 'node:assert/strict'
import {matchLanguage, localInstants, chinaMonth} from '../src/locale.ts'
import {areaDestination} from '../src/navigation.ts'
import {passkeyFailure} from '../src/passkeys.ts'

test('ordered language preferences match script, then region, and fallback to English',()=>{
  for(const [prefs,lang] of [[['it','de-AT','ja'],'de'],[['zh-HK'],'zh-TW'],[['zh-Hant-CN'],'zh-TW'],[['zh-Hans-TW'],'zh-CN'],[['zh-MO'],'zh-TW'],[['pt-BR'],'pt'],[['???','ru-RU'],'ru'],[[],'en']] as const)
    assert.equal(matchLanguage(prefs),lang)
})
test('time zone conversion rejects missing hours and preserves both repeated instants',()=>{
  assert.deepEqual(localInstants('2026-03-08T02:30','America/New_York'),[])
  assert.deepEqual(localInstants('2026-11-01T01:30','America/New_York'),['2026-11-01T05:30:00.000Z','2026-11-01T06:30:00.000Z'])
  assert.deepEqual(localInstants('2027-01-01T00:30','Asia/Kathmandu'),['2026-12-31T18:45:00.000Z'])
  assert.equal(chinaMonth(new Date('2026-12-31T16:00Z')),'2027-01')
})
test('SPA launch is directional and never plays between pages of the same area',()=>{
  assert.equal(areaDestination('/account/security','/admin/docs'),'admin')
  assert.equal(areaDestination('/admin/','/'),'account')
  for(const [a,b] of [['/account','/account/history'],['/admin','/admin/docs'],['/privacy','/account'],['/docs','/admin']])
    assert.equal(areaDestination(a,b),null)
})
test('device errors are contextual and never display platform diagnostics',()=>{
  for(const kind of ['NotAllowedError','SecurityError','TypeError','InvalidStateError']){
    const e=new DOMException('incongruent with other parameters',kind)
    assert.doesNotMatch(passkeyFailure(e,false),/incongruent/)
    assert.doesNotMatch(passkeyFailure(e,true),/incongruent/)
  }
  assert.match(passkeyFailure(new DOMException('','InvalidStateError'),true),/已/)
})
