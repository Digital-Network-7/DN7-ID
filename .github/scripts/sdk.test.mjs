import {test} from 'node:test'
import assert from 'node:assert/strict'
import {check} from '../../sdk/check-browser.mjs'
const html=['index.html','<script defer src="https://id.dn7.cn/dn7-id.js"></script>']
test('browser policy accepts the current hosted runtime and SDK calls',()=>{
  assert.deepEqual(check([html,['src/app.ts','window.DN7ID.init(config)']]),[])
})
test('browser policy reports embedded credentials, manual transports and local SDK copies',()=>{
  for(const text of ['/api/v1/auth/direct/logout','/oauth/introspect','client_secret: value','/api/v1/app/browser','/api/v1/app/preflight']){
    assert.ok(check([html,['src/app.ts','DN7ID.custom(config); // '+text]]).length)
  }
  assert.ok(check([html,['dn7-id.js','DN7ID.init(config)']]).length)
  assert.ok(check([['index.html','<script src="/dn7-id.js"></script>'],['app.js','DN7ID.create(config)']]).length)
})
