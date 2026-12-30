import test from 'node:test';
import assert from 'node:assert/strict';
import {avatarPayload,issuerFor,applicationDraft,signupEmailPath, signupReturn, safeNext, adminView, validateRegistration} from '../src/rules.ts';

test('keeps only local DN7 navigation targets',()=>{
 assert.equal(safeNext('/account/security'),'/account/security');
 assert.equal(safeNext('/account/../privacy'),'/account/');
 assert.equal(safeNext('/authorize?request=ref#discard'),'/authorize?request=ref');
 assert.equal(safeNext('/account/./devices'),'/account/devices');
 assert.equal(safeNext('//example.org'),'/account/');
 assert.equal(safeNext('https://example.org'),'/account/');
});
test('admin views require a confirmed administrator',()=>{
 assert.equal(adminView('/admin/users',false),'denied');
 assert.equal(adminView('/admin/groups',true),'groups');
});
test('registration requires valid details and the agreement',()=>{
 assert.ok(validateRegistration('Mary','玛丽','securepassword','securepassword',false));
 assert.ok(validateRegistration('Mary','玛丽','securepassword','other',true));
 assert.equal(validateRegistration('Mary','玛丽','securepassword','securepassword',true),'');
});

test('optional email verification preserves the pending DN7 application without embedding email tickets',()=>{
 const next='/authorize?request='+'a'.repeat(43)
 for(const ready of [true,false]){
   const url=new URL(signupEmailPath(next,ready),'https://id.dn7.cn')
   assert.equal(url.pathname,'/account/security')
   assert.equal(url.searchParams.get(ready?'verify':'pending'),'1')
   assert.equal(signupReturn(url.search),next)
   assert.equal(url.searchParams.has('ticket'),false)
 }
 assert.equal(signupReturn('?pending=1&request=not-a-ticket'),null)
 assert.equal(signupReturn('?request='+'z'.repeat(43)),null)
 assert.equal(signupEmailPath('https://example.org/',false),'/account/security?pending=1')
})

test('draft for migration carries no credentials, user records or old privileges',()=>{
 const current={id:'old',name:'站点',app_type:'internal',required_scopes:['email'],groups:['ops'],policy:'open',
   enabled:true,callbacks:['https://site.example.org/auth'],webhook:'https://site.example.org/notify',secret:'unused'}
 const draft=applicationDraft(current)
 assert.equal(draft.app_type,'authorized')
 assert.equal(draft.enabled,false)
 assert.equal(draft.policy,'closed')
 assert.deepEqual(draft.groups,[])
 assert.deepEqual(draft.callbacks,current.callbacks)
 assert.ok(!('id' in draft)&&!('secret' in draft)&&!('webhook' in draft))
 assert.equal(applicationDraft({...current,app_type:'authorized'}).app_type,'internal')
 assert.equal(issuerFor('https://id.dn7.cn','internal'),'https://id.dn7.cn')
 assert.equal(issuerFor('https://id.dn7.cn','authorized'),'https://id.dn7.cn/oidc')
})

test('development proxy routes both issuers and keeps the confirmation page local',async()=>{
 const config=(await import('../vite.config.ts')).default
 const keys=Object.keys(config.server?.proxy||{})
 const proxied=(path:string)=>keys.some(k=>k.startsWith('^')?new RegExp(k).test(path):path.startsWith(k))
 for(const path of ['/.well-known/openid-configuration','/oidc/.well-known/openid-configuration','/oidc/authorize','/oauth/authorize','/logout','/logout?client_id=site','/api/v1/authorize']){
   assert.ok(proxied(path),path)
 }
 assert.ok(!proxied('/authorize?request=test'))
 assert.ok(!proxied('/logout/confirm?request=test'))
})

test('only an explicit avatar reset may send a zero-byte body',()=>{
 const file=new Blob(['data'])
 assert.equal(avatarPayload(file,false),file)
 assert.throws(()=>avatarPayload(undefined,false),/选择头像/)
 assert.throws(()=>avatarPayload(new Blob([]),false),/空文件/)
 assert.throws(()=>avatarPayload(new Blob([new Uint8Array(2*1024*1024+1)]),false),/2 MB/)
 assert.equal(avatarPayload(undefined,true).size,0)
})
