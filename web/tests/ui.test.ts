import test from 'node:test';
import assert from 'node:assert/strict';
import {avatarPayload,issuerFor,signupEmailPath, signupReturn, safeNext, adminView, validateRegistration} from '../src/rules.ts';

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
 assert.equal(adminView('/admin/unknown',true),'denied')
 for(const section of ['groups','apps','settings','unknown'])assert.equal(adminView('/admin/'+section,false,true),'denied')
 for(const section of ['users','security','docs','overview','risk','records','audit'])assert.equal(adminView('/admin/'+section,false,true),section)
 assert.equal(adminView('/admin/users/10001',false,true),'users')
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

test('issuer URLs remain distinct across application types',()=>{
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
