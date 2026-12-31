import {createServer} from 'vite'
import {renderToStaticMarkup} from 'react-dom/server'
import {createElement} from 'react'
import {test,after} from 'node:test'
import assert from 'node:assert/strict'
const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(async()=>{await server.close()})

test('the live Rust guide documents ticket fallback, binding and temporary failures',async()=>{
  const {RustInstall}=await server.ssrLoadModule('/src/DocLab.tsx')
  const page=renderToStaticMarkup(createElement(RustInstall))
  for(const key of ['authorization_ticket','bind_login','finish_bound_login','finish_bound_redirect',
   'end_session_ticket','verify_query','discover','clear_jwks_cache','cleanup_expired',
   'AccessDenied','Uncertain','Unavailable','LoginStore','Stored::expiring','403','401','503']){
    assert.ok(page.includes(key),key)
  }
})

test('both debug confirmations display the exact destination and distinguish LAN from loopback',async()=>{
  const {DebugTarget}=await server.ssrLoadModule('/src/DebugTarget.tsx')
  const page=(host:string)=>{
    const callback='https://'+host+':8900/auth/return?from=desk'
    const html=renderToStaticMarkup(createElement(DebugTarget,{callback}))
    assert.ok(html.includes('<bdi dir="ltr">'+callback+'</bdi>'))
    return html
  }
  for(const host of ['10.4.1.7','192.168.105.36','172.16.0.1','172.31.5.8','[fc00::1]','[fd12:4567::8]']){
    assert.match(page(host),/局域网地址/)
  }
  for(const host of ['localhost','127.0.0.1','127.0.2.9','[::1]']){
    assert.doesNotMatch(page(host),/局域网地址/)
  }
})

test('setup and registration forms distinguish first deployment from normal accounts',async()=>{
  const {AuthFields}=await server.ssrLoadModule('/src/Auth.tsx')
  const page=(mode:string)=>renderToStaticMarkup(createElement(AuthFields,{mode,remembered:'Nina'}))
  assert.match(page('setup'),/初始化/)
  assert.doesNotMatch(page('register'),/初始化凭据/)
  assert.match(page('register'),/隐私政策/)
  assert.match(page('login'),/Nina/)
  assert.match(page('login'),/current-password/)
})
test('the management entry follows current roles, independently of account ID',async()=>{
 const {UserMenu}=await server.ssrLoadModule('/src/ui.tsx')
 const render=(id:number,system_admin:boolean,operator=false)=>renderToStaticMarkup(
   createElement(UserMenu,{user:{id,username:'member',nickname:'小鱼',system_admin,operator},logout:()=>{}}))
 assert.doesNotMatch(render(10001,false),/管理后台/)
 assert.match(render(10231,true),/管理后台/)
 assert.match(render(13123,false,true),/管理后台/)
 assert.match(render(10001,false),/退出登录/)
})
test('consent distinguishes site identity, required information and optional decisions',async()=>{
 const {Consent}=await server.ssrLoadModule('/src/Auth.tsx')
 const app={name:'论坛',domain:'bbs.example.org',app_type:'authorized',product:'社区',description:'用于创建站内账号'}
 const render=(scopes:string[],required:string[],approved:string[]=[])=>renderToStaticMarkup(createElement(Consent,{
    request:{app,scopes,required,approved,requested:['openid',...scopes]},decide:()=>{}}))
 const markup=render(['email','registered','profile','profile.write','groups','logout'],['email'])
 assert.match(markup,/bbs\.example\.org/)
 assert.match(markup,/用于创建站内账号/)
 assert.equal((markup.match(/type="checkbox"/g)||[]).length,3)
 assert.match(markup,/必需/)
 assert.match(markup,/账号注册时间/)
 assert.match(markup,/昵称和头像/)
 assert.match(markup,/仅同意必需项/)
 assert.doesNotMatch(markup,/全域退出|修改昵称|身份组|二次验证/)
 assert.equal((markup.match(/checked=""/g)||[]).length,1)
 const optional=render(['profile','registered'],[])
 assert.doesNotMatch(optional,/checked=""/)
 assert.match(optional,/仅登录/)
 const base=render([],[])
 assert.match(base,/确认登录/)
 assert.match(base,/站点标识/)
 assert.doesNotMatch(base,/type="checkbox"/)
})

test('the application form keeps its type rules and leaves protocol addresses to public docs',async()=>{
 const {AppForm}=await server.ssrLoadModule('/src/Apps.tsx')
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 const form=(initial:Record<string,unknown>)=>renderToStaticMarkup(createElement(Context.Provider,
    {value:{session:{user:{id:10001,system_admin:true}}}},createElement(AppForm,{initial,save:()=>{},close:()=>{}})))
 assert.match(form({}),/value="authorized" selected=""/)
 const internal=form({id:'registered',app_type:'internal'})
 assert.match(internal,/不可更改/)
 assert.match(internal,/全部有效身份组/)
 assert.doesNotMatch(form({app_type:'authorized'}),/全部有效身份组/)
})

test('visitors can use both integration guides without an account or admin context',async()=>{
 const {Guide}=await server.ssrLoadModule('/src/Docs.tsx')
 const render=(type:string)=>renderToStaticMarkup(createElement(Guide,{type,origin:'https://id.example.org'}))
 const own=render('internal'),site=render('authorized')
 const inline=renderToStaticMarkup(createElement(Guide,{type:'internal',origin:'https://id.example.org',embedded:true}))
 assert.match(own,/前往 DN7 ID/)
 assert.equal((own.match(/data-guide-section=/g)??[]).length,11)
 assert.ok(own.includes('应用身份与用户委托'))
 assert.ok(!site.includes('应用身份与用户委托'))
 for(const file of ['openapi.json','application-identity.md','user-delegation.md','application-events.md','service-discovery.md','examples.json','migration-0.1.14.md']){
   const href='/protocol/v1/'+file
   assert.ok(own.includes(href)&&inline.includes(href),href)
   assert.ok(!site.includes(href))
 }
 for(const label of ['DN7ID.logout','dn7-id.d.ts','dn7-id-sdk','sparse+https://id.dn7.cn/sdk/cargo/','初始化代码','session_changed','logoutTag','logout_tag','retryLogout','ProfileUpdated','DN7ID.react','DN7ID.custom','DN7 Verify','React','Rust','ui=custom','/api/v1/auth/direct','/.well-known/webauthn','confirmLocal','official_required']){
   assert.ok(own.includes(label),label)
   assert.ok(!site.includes(label),label)
 }
 assert.match(own,/\/api\/v1\/app\/browser\/result/)
 assert.match(own,/dn7-id\.js/)
 assert.doesNotMatch(site,/\/api\/v1\/app\/browser|dn7-id\.js/)
 assert.doesNotMatch(inline,/前往 DN7 ID|class="doc-bar"/)
 assert.match(inline,/文档目录/)
 assert.match(inline,/发送测试请求/)
 for(const page of [own,site]){
   assert.match(page,/技术文档/)
   assert.match(page,/href="\/docs\?type=internal"/)
   assert.match(page,/href="\/docs\?type=authorized"/)
   assert.match(page,/\/api\/v1\/mock/)
   assert.match(page,/发送测试请求/)
   assert.match(page,/aria-label="复制签发方"/)
   assert.match(page,/aria-label="复制令牌地址"/)
   assert.match(page,/aria-label="复制可直接运行的请求"/)
   assert.match(page,/WWW-Authenticate/)
   assert.match(page,/PKCE/)
   assert.match(page,/code_verifier/)
   assert.match(page,/client_secret_basic/)
   assert.match(page,/invalid_grant/)
   assert.match(page,/openid\.net\/specs\/openid-connect-core/)
   assert.match(page,/rfc7636/)
   assert.doesNotMatch(page,/href="\/admin|type="password"|\/api\/v1\/admin|localhost:17170/)
   for(const [,anchor] of page.matchAll(/href="#([a-z-]+)"/g))assert.ok(page.includes('id="'+anchor+'"'),anchor)
 }
 assert.match(own,/id\.example\.org\/\.well-known\/openid-configuration/)
 assert.match(own,/https:\/\/id\.example\.org\/logout/)
 assert.match(own,/\/api\/v1\/app\/logout/)
 assert.match(own,/dn7_watch/)
 assert.doesNotMatch(own,/super_admin|<code>admin<\/code>/)
 assert.match(own,/is_system_admin=true/)
 assert.match(own,/https:\/\/localhost:8443/)
 assert.match(own,/openid profile groups/)
 assert.match(own,/groups\.changed/)
 assert.doesNotMatch(own,/policy=open|仅允许指定身份组|选择「所有登录用户」|管理后台应用配置中的|组变化实际影响准入时/)
 assert.doesNotMatch(site,/is_system_admin|super_admin|localhost:8443/)
 for(const page of [own,site])assert.doesNotMatch(page,/开发、测试、正式环境分开登记|创建迁移目标/)
 assert.match(own,/profile\.write/)
 assert.match(site,/id\.example\.org\/oidc\/\.well-known\/openid-configuration/)
 assert.doesNotMatch(site,/\/oauth\/|\/api\/v1\/app\/|https:\/\/id\.example\.org\/logout|contacts\.read/)
 assert.match(site,/sector_identifier_uri/)
 for(const endpoint of ['authorize','token','userinfo','jwks','introspect','revoke']){
   assert.ok(site.includes('https://id.example.org/oidc/'+endpoint),endpoint)
   assert.ok(own.includes('https://id.example.org/oauth/'+endpoint),endpoint)
 }
})

test('only optional permissions can be withdrawn separately, internal associations are read only',async()=>{
 const {Association}=await server.ssrLoadModule('/src/Account.tsx')
 const render=(app_type:string)=>renderToStaticMarkup(createElement(Association,{
    app:{app_type,name:'站点',id:'example',active:true,required_scopes:['email'],approved:['email','registered']},revoke:()=>{}}))
 const own=render('internal')
 assert.match(own,/全部有效身份组/)
 assert.match(own,/是否为系统管理员/)
 assert.doesNotMatch(own,/撤销/)
 const partner=render('authorized')
 assert.match(partner,/必需/)
 assert.match(partner,/撤销全部授权/)
 assert.equal((partner.match(/撤销此项/g)||[]).length,1)
 assert.doesNotMatch(partner,/身份组|二次验证|站[主长]|管理员/)
})

test('device list distinguishes remote sessions and labels the current browser',async()=>{
 const {DeviceItem}=await server.ssrLoadModule('/src/Account.tsx')
 const markup=(current:boolean)=>renderToStaticMarkup(createElement(DeviceItem,{item:{os:'macOS',browser:'Safari',current},exit:()=>{}}))
 assert.match(markup(true),/当前设备/)
 assert.doesNotMatch(markup(true),/退出此设备/)
 assert.match(markup(false),/退出此设备/)
})
test('application access editor does not allow an empty group choice to become public',async()=>{
 const {canEnable}=await server.ssrLoadModule('/src/Apps.tsx')
 assert.equal(canEnable('any',[]),false)
 assert.equal(canEnable('all',['operators']),true)
 assert.equal(canEnable('open',[]),true)
 assert.equal(canEnable('closed',[]),false)
})

test('registration follows mail availability and displays the approved application identity',async()=>{
 const {AuthFields,Consent}=await server.ssrLoadModule('/src/Auth.tsx')
 const form=renderToStaticMarkup(createElement(AuthFields,{mode:'register',mail:false}))
 assert.doesNotMatch(form,/name="email"/)
 const markup=renderToStaticMarkup(createElement(Consent,{request:{app:{name:'分发后台',product:'分发',icon:'https://dist.example.org/app.png'},scopes:['profile']},decide:()=>{}}))
 assert.match(markup,/dist\.example\.org\/app\.png/)
 assert.match(markup,/no-referrer/)
})

test('all account and management sections produce accessible navigation without a browser',async()=>{
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')
 const {default:Admin}=await server.ssrLoadModule('/src/Admin.tsx')
 const account={id:10101,username:'reader',nickname:'山海',created_at:'2026-01-01T09:00:00+08:00',system_admin:false,totp_enabled:false,keys:0}
 const render=(page:typeof Account,section:string,system_admin:boolean)=>{
    const user={...account,system_admin}
    const value={session:{user,mail:false,version:'1'},signOut:()=>{},broadcast:()=>{}}
    return renderToStaticMarkup(createElement(Context.Provider,{value},createElement(page,{user,section})))
 }
 for(const section of ['overview','profile','security','devices','grants','history','delete']){
    const page=render(Account,section,false)
    assert.match(page,/aria-label="账号中心"/)
    assert.doesNotMatch(page,/href="\/docs"/)
    assert.match(page,/沪ICP备2026021336号/)
    assert.doesNotMatch(page,/href="\/admin/)
 }
 for(const page of [render(Account,'grants',false),render(Admin,'apps',true)]){
   assert.match(page,/内部应用/)
   assert.match(page,/授权应用/)
 }
 assert.match(render(Account,'grants',false),/关联应用/)
 const manager=render(Admin,'apps',true)
 assert.ok(manager.includes('href="/admin/docs"'))
 assert.ok(manager.indexOf('技术文档')<manager.indexOf('应用管理'))
 assert.doesNotMatch(manager,/签发方|接入地址|\.well-known|\/oauth\/authorize/)
 assert.match(render(Admin,'security',true),/注销处理/)
 assert.match(render(Account,'security',false),/账号被盗/)
 assert.match(render(Account,'delete',true),/请先解除管理员身份/)
 assert.match(render(Account,'delete',false),/授权网站可能仍保持登录/)
 assert.doesNotMatch(render(Account,'delete',false),/提交后所有设备将立即退出/)
 assert.doesNotMatch(render(Account,'delete',true),/<form/)
 for(const section of ['overview','users','groups','docs','apps','records','security','risk','audit','settings']){
    const page=render(Admin,section,true)
    assert.match(page,/aria-label="管理菜单"/)
    assert.doesNotMatch(page,/主题设置|切换主题/)
    assert.match(page,/aria-current="page"/)
 }
})

test('a DN7 application may open registration directly while setup keeps priority',async()=>{
 const {initialMode}=await server.ssrLoadModule('/src/Auth.tsx')
 assert.equal(initialMode({setup_required:false},'/authorize','signup'),'register')
 assert.equal(initialMode({setup_required:false},'/authorize','login'),'login')
 assert.equal(initialMode({setup_required:true},'/authorize','signup'),'setup')
 assert.equal(initialMode({setup_required:false},'/','signup'),'login')
})

test('account overview and menu keep the same dynamic DN7-ID label',async()=>{
 const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')
 const {UserMenu}=await server.ssrLoadModule('/src/ui.tsx')
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 for(const id of [10001,9876543210]){
   const user={id,username:'reader',nickname:'小雨',system_admin:false,keys:0,totp_enabled:true}
   const menu=renderToStaticMarkup(createElement(UserMenu,{user,logout:()=>{}}))
   const overview=renderToStaticMarkup(createElement(Context.Provider,{value:{session:{user},toast:()=>{}}},createElement(Account,{user,section:'overview'})))
   for(const markup of [menu,overview]){
     assert.ok(markup.includes('DN7-ID: '+id),'use the formatted numeric ID')
     assert.doesNotMatch(markup,/DN7 ID · /)
   }
   assert.match(overview,/近期账号活动/)
 }
})

test('profile combines both previous account links, username settings precede email, and records offer search',async()=>{
 const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 const render=(section:string,renamed_at?:string)=>{
   const user={id:10101,username:'Seabird',nickname:'小雨',keys:0,totp_enabled:false,created_at:'2026-01-01T09:00:00+08:00',renamed_at}
   const value={session:{user,mail:false},toast:()=>{}}
   return renderToStaticMarkup(createElement(Context.Provider,{value},createElement(Account,{user,section})))
 }
 for(const section of ['','overview','profile']){
   const page=render(section)
   assert.match(page,/href="\/account\/" aria-current="page"/)
   assert.equal(page.match(/个人资料/g)?.length,1)
   assert.doesNotMatch(page,/账号概览|编辑资料|href="\/account\/profile"|用户名|Seabird/)
   assert.match(page,/aria-label="上传头像"/)
   assert.match(page,/type="file"/)
   assert.doesNotMatch(page,/恢复默认头像|最大 2 MB/)
   const name=page.match(/<div class="profile-name">(.+?)<\/div>/)?.[1]||''
   assert.match(name,/<h1[^>]*>小雨<\/h1><button[^>]*aria-label="修改昵称"[^>]*><svg/)
   assert.doesNotMatch(page,/>修改昵称<\/button>/)
   assert.match(page,/注册时间/)
   assert.match(page,/小雨/)
   assert.match(page,/近期账号活动/)
 }
 const security=render('security')
 assert.ok(security.indexOf('用户名')>=0&&security.indexOf('用户名')<security.indexOf('绑定邮箱'))
 assert.match(security,/<button[^>]*class="setting link-row"[^>]*>[^]*?用户名[^]*?Seabird[^]*?修改[^]*?<\/button>/)
 assert.doesNotMatch(security,/后可修改|修改昵称|修改头像/)
 const locked=render('security',new Date().toISOString())
 assert.match(locked,/后可修改/)
 assert.doesNotMatch(locked.split('绑定邮箱')[0],/<button[^>]*class="setting link-row"/)
 const history=render('history')
 assert.match(history,/role="search"/)
 assert.match(history,/type="search"/)
 assert.match(history,/<button[^>]*>搜索<\/button>/)
})

test('two-factor actions match the password row while removal stays separate and protected',async()=>{
 const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 const render=(system_admin:boolean,totp_enabled:boolean,keys:number)=>{
   const user={id:10101,username:'Seabird',nickname:'小雨',passkeys:keys,totp_enabled,system_admin}
   const page=renderToStaticMarkup(createElement(Context.Provider,{value:{session:{user,mail:true}}},createElement(Account,{user,section:'security'})))
   assert.doesNotMatch(page,/<h2>二次验证<\/h2>|<small>(?:未开启|已开启)<\/small>/)
   const section=page.split('<strong>登录密码</strong>')[1].split('账号被盗')[0]
   assert.doesNotMatch(section,/超级管理员必须开启|class="secondary"/)
   assert.doesNotMatch(section,/<button\b(?:(?!<\/button>)[\s\S])*?<button\b/)
   assert.match(section,keys>0?/<strong>通行密钥<\/strong>.*?class="actions">管理<\/div><svg[^>]*class="[^"]*\barrow\b/:
     /<strong>通行密钥<\/strong>.*?class="actions">添加<\/div><svg[^>]*class="[^"]*\barrow\b/)
   return section
 }
 const adminSection=render(true,true,0)
 assert.doesNotMatch(adminSection,/移除/)
 assert.match(adminSection,/<strong>验证器<\/strong>.*?class="actions">更换<\/div><svg[^>]*class="[^"]*\barrow\b/)
 const off=render(false,false,0)
 assert.doesNotMatch(off,/恢复码/)
 assert.match(off,/class="actions">设置<\/div><svg[^>]*class="[^"]*\barrow\b/)
 assert.doesNotMatch(off,/移除/)
 assert.doesNotMatch(render(true,true,1),/>移除<\/button>/)
 for(const page of [render(false,true,1),render(false,true,0)]){
   assert.match(page,/>移除<\/button>/)
   assert.match(page,/>更换<\/(?:div|button)><svg[^>]*class="[^"]*\barrow\b/)
 }
 assert.match(render(false,true,0),/恢复码/)
})

test('recent account activity shows the newest three with a link to the full timeline',async()=>{
 const {RecentActivity}=await server.ssrLoadModule('/src/Account.tsx')
 const items=['操作一','操作二','操作三','操作四'].map(label=>({label,action:'change'}))
 const markup=renderToStaticMarkup(createElement(RecentActivity,{data:{items,more:true},retry:()=>{}}))
 assert.match(markup,/操作一.*操作二.*操作三/)
 assert.doesNotMatch(markup,/操作四/)
 assert.match(markup,/href="\/account\/history">全部记录/)
})

test('editing a nickname or avatar is independent from login credentials and resetting an avatar is explicit',async()=>{
 const {ProfileEditor}=await server.ssrLoadModule('/src/Account.tsx')
 const {AvatarPicker,AvatarMenu}=await server.ssrLoadModule('/src/AvatarEditor.tsx')
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 const render=(kind:string,avatar:string|null)=>{
   const user={nickname:'小雨',username:'Seabird',avatar}
   return renderToStaticMarkup(createElement(Context.Provider,{value:{session:{user}}},createElement(kind==='nickname'?ProfileEditor:AvatarPicker,{user,close:()=>{},updated:()=>{}})))
 }
 const nickname=render('nickname',null)
 assert.match(nickname,/修改昵称/)
 assert.match(nickname,/name="nickname"/)
 assert.match(nickname,/value="小雨"/)
 assert.doesNotMatch(nickname,/type="file"|password|username|验证方式/)
 const first=render('avatar',null)
 assert.match(first,/上传头像/)
 assert.match(first,/type="file"/)
 assert.match(first,/image\/jpeg,image\/webp,image\/png/)
 assert.doesNotMatch(first,/恢复默认头像|password|username/)
 const change=render('avatar','/api/v1/avatars/example')
 assert.match(change,/aria-expanded="false"/)
 const menu=renderToStaticMarkup(createElement(AvatarMenu,{choose:()=>{},reset:()=>{}}))
 assert.match(menu,/更换头像.*恢复默认头像/)
 assert.doesNotMatch(menu,/type="checkbox"/)
})

test('self-hosted verification and sufficient recovery options are keyboard accessible',async()=>{
 const {VerificationTask}=await server.ssrLoadModule('/src/Verify.tsx')
 const question=(method:string)=>renderToStaticMarkup(createElement(VerificationTask,{step:{method,instruction:'请完成验证'},busy:false,submit:()=>{}}))
 assert.match(question('audio'),/<audio[^>]*controls/)
 assert.match(question('audio'),/改用图形题/)
 assert.match(question('audio'),/inputMode="numeric"|inputmode="numeric"/)
 assert.match(question('rotate'),/aria-label="旋转图案"/)
 assert.match(question('slide'),/改用听音题/)
 assert.equal(question('pick').match(/aria-pressed="false"/g)?.length,6)
 const {Evidence,ApplicationQuestion}=await server.ssrLoadModule('/src/Appeal.tsx')
 const evidence=renderToStaticMarkup(createElement(Evidence))
 assert.match(evidence,/历史密码 1/)
 assert.match(evidence,/曾绑定的邮箱/)
 assert.doesNotMatch(evidence,/current-password|name="password"/)
 const choices=renderToStaticMarkup(createElement(ApplicationQuestion,{apps:[{name:'DN7 Desk',id:'desk'}],selected:[],change:()=>{}}))
 assert.match(choices,/DN7 Desk.*都没有用过.*不记得了/)
})
test('review uses the bound ID and evidence, not a second target field or per-case credentials',async()=>{
 const {CaseDetails}=await server.ssrLoadModule('/src/AppealAdmin.tsx')
 const item={id:'A11',user_id:12345,login:'Testcase',contact:'sample@example.invalid',state:'pending',proof:'code',score:35,possible:50,
   reason:'申诉说明的内容',verified_contact:true,evidence:{apps:{score:20,possible:20}},others:[]}
 const body=renderToStaticMarkup(createElement(CaseDetails,{item}))
 assert.match(body,/12345/)
 assert.match(body,/70%/)
 assert.match(body,/应用使用/)
 assert.match(body,/申诉说明的内容/)
 assert.doesNotMatch(body,/name="user_id"|name="password"|name="otp"/)
})
test('admin risk controls include the three interaction methods with local operation',async()=>{
 const {PolicyFields}=await server.ssrLoadModule('/src/RiskAdmin.tsx')
 const policy={limit:3,days:30,click:12,puzzle:24,block:60,retries:3,methods:['pick','rotate','slide']}
 const body=renderToStaticMarkup(createElement(PolicyFields,{policy}))
 assert.match(body,/name="limit"/)
 assert.match(body,/name="days"/)
 assert.equal(body.match(/name="method"/g)?.length,3)
 assert.doesNotMatch(body,/https?:\/\//)
})

test('contact verification comes before evidence and is unavailable without mail',async()=>{
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 const {Appeal,AppealAlert}=await server.ssrLoadModule('/src/Appeal.tsx')
 const view=(component:typeof Appeal,session:Record<string,unknown>)=>renderToStaticMarkup(createElement(Context.Provider,{value:{session}},createElement(component)))
 const disabled=view(Appeal,{mail:false})
 assert.match(disabled,/邮件服务尚未配置/)
 assert.match(disabled,/type="submit"[^>]*disabled/)
 const start=view(Appeal,{mail:true})
 assert.match(start,/用户名或数字 ID/)
 assert.match(start,/DN7 Verify/)
 assert.doesNotMatch(start,/name="retired0"|name="reason"|name="month"/)
 assert.match(view(AppealAlert,{appeal:{state:'waiting'}}),/不是我操作/)
 assert.doesNotMatch(view(AppealAlert,{appeal:{state:'disputed'}}),/不是我操作/)
})
test('third registration requires a verified email and the recovery sheet offers offline storage',async()=>{
 const {AuthFields}=await server.ssrLoadModule('/src/Auth.tsx')
 const {CodeSheet}=await server.ssrLoadModule('/src/RecoveryCodes.tsx')
 const signup=renderToStaticMarkup(createElement(AuthFields,{mode:'register',requiredEmail:true,lockedEmail:true}))
 assert.match(signup,/验证邮箱/)
 const email=signup.match(/<input[^>]*name="email"[^>]*>/)?.[0]||''
 assert.match(email,/required/)
 assert.match(email,/readonly/i)
 const list=Array.from({length:10},(_,i)=>'sample-'+i)
 const sheet=renderToStaticMarkup(createElement(CodeSheet,{codes:list,done:()=>{}}))
 assert.equal(sheet.match(/<code>/g)?.length,10)
 assert.match(sheet,/全部复制.*下载文本/)
 assert.doesNotMatch(sheet.replaceAll('xmlns="http://www.w3.org/2000/svg"',''),/https?:\/\//)
})
test('a completed verification never renders the pass ticket or a challenge answer',async()=>{
 const {HumanCheck}=await server.ssrLoadModule('/src/Verify.tsx')
 const body=renderToStaticMarkup(createElement(HumanCheck,{check:{ready:true,step:{stage:'passed',ticket:'test-placeholder'}}}))
 assert.match(body,/安全验证已通过/)
 assert.doesNotMatch(body,/test-placeholder|<input|<button/)
})

test('menu fits narrow screens and dialogs, opens above the field and keeps native form semantics',async()=>{
 const {Select,menuPosition}=await server.ssrLoadModule('/src/Select.tsx')
 for(const [width,height] of [[320,610],[768,900],[1440,800]]){
   const upper=menuPosition({left:width-140,width:120,top:height-80,bottom:height-40},width,height,600)
   assert.equal(upper.top,'auto')
   assert.ok(upper.left+upper.width<=width-8)
   assert.ok(upper.maxHeight<=288)
   const lower=menuPosition({left:22,width:200,top:20,bottom:62},width,height,200)
   assert.equal(lower.top,68)
   assert.equal(lower.left,22)
 }
 const markup=renderToStaticMarkup(createElement(Select,{name:'result',required:true,defaultValue:''},
   createElement('option',{value:'',disabled:true},'请选择'),createElement('option',{value:'done'},'完成')))
 assert.match(markup,/type="button"[^>]+role="combobox"/)
 assert.equal(markup.match(/lucide-chevron-down/g)?.length,1)
 assert.match(markup,/<select name="result"[^>]* required=""/)
 assert.match(markup,/disabled="" selected=""/)
})

test('language changes apply only to UI labels and do not translate user or protocol data',async t=>{
 const locale=await server.ssrLoadModule('/src/locale.ts')
 const {Context}=await server.ssrLoadModule('/src/api.ts')
 const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')
 const {Auth,Consent}=await server.ssrLoadModule('/src/Auth.tsx')
 const profile={nickname:'账号安全',username:'example',created_at:'2026-01-01T21:36:00Z',id:10001,system_admin:true,totp_enabled:true,passkeys:2}
 const site={name:'账号安全',domain:'example.org',app_type:'authorized'}
 const doc={documentElement:{lang:''},title:'',querySelector:()=>null}
 Object.assign(globalThis,{document:doc,location:new URL('http://localhost:17170/')})
 const nav=Object.getOwnPropertyDescriptor(globalThis,'navigator')
 const useBrowser=(tag:string)=>Object.defineProperty(globalThis,'navigator',{configurable:true,value:{languages:[tag],language:tag}})
 const zone=Intl.DateTimeFormat().resolvedOptions().timeZone
 t.after(async()=>{
    useBrowser('zh-CN')
    await locale.applyBrowserLocale()
    if(nav)Object.defineProperty(globalThis,'navigator',nav)
    else Reflect.deleteProperty(globalThis,'navigator')
    Reflect.deleteProperty(globalThis,'document')
    Reflect.deleteProperty(globalThis,'location')
 })
 for(const language of Object.keys(locale.languages)){
   useBrowser(language)
   await locale.applyBrowserLocale()
   assert.equal(locale.timeZone,zone)
   assert.equal(doc.documentElement.lang,language)
   const render=(type:typeof Auth,props:object)=>renderToStaticMarkup(createElement(Context.Provider,{value:{session:{mail:true,user:type===Auth?null:profile}}},createElement(type,props)))
   const html=render(Account,{user:profile,section:'overview'})
   const login=render(Auth,{})
   const consent=render(Consent,{request:{app:site,requested:['openid','email'],approved:[],scopes:['email'],required:[]},decide:()=>{}})
   assert.ok(html.includes(locale.tr('个人资料')))
   const nav=html.match(/<nav class="tabs"[^>]*>(.*?)<\/nav>/s)?.[1]??''
   assert.equal(nav.match(/<a /g)?.length,5)
   assert.equal(nav.match(/aria-current="page"/g)?.length,1)
   if(!language.startsWith('zh')){
     assert.equal(nav.match(/class="tab-compact" aria-hidden="true"/g)?.length,5,language)
     for(const key of ['资料','安全','设备','应用','记录'])assert.ok(nav.includes(locale.tr(key)),key)
   }
   assert.doesNotMatch(html,/class="[^"]*preferences|role="combobox"|语言和时区|Language and time zone/)
   assert.match(html,/title="账号安全"/)
   assert.ok(consent.includes('账号安全'))
   assert.ok(consent.includes('example.org'))
   assert.ok(login.includes(locale.tr('使用通行密钥登录')))
   assert.match(login,/沪ICP备2026021336号/)
   assert.doesNotMatch(login,/href="\/docs"|安全密钥/)
   assert.equal(locale.date(profile.created_at,true),new Intl.DateTimeFormat(language,{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date(profile.created_at)))
   if(language==='en'){
      assert.match(html,/Profile/)
      const {historyPath}=await server.ssrLoadModule('/src/history.ts')
      const term=locale.tr('添加通行密钥')
      const url=new URL(historyPath(2,term),'https://id.example/account/')
      assert.equal(url.searchParams.get('q'),term)
      assert.ok(url.searchParams.get('labels')?.includes('添加通行密钥'))
      assert.doesNotMatch(login.replace('沪ICP备2026021336号',''),/\p{Script=Han}/u)
      assert.doesNotMatch(locale.challengeText('依次点选圆环、菱形、三角形'),/\p{Script=Han}/u)
      assert.doesNotMatch(locale.challengeText('听四组提示音，每组只数音调上升的次数（1 到 6 次），忽略下降音。按顺序输入四个数字，可重复播放。'),/\p{Script=Han}/u)
   }
 }
})
