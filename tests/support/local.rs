use axum::{body::{Body,to_bytes},http::{Request,StatusCode},Router};
use serde_json::{Value,json};
use tower::ServiceExt;

use sqlx::PgPool;
use uuid::Uuid;

const ORIGIN:&str = "http://localhost:7000";
const PASSWORD:&str="Sky glass maple 7421";
struct Browser { router:Router, origin:String, device:&'static str, language:&'static str, timezone:&'static str, cookies:std::collections::BTreeMap<String,String> }
impl Browser {
    fn new(router:Router)->Self { Self{router,origin:ORIGIN.to_owned(),device:"DN7 integration desktop",language:"zh-CN",timezone:"Asia/Shanghai",cookies:Default::default()} }
    async fn request(&mut self,method:&str,path:&str,payload:Value)->(StatusCode,Value) {
        let request=Request::builder().uri(path).method(method)
            .header("Origin",&self.origin).header("x-dn7-request","1")
            .header("x-dn7-language",self.language).header("x-dn7-timezone",self.timezone)
            .header("user-agent",self.device)
            .header("cookie", self.cookies.iter().map(|(k,v)|format!("{k}={v}")).collect::<Vec<_>>().join("; "))
            .header("content-type","application/json")
            .body(if method=="GET"{Body::empty()}else{Body::from(payload.to_string())}).unwrap();
        let r=self.router.clone().oneshot(request).await.unwrap();
        let status=r.status();
        for set in r.headers().get_all("set-cookie") {
            let (key,value)=set.to_str().unwrap().split(';').next().unwrap().split_once('=').unwrap();
            self.cookies.insert(key.to_string(),value.to_string());
        }
        let data=to_bytes(r.into_body(),4*1024*1024).await.unwrap();
        let outcome:Value=serde_json::from_slice(&data).unwrap_or_default();
        (status,outcome)
    }
    async fn call(&mut self,method:&str,path:&str,payload:Value,expect:u16)->Value {
        let (status,outcome)=self.request(method,path,payload).await;
        assert_eq!(status,StatusCode::from_u16(expect).unwrap(),"{method} {path}: {:?}",outcome.get("error"));
        outcome
    }
    async fn get(&mut self,p:&str,expect:u16)->Value {self.call("GET",&format!("/api/v1/{p}"),Value::Null,expect).await}
    async fn post(&mut self,p:&str,mut body:Value,expect:u16)->Value {
        if matches!(p,"auth/register"|"auth/login"|"auth/forgot"|"auth/appeal/start") && body.get("human_ticket").is_none() && body["ticket"].is_null() && body["email_ticket"].is_null(){
            let action=p.split('/').nth(1).unwrap();
            let mut step=self.call("POST","/api/v1/auth/verify/start",json!({"action":action}),200).await;
            if step["stage"]=="click"{
                step=self.call("POST","/api/v1/auth/verify/solve",json!({"ticket":step["ticket"],"action":action}),200).await;
            }
            assert_eq!(step["stage"],"passed","test case needs interactive check for {p}");
            body["human_ticket"]=step["ticket"].clone();
        }
        self.call("POST",&format!("/api/v1/{p}"),body,expect).await
    }
}
struct Instance {database:String,root:PgPool,state:State,router:Router,setup:String}
impl Instance {
    async fn configured(configure:impl FnOnce(&mut Config))->Self{
        let mut db=url::Url::parse(&std::env::var("TEST_DATABASE_URL").unwrap()).unwrap();
        assert!(matches!(db.host_str(),Some("localhost"|"127.0.0.1")));
        let redis=std::env::var("TEST_REDIS_URL").unwrap();
        assert!(matches!(url::Url::parse(&redis).unwrap().host_str(),Some("localhost"|"127.0.0.1")));
        let root=PgPool::connect(db.as_str()).await.unwrap();
        let database=format!("dn7test_{}",Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE DATABASE {database}")).execute(&root).await.unwrap();
        db.set_path(&database);
        let mut cfg=Config::development(db.to_string(),redis,ORIGIN.to_owned()).unwrap();
        cfg.namespace=database.clone();
        configure(&mut cfg);
        let setup=cfg.bootstrap.clone();
        let state=State::connect(cfg).await.unwrap();
        let router=app(state.clone());
        Self{database,root,state,router,setup}
    }
    fn browser(&self)->Browser {Browser{origin:self.state.cfg.issuer.clone(),..Browser::new(self.router.clone())}}
    async fn enrolled_system_admin(&self)->(Browser,totp_rs::TOTP) {
        let mut system_admin=self.browser();
        let challenge=system_admin.post("auth/setup",json!({"bootstrap":self.setup}),200).await;
        let otp=totp_rs::TOTP::from_url(challenge["uri"].as_str().unwrap()).unwrap().generate_current().unwrap();
        let mut data=registration("AdminDemo");
        data["ticket"]=challenge["ticket"].clone();
        data["otp"]=json!(otp);
        let result=system_admin.post("auth/register",data,200).await;
        assert_eq!(result["user"]["id"],10001);
        assert_eq!(result["user"]["system_admin"],true);
        assert!(result["user"].get("owner").is_none());
        (system_admin,totp_rs::TOTP::from_url(challenge["uri"].as_str().unwrap()).unwrap())
    }
    async fn close(self){
        // A connection can finish its async return after the first idle queue drain.
        tokio::time::timeout(std::time::Duration::from_secs(5),async {
            loop {
                self.state.pool.close().await;
                if self.state.pool.size()==0 {break;}
                tokio::task::yield_now().await;
            }
        }).await.expect("test pool did not close");
        sqlx::query(&format!("DROP DATABASE {}",self.database)).execute(&self.root).await.unwrap();
    }
}
fn registration(name:&str)->Value {json!({"username":name,"nickname":"测试用户","password":PASSWORD,"confirm":PASSWORD,"accepted":true,"remember":true})}
