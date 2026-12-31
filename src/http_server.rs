//! Bound the pre-request header phase, live connections and draining.
//! The router additionally limits body size and handler execution time.
use axum::{Router, extract::ConnectInfo};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::{
    net::TcpListener,
    sync::watch,
    task::JoinSet,
    time::{Duration, sleep, timeout},
};
use tower::ServiceExt;

pub(super) async fn serve(listener: TcpListener, router: Router) {
    let mut tasks = JoinSet::new();
    let (stop, _) = watch::channel(false);
    let shutdown = super::shutdown();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _=&mut shutdown=>break,
            Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
            accepted=listener.accept(),if tasks.len()<1024=>{
                let (stream,addr)=match accepted{
                    Ok(v)=>v,
                    Err(e)=>{tracing::warn!(error=%e,"accept failed"); sleep(Duration::from_millis(200)).await; continue}
                };
                let app=router.clone();
                let mut drain=stop.subscribe();
                tasks.spawn(async move{
                    let service=service_fn(move |mut request:hyper::Request<hyper::body::Incoming>|{
                        request.extensions_mut().insert(ConnectInfo(addr));
                        app.clone().oneshot(request)
                    });
                    let conn=http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(15))
                        .max_buf_size(64*1024)
                        .serve_connection(TokioIo::new(stream),service);
                    tokio::pin!(conn);
                    tokio::select! {
                        _=&mut conn=>return,
                        _=drain.changed()=>{},
                        _=sleep(Duration::from_secs(120))=>{},
                    }
                    conn.as_mut().graceful_shutdown();
                    let _=timeout(Duration::from_secs(28),conn).await;
                });
            }
        }
    }
    stop.send_replace(true);
    while tasks.join_next().await.is_some() {}
}
