//! Bound the pre-request header phase, live connections and draining.
//! The router additionally limits body size and handler execution time.
use axum::{Router, extract::ConnectInfo};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Weak},
};
use tokio::{
    net::TcpListener,
    sync::watch,
    task::JoinSet,
    time::{Duration, sleep, timeout},
};
use tower::ServiceExt;

const PER_IP: usize = 32;

#[derive(Default)]
struct Connections(HashMap<IpAddr, Weak<()>>);

impl Connections {
    // Only the accept loop can take a slot. Dropping a connection task
    // releases it, including on cancellation and header timeout.
    fn reserve(&mut self, addr: IpAddr, proxy: Option<IpAddr>) -> Option<Arc<()>> {
        let ip = addr.to_canonical();
        if proxy.is_some_and(|p| p.to_canonical() == ip) {
            return Some(Arc::new(()));
        }
        // Match a trusted proxy exactly before grouping direct IPv6 peers.
        let ip = match ip {
            IpAddr::V6(addr) => IpAddr::V6((u128::from(addr) & (u128::MAX << 64)).into()),
            ip => ip,
        };
        if let Some(slot) = self.0.get(&ip).and_then(Weak::upgrade) {
            return (Arc::strong_count(&slot) <= PER_IP).then_some(slot);
        }
        if self.0.len() >= 1024 {
            self.0.retain(|_, entry| entry.strong_count() > 0);
        }
        let slot = Arc::new(());
        self.0.insert(ip, Arc::downgrade(&slot));
        Some(slot)
    }
}

pub(super) async fn serve(listener: TcpListener, router: Router, proxy: Option<IpAddr>) {
    let mut tasks = JoinSet::new();
    let mut connections = Connections::default();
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
                let Some(slot) = connections.reserve(addr.ip(), proxy) else { continue };
                let app=router.clone();
                let mut drain=stop.subscribe();
                tasks.spawn(async move{
                    let _slot = slot;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_ipv6_uses_the_subnet_but_only_the_exact_proxy_is_exempt() {
        let mut peers = Connections::default();
        let proxy = "2001:db8:5:1::1".parse().unwrap();
        let host = "2001:db8:5:1::2".parse().unwrap();
        let sibling = "2001:db8:5:1::3".parse().unwrap();
        let other = "2001:db8:5:2::2".parse().unwrap();
        let mut slots: Vec<_> = (0..PER_IP)
            .map(|_| peers.reserve(host, Some(proxy)).unwrap())
            .collect();
        assert!(peers.reserve(sibling, Some(proxy)).is_none());
        assert!(peers.reserve(proxy, Some(proxy)).is_some());
        assert!(peers.reserve(proxy, None).is_none());
        assert!(peers.reserve(other, Some(proxy)).is_some());
        slots.pop();
        assert!(peers.reserve(sibling, Some(proxy)).is_some());
    }

    #[test]
    fn direct_slots_are_per_ip_and_released_on_drop() {
        let mut peers = Connections::default();
        let a = "192.0.2.1".parse().unwrap();
        let b = "192.0.2.2".parse().unwrap();
        let mut slots: Vec<_> = (0..PER_IP)
            .map(|_| peers.reserve(a, None).unwrap())
            .collect();
        assert!(
            peers
                .reserve("::ffff:192.0.2.1".parse().unwrap(), None)
                .is_none()
        );
        assert!(peers.reserve(b, None).is_some());
        assert!(peers.reserve(a, Some(a)).is_some());
        assert!(peers.reserve(a, Some(b)).is_none());
        slots.pop();
        assert!(peers.reserve(a, None).is_some());
    }
}
