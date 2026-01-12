use std::sync::Arc;

use reticulum::iface::kaonic::kaonic_grpc::KaonicGrpc;
use reticulum::iface::kaonic::{RadioConfig, RadioModule};
use reticulum::transport::{Transport, TransportConfig};
use tokio::sync::Mutex;

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("trace")).init();

    log::info!(">> packet retransmitter <<");

    let mut config = TransportConfig::default();
    config.set_retransmit(true);
    config.set_broadcast(false);

    let transport = Arc::new(Mutex::new(Transport::new(config)));

    let iface_mgr = transport.lock().await.iface_manager();
    {
        let mut mgr = iface_mgr.lock().await;
        let inner = KaonicGrpc::new(
            "http://127.0.0.1:8080",
            RadioConfig::new_for_module(RadioModule::RadioA),
            None,
        );
        let (context, _unreg) = mgr.new_context(inner, "127.0.0.1:8080".to_string());
        tokio::spawn(KaonicGrpc::spawn(context));
    }

    let _ = tokio::signal::ctrl_c().await;
}
