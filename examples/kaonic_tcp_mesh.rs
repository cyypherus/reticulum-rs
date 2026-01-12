use std::env;
use std::sync::Arc;

use reticulum::iface::kaonic::kaonic_grpc::KaonicGrpc;
use reticulum::iface::kaonic::{RadioConfig, RadioModule};
use reticulum::iface::tcp_client::TcpClient;
use reticulum::transport::{Transport, TransportConfig};
use tokio::sync::Mutex;

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("trace")).init();

    let args: Vec<String> = env::args().collect();

    let mut config = TransportConfig::default();
    config.set_retransmit(true);
    config.set_broadcast(false);

    let transport = Arc::new(Mutex::new(Transport::new(config)));

    if args.len() < 3 {
        println!("Usage: {} <tcp-server> <kaonic-grpc>", args[0]);
        return;
    }

    log::info!("start kaonic client");

    {
        let iface_mgr = transport.lock().await.iface_manager();
        let mut mgr = iface_mgr.lock().await;
        let inner = KaonicGrpc::new(
            format!("http://{}", &args[2]),
            RadioConfig::new_for_module(RadioModule::RadioA),
            None,
        );
        let (context, _unreg) = mgr.new_context(inner, args[2].clone());
        tokio::spawn(KaonicGrpc::spawn(context));
    }

    log::info!("start tcp client");

    {
        let iface_mgr = transport.lock().await.iface_manager();
        iface_mgr.lock().await.spawn(
            TcpClient::new(&args[1]),
            args[1].clone(),
            iface_mgr.clone(),
            TcpClient::spawn,
        );
    }

    let _ = tokio::signal::ctrl_c().await;
}
