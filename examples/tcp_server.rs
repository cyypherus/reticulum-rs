use rand_core::OsRng;
use reticulum::identity::PrivateIdentity;
use reticulum::iface::tcp_server::TcpServer;
use reticulum::transport::{Transport, TransportConfig};

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("trace")).init();

    log::info!(">>> TCP SERVER APP <<<");

    let transport = Transport::new(TransportConfig::new(
        "server",
        &PrivateIdentity::new_from_rand(OsRng),
        true,
    ));

    let iface_mgr = transport.iface_manager();
    {
        let mut mgr = iface_mgr.lock().await;
        let inner = TcpServer::new("0.0.0.0:4242", iface_mgr.clone());
        let (context, _unreg) = mgr.new_context(inner, "0.0.0.0:4242".to_string());
        tokio::spawn(TcpServer::spawn(context));
    }

    let _ = tokio::signal::ctrl_c().await;

    log::info!("exit");
}
