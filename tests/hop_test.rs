use std::time::Duration;

use rand_core::OsRng;
use reticulum::{
    destination::DestinationName,
    identity::PrivateIdentity,
    iface::{tcp_client::TcpClient, tcp_server::TcpServer},
    transport::{Transport, TransportConfig},
};
use tokio::time;

async fn build_transport(name: &str, server_addr: &str, client_addr: &[&str]) -> Transport {
    let mut config = TransportConfig::new(name, &PrivateIdentity::new_from_rand(OsRng), true);
    config.set_retransmit(true);
    let transport = Transport::new(config);

    let iface_mgr = transport.iface_manager();
    {
        let mut mgr = iface_mgr.lock().await;
        let inner = TcpServer::new(server_addr, iface_mgr.clone());
        let (context, _unreg) = mgr.new_context(inner, server_addr.to_string());
        tokio::spawn(TcpServer::spawn(context));
    }

    for &addr in client_addr {
        iface_mgr.lock().await.spawn(
            TcpClient::new(addr),
            addr.to_string(),
            iface_mgr.clone(),
            TcpClient::spawn,
        );
    }

    log::info!("test: transport {} created", name);

    transport
}

#[tokio::test]
async fn calculate_hop_distance() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let mut transport_a = build_transport("a", "127.0.0.1:8081", &[]).await;
    let transport_b = build_transport("b", "127.0.0.1:8082", &["127.0.0.1:8081"]).await;
    let transport_c = build_transport("c", "127.0.0.1:8083", &["127.0.0.1:8082"]).await;

    let id_a = PrivateIdentity::new_from_name("a");

    let dest_a = transport_a
        .add_destination(id_a, DestinationName::new("test", "hop"))
        .await;

    let dest_a_hash = dest_a.lock().await.desc.address_hash;

    time::sleep(Duration::from_millis(500)).await;

    transport_a.send_announce(&dest_a, None).await;

    time::sleep(Duration::from_secs(3)).await;

    let hops_from_b = transport_b.path_hops(&dest_a_hash).await;
    let hops_from_c = transport_c.path_hops(&dest_a_hash).await;

    assert_eq!(hops_from_b, Some(0), "b should see a as 0 hops (direct)");
    assert_eq!(hops_from_c, Some(1), "c should see a as 1 hop (via b)");
}
