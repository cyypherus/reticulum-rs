use std::sync::Arc;
use std::time::Duration;

use rand_core::OsRng;
use tokio::time::sleep;

use reticulum::destination::link::LinkStatus;
use reticulum::destination::{DestinationName, SingleInputDestination};
use reticulum::identity::PrivateIdentity;
use reticulum::iface::tcp_client::TcpClient;
use reticulum::iface::tcp_server::TcpServer;
use reticulum::transport::{Transport, TransportConfig};

async fn create_node(
    name: &str,
    identity: PrivateIdentity,
    listen_port: Option<u16>,
    connect_ports: &[u16],
) -> Arc<Transport> {
    let mut config = TransportConfig::new(name, &identity, false);
    config.set_retransmit(true);
    let transport = Arc::new(Transport::new(config));

    let iface_mgr = transport.iface_manager();

    if let Some(port) = listen_port {
        let addr = format!("0.0.0.0:{}", port);
        let mut mgr = iface_mgr.lock().await;
        let inner = TcpServer::new(&addr, iface_mgr.clone());
        let (context, _unreg) = mgr.new_context(inner, addr);
        tokio::spawn(TcpServer::spawn(context));
    }

    for &port in connect_ports {
        let addr = format!("127.0.0.1:{}", port);
        iface_mgr.lock().await.spawn(
            TcpClient::new(&addr),
            addr,
            iface_mgr.clone(),
            TcpClient::spawn,
        );
    }

    transport
}

fn print_stats(label: &str, transport: &Transport) {
    let stats = transport.stats().snapshot();
    log::info!("=== {} STATS ===", label);
    log::info!(
        "  Received: {} pkts / {} bytes",
        stats.packets_received,
        stats.bytes_received
    );
    log::info!(
        "  Sent: {} pkts / {} bytes",
        stats.packets_sent,
        stats.bytes_sent
    );
    log::info!(
        "  Packets relayed: {} / {} bytes",
        stats.packets_relayed,
        stats.bytes_relayed
    );
    log::info!("  Announces relayed: {}", stats.announces_relayed);
    log::info!("  Proofs relayed: {}", stats.proofs_relayed);
    log::info!("  Link packets relayed: {}", stats.link_packets_relayed);
}

#[tokio::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    log::info!("=== RELAY STATS TEST (4 nodes) ===");
    log::info!("Topology: SENDER -> RELAY1 (5201) -> RELAY2 (5202) -> RECEIVER (5203)");
    log::info!("");

    let receiver_identity = PrivateIdentity::new_from_name("receiver");
    let receiver = create_node("receiver", receiver_identity.clone(), Some(5203), &[]).await;
    let dest_name = DestinationName::new("relay_test", "receiver");
    let receiver_dest = receiver
        .add_destination(receiver_identity.clone(), dest_name)
        .await;
    log::info!(
        "[RECEIVER] Destination: {}",
        receiver_dest.lock().await.desc
    );
    sleep(Duration::from_millis(300)).await;

    let relay2 = create_node(
        "relay2",
        PrivateIdentity::new_from_rand(OsRng),
        Some(5202),
        &[5203],
    )
    .await;
    log::info!("[RELAY2] Started");
    sleep(Duration::from_millis(300)).await;

    let relay1 = create_node(
        "relay1",
        PrivateIdentity::new_from_rand(OsRng),
        Some(5201),
        &[5202],
    )
    .await;
    log::info!("[RELAY1] Started");
    sleep(Duration::from_millis(300)).await;

    let sender = create_node(
        "sender",
        PrivateIdentity::new_from_rand(OsRng),
        None,
        &[5201],
    )
    .await;
    log::info!("[SENDER] Started");
    sleep(Duration::from_secs(1)).await;

    log::info!("");
    log::info!("[TEST] Announcing receiver destination...");
    receiver.send_announce(&receiver_dest, None).await;
    sleep(Duration::from_secs(4)).await;

    log::info!("");
    let receiver_hash = receiver_dest.lock().await.desc.address_hash;
    log::info!("[TEST] Requesting path to receiver from sender...");
    sender.request_path(&receiver_hash).await;
    sleep(Duration::from_secs(2)).await;

    let has_path = sender.has_path(&receiver_hash).await;
    log::info!("[TEST] Has path to receiver: {}", has_path);

    if has_path {
        log::info!("");
        log::info!("[TEST] Creating link from sender to receiver...");
        let link = sender.link(receiver_dest.lock().await.desc).await;

        for i in 0..20 {
            sleep(Duration::from_millis(500)).await;
            let status = link.lock().await.status();
            log::info!("[TEST] Link status (attempt {}): {:?}", i + 1, status);
            if status == LinkStatus::Active {
                log::info!("[TEST] Link established!");

                log::info!("[TEST] Sending data over link...");
                if let Ok(data_packet) = link.lock().await.data_packet(b"Hello from sender!") {
                    sender.send_packet(data_packet).await;
                }
                sleep(Duration::from_secs(1)).await;
                break;
            }
        }
    } else {
        log::warn!("[TEST] No path found - link test skipped");
    }

    log::info!("");
    print_stats("SENDER", &sender);
    log::info!("");
    print_stats("RELAY1", &relay1);
    log::info!("");
    print_stats("RELAY2", &relay2);
    log::info!("");
    print_stats("RECEIVER", &receiver);

    log::info!("");
    log::info!("Test complete.");
}
