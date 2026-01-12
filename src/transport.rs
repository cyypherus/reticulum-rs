use alloc::sync::Arc;
use announce_limits::AnnounceLimits;
use announce_table::AnnounceTable;
use link_table::LinkTable;
use packet_cache::PacketCache;
use path_table::PathTable;
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::oneshot;
use tokio::time;
use tokio_util::sync::CancellationToken;

use tokio::sync::broadcast;
use tokio::sync::Mutex;
use tokio::sync::MutexGuard;

use crate::destination::link::Link;
use crate::destination::link::LinkEventData;
use crate::destination::link::LinkHandleResult;
use crate::destination::link::LinkId;
use crate::destination::link::LinkStatus;
use crate::destination::DestinationAnnounce;
use crate::destination::DestinationDesc;
use crate::destination::DestinationHandleStatus;
use crate::destination::DestinationName;
use crate::destination::SingleInputDestination;
use crate::destination::SingleOutputDestination;

use crate::hash::AddressHash;
use crate::hash::Hash;
use crate::hash::HASH_SIZE;
use crate::identity::PrivateIdentity;

use crate::iface::InterfaceManager;
use crate::iface::InterfaceRxReceiver;
use crate::iface::RxMessage;
use crate::iface::TxMessage;
use crate::iface::TxMessageType;

use crate::packet::DestinationType;
use crate::packet::Header;
use crate::packet::HeaderType;
use crate::packet::IfacFlag;
use crate::packet::Packet;
use crate::packet::PacketContext;
use crate::packet::PacketDataBuffer;
use crate::packet::PacketType;
use crate::packet::PropagationType;

mod announce_limits;
mod announce_table;
mod link_table;
mod packet_cache;
mod path_table;
mod reverse_table;
mod stats;

use reverse_table::ReverseTable;
pub use stats::{TransportStats, TransportStatsSnapshot};

// TODO: Configure via features
const PACKET_TRACE: bool = false;
pub const PATHFINDER_M: usize = 128; // Max hops

const INTERVAL_LINKS_CHECK: Duration = Duration::from_secs(1);
const INTERVAL_INPUT_LINK_CLEANUP: Duration = Duration::from_secs(20);
const INTERVAL_OUTPUT_LINK_RESTART: Duration = Duration::from_secs(60);
const INTERVAL_OUTPUT_LINK_KEEP: Duration = Duration::from_secs(5);
const LINK_ESTABLISHMENT_TIMEOUT_PER_HOP: Duration = Duration::from_secs(6);
const LINK_ESTABLISHMENT_BASE_TIMEOUT: Duration = Duration::from_secs(15);
const INTERVAL_IFACE_CLEANUP: Duration = Duration::from_secs(10);
const INTERVAL_ANNOUNCES_RETRANSMIT: Duration = Duration::from_secs(1);
const INTERVAL_KEEP_PACKET_CACHED: Duration = Duration::from_secs(180);
const INTERVAL_PACKET_CACHE_CLEANUP: Duration = Duration::from_secs(90);

// Other constants
const KEEP_ALIVE_REQUEST: u8 = 0xFF;
const KEEP_ALIVE_RESPONSE: u8 = 0xFE;

#[derive(Clone)]
pub struct ReceivedData {
    pub destination: AddressHash,
    pub data: PacketDataBuffer,
}

pub struct TransportConfig {
    name: String,
    identity: PrivateIdentity,
    broadcast: bool,
    retransmit: bool,
}

#[derive(Clone)]
pub struct AnnounceEvent {
    pub destination: Arc<Mutex<SingleOutputDestination>>,
    pub app_data: PacketDataBuffer,
}

enum TransportCommand {
    SendPacket(Packet),
    SendAnnounce(Packet),
    RequestPath(AddressHash),
    HasPath(AddressHash, oneshot::Sender<bool>),
    PathHops(AddressHash, oneshot::Sender<Option<u8>>),
    GetLink(DestinationDesc, oneshot::Sender<Arc<Mutex<Link>>>),
    AddDestination(
        PrivateIdentity,
        DestinationName,
        oneshot::Sender<Arc<Mutex<SingleInputDestination>>>,
    ),
    HasDestination(AddressHash, oneshot::Sender<bool>),
}

struct TransportHandler {
    config: TransportConfig,
    iface_manager: Arc<Mutex<InterfaceManager>>,
    announce_tx: broadcast::Sender<AnnounceEvent>,

    path_table: PathTable,
    announce_table: AnnounceTable,
    link_table: LinkTable,
    reverse_table: ReverseTable,
    single_in_destinations: HashMap<AddressHash, Arc<Mutex<SingleInputDestination>>>,
    single_out_destinations: HashMap<AddressHash, Arc<Mutex<SingleOutputDestination>>>,

    announce_limits: AnnounceLimits,

    out_links: HashMap<AddressHash, Arc<Mutex<Link>>>,
    in_links: HashMap<AddressHash, Arc<Mutex<Link>>>,

    packet_cache: Mutex<PacketCache>,

    stats: Arc<TransportStats>,

    link_in_event_tx: broadcast::Sender<LinkEventData>,
    received_data_tx: broadcast::Sender<ReceivedData>,

    cancel: CancellationToken,
}

pub struct Transport {
    name: String,
    cmd_tx: mpsc::Sender<TransportCommand>,
    announce_tx: broadcast::Sender<AnnounceEvent>,
    link_in_event_tx: broadcast::Sender<LinkEventData>,
    link_out_event_tx: broadcast::Sender<LinkEventData>,
    received_data_tx: broadcast::Sender<ReceivedData>,
    iface_messages_tx: broadcast::Sender<RxMessage>,
    iface_manager: Arc<Mutex<InterfaceManager>>,
    stats: Arc<TransportStats>,
    cancel: CancellationToken,
}

impl TransportConfig {
    pub fn new<T: Into<String>>(name: T, identity: &PrivateIdentity, broadcast: bool) -> Self {
        Self {
            name: name.into(),
            identity: identity.clone(),
            broadcast,
            retransmit: false,
        }
    }

    pub fn set_retransmit(&mut self, retransmit: bool) {
        self.retransmit = retransmit;
    }
    pub fn set_broadcast(&mut self, broadcast: bool) {
        self.broadcast = broadcast;
    }
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            name: "tp".into(),
            identity: PrivateIdentity::new_from_rand(OsRng),
            broadcast: false,
            retransmit: false,
        }
    }
}

impl Transport {
    pub fn new(config: TransportConfig) -> Self {
        let (announce_tx, _) = tokio::sync::broadcast::channel(16);
        let (link_in_event_tx, _) = tokio::sync::broadcast::channel(16);
        let (link_out_event_tx, _) = tokio::sync::broadcast::channel(16);
        let (received_data_tx, _) = tokio::sync::broadcast::channel(16);
        let (iface_messages_tx, _) = tokio::sync::broadcast::channel(16);
        let (cmd_tx, cmd_rx) = mpsc::channel::<TransportCommand>(64);

        let mut iface_manager = InterfaceManager::new(16);

        let rx_receiver = iface_manager.take_receiver();

        let iface_manager = Arc::new(Mutex::new(iface_manager));

        let stats = Arc::new(TransportStats::new());

        let cancel = CancellationToken::new();
        let name = config.name.clone();
        let handler = Arc::new(Mutex::new(TransportHandler {
            config,
            iface_manager: iface_manager.clone(),
            announce_table: AnnounceTable::new(),
            link_table: LinkTable::new(),
            reverse_table: ReverseTable::new(),
            path_table: PathTable::new(),
            single_in_destinations: HashMap::new(),
            single_out_destinations: HashMap::new(),
            announce_limits: AnnounceLimits::new(),
            out_links: HashMap::new(),
            in_links: HashMap::new(),
            packet_cache: Mutex::new(PacketCache::new()),
            stats: stats.clone(),
            announce_tx: announce_tx.clone(),
            link_in_event_tx: link_in_event_tx.clone(),
            received_data_tx: received_data_tx.clone(),
            cancel: cancel.clone(),
        }));

        {
            let handler = handler.clone();
            tokio::spawn(manage_transport(
                handler,
                rx_receiver,
                cmd_rx,
                link_out_event_tx.clone(),
                iface_messages_tx.clone(),
            ));
        }

        Self {
            name,
            cmd_tx,
            announce_tx,
            iface_manager,
            link_in_event_tx,
            link_out_event_tx,
            received_data_tx,
            iface_messages_tx,
            stats,
            cancel,
        }
    }

    pub fn iface_manager(&self) -> Arc<Mutex<InterfaceManager>> {
        self.iface_manager.clone()
    }

    pub fn iface_rx(&self) -> broadcast::Receiver<RxMessage> {
        self.iface_messages_tx.subscribe()
    }

    pub fn recv_announces(&self) -> broadcast::Receiver<AnnounceEvent> {
        self.announce_tx.subscribe()
    }

    pub async fn send_packet(&self, packet: Packet) {
        let _ = self.cmd_tx.send(TransportCommand::SendPacket(packet)).await;
    }

    pub async fn send_announce(
        &self,
        destination: &Arc<Mutex<SingleInputDestination>>,
        app_data: Option<&[u8]>,
    ) {
        let packet = destination
            .lock()
            .await
            .announce(OsRng, app_data)
            .expect("valid announce packet");
        let _ = self
            .cmd_tx
            .send(TransportCommand::SendAnnounce(packet))
            .await;
    }

    pub fn out_link_events(&self) -> broadcast::Receiver<LinkEventData> {
        self.link_out_event_tx.subscribe()
    }

    pub fn in_link_events(&self) -> broadcast::Receiver<LinkEventData> {
        self.link_in_event_tx.subscribe()
    }

    pub fn received_data_events(&self) -> broadcast::Receiver<ReceivedData> {
        self.received_data_tx.subscribe()
    }

    pub async fn add_destination(
        &self,
        identity: PrivateIdentity,
        name: DestinationName,
    ) -> Arc<Mutex<SingleInputDestination>> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(TransportCommand::AddDestination(identity, name, tx))
            .await;
        rx.await.expect("add_destination response")
    }

    pub async fn has_destination(&self, address: &AddressHash) -> bool {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(TransportCommand::HasDestination(*address, tx))
            .await;
        rx.await.unwrap_or(false)
    }

    pub async fn has_path(&self, address: &AddressHash) -> bool {
        let (tx, rx) = oneshot::channel();
        log::debug!("tp: sending HasPath command for {}", address);
        match self
            .cmd_tx
            .send(TransportCommand::HasPath(*address, tx))
            .await
        {
            Ok(_) => log::debug!("tp: HasPath command sent successfully"),
            Err(e) => {
                log::error!("tp: failed to send HasPath command: {}", e);
                return false;
            }
        }
        match rx.await {
            Ok(result) => {
                log::debug!("tp: HasPath result: {}", result);
                result
            }
            Err(e) => {
                log::error!("tp: HasPath response error: {}", e);
                false
            }
        }
    }

    pub async fn path_hops(&self, address: &AddressHash) -> Option<u8> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(TransportCommand::PathHops(*address, tx))
            .await;
        rx.await.ok().flatten()
    }

    pub async fn request_path(&self, destination_hash: &AddressHash) {
        let _ = self
            .cmd_tx
            .send(TransportCommand::RequestPath(*destination_hash))
            .await;
    }

    pub async fn link(&self, destination: DestinationDesc) -> Arc<Mutex<Link>> {
        let (tx, rx) = oneshot::channel();
        let _ = self
            .cmd_tx
            .send(TransportCommand::GetLink(destination, tx))
            .await;
        rx.await.expect("link response")
    }

    pub fn stats(&self) -> Arc<TransportStats> {
        self.stats.clone()
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn process_command(
    handler: &Arc<Mutex<TransportHandler>>,
    cmd: TransportCommand,
    link_out_event_tx: &broadcast::Sender<LinkEventData>,
) {
    log::debug!("tp: process_command acquiring handler lock");
    let mut h = handler.lock().await;
    log::debug!("tp: process_command got handler lock");
    match cmd {
        TransportCommand::SendPacket(packet) => {
            log::debug!("tp: SendPacket command for {:?}", packet.header.packet_type);
            let (routed_packet, maybe_iface) = h.path_table.handle_packet(&packet);
            if let Some(iface) = maybe_iface {
                h.send(TxMessage {
                    tx_type: TxMessageType::Direct(iface),
                    packet: routed_packet,
                })
                .await;
            } else {
                h.send_packet(packet).await;
            }
        }
        TransportCommand::SendAnnounce(packet) => {
            h.send_packet(packet).await;
        }
        TransportCommand::RequestPath(destination_hash) => {
            log::debug!("tp: RequestPath for {}", destination_hash);
            let path_request_dest = DestinationName::new("rnstransport", "path.request");
            let name_hash = path_request_dest.as_name_hash_slice();
            let dest_hash = AddressHash::new_from_hash(&Hash::new_from_slice(name_hash));

            let mut random_bytes = [0u8; 16];
            OsRng.fill_bytes(&mut random_bytes);
            let request_tag = Hash::new_from_slice(&random_bytes);

            let mut data = PacketDataBuffer::new();
            data.safe_write(destination_hash.as_slice());
            data.safe_write(&request_tag.as_slice()[..16]);

            let packet = Packet {
                header: Header {
                    destination_type: DestinationType::Plain,
                    packet_type: PacketType::Data,
                    propagation_type: PropagationType::Broadcast,
                    ..Default::default()
                },
                ifac: None,
                destination: dest_hash,
                transport: None,
                context: PacketContext::None,
                data,
            };

            log::debug!(
                "tp({}): sending path request for {}",
                h.config.name,
                destination_hash
            );
            h.send_packet(packet).await;
        }
        TransportCommand::GetLink(destination, tx) => {
            let existing = h.out_links.get(&destination.address_hash).cloned();
            let link = if let Some(link) = existing {
                if link.lock().await.status() != LinkStatus::Closed {
                    link
                } else {
                    log::warn!("tp({}): link was closed, creating new", h.config.name);
                    let mut new_link = Link::new(destination, link_out_event_tx.clone());
                    let packet = new_link.request();
                    let link = Arc::new(Mutex::new(new_link));
                    let (routed_packet, maybe_iface) = h.path_table.handle_packet(&packet);
                    if let Some(iface) = maybe_iface {
                        h.send(TxMessage {
                            tx_type: TxMessageType::Direct(iface),
                            packet: routed_packet,
                        })
                        .await;
                    } else {
                        h.send_packet(packet).await;
                    }
                    h.out_links.insert(destination.address_hash, link.clone());
                    link
                }
            } else {
                let mut new_link = Link::new(destination, link_out_event_tx.clone());
                let packet = new_link.request();
                log::debug!(
                    "tp({}): create new link {} for destination {}",
                    h.config.name,
                    new_link.id(),
                    destination
                );
                let link = Arc::new(Mutex::new(new_link));
                let (routed_packet, maybe_iface) = h.path_table.handle_packet(&packet);
                if let Some(iface) = maybe_iface {
                    h.send(TxMessage {
                        tx_type: TxMessageType::Direct(iface),
                        packet: routed_packet,
                    })
                    .await;
                } else {
                    h.send_packet(packet).await;
                }
                h.out_links.insert(destination.address_hash, link.clone());
                link
            };
            let _ = tx.send(link);
        }
        TransportCommand::AddDestination(identity, name, tx) => {
            let destination = SingleInputDestination::new(identity, name);
            let address_hash = destination.desc.address_hash;
            log::debug!("tp({}): add destination {}", h.config.name, address_hash);
            let destination = Arc::new(Mutex::new(destination));
            h.single_in_destinations
                .insert(address_hash, destination.clone());
            let _ = tx.send(destination);
        }
        TransportCommand::HasPath(address, tx) => {
            let result = h.path_table.next_hop(&address).is_some();
            log::debug!("tp: HasPath {} = {}", address, result);
            let _ = tx.send(result);
        }
        TransportCommand::PathHops(address, tx) => {
            let result = h.path_table.hops(&address);
            log::debug!("tp: PathHops {} = {:?}", address, result);
            let _ = tx.send(result);
        }
        TransportCommand::HasDestination(address, tx) => {
            let result = h.has_destination(&address);
            let _ = tx.send(result);
        }
    }
}

impl TransportHandler {
    async fn send_packet(&self, packet: Packet) {
        let message = TxMessage {
            tx_type: TxMessageType::Broadcast(None),
            packet,
        };

        self.send(message).await;
    }

    async fn send(&self, message: TxMessage) {
        self.stats.record_packet_sent(message.packet.wire_size());
        self.packet_cache.lock().await.update(&message.packet);
        self.iface_manager.lock().await.send(message).await;
    }

    fn has_destination(&self, address: &AddressHash) -> bool {
        self.single_in_destinations.contains_key(address)
    }

    async fn filter_duplicate_packets(&self, packet: &Packet) -> bool {
        let mut allow_duplicate = false;

        match packet.header.packet_type {
            PacketType::Announce => {
                return true;
            }
            PacketType::Proof => {
                if packet.context == PacketContext::LinkRequestProof {
                    if let Some(link) = self.in_links.get(&packet.destination) {
                        if link.lock().await.status().not_yet_active() {
                            allow_duplicate = true;
                        }
                    }
                }
            }
            _ => {}
        }

        let is_new = self.packet_cache.lock().await.update(packet);

        is_new || allow_duplicate
    }

    async fn handle_cache_request(&self, packet: &Packet) -> Option<Packet> {
        if packet.context != PacketContext::CacheRequest {
            return None;
        }

        if packet.data.len() != HASH_SIZE {
            return None;
        }

        let requested_hash = Hash::from_bytes(packet.data.as_slice());
        let cached = self.packet_cache.lock().await.get_packet(&requested_hash);

        if cached.is_some() {
            log::debug!(
                "tp({}): cache request hit for hash {}",
                self.config.name,
                requested_hash
            );
        }

        cached
    }

    fn should_cache_packet(packet: &Packet) -> bool {
        !matches!(
            packet.header.packet_type,
            PacketType::Announce | PacketType::Proof
        )
    }
}

async fn handle_proof<'a>(
    packet: &Packet,
    mut handler: MutexGuard<'a, TransportHandler>,
    receiving_iface: AddressHash,
) {
    log::trace!(
        "tp({}): handle proof for {}",
        handler.config.name,
        packet.destination
    );

    for link in handler.out_links.values() {
        let mut link = link.lock().await;
        match link.handle_packet(packet) {
            LinkHandleResult::Activated => {
                let rtt_packet = link.create_rtt();
                handler.send_packet(rtt_packet).await;
            }
            _ => {}
        }
    }

    let maybe_packet = handler.link_table.handle_proof(packet, receiving_iface);

    if let Some((packet, iface)) = maybe_packet {
        handler.stats.record_proof_relayed();
        handler
            .send(TxMessage {
                tx_type: TxMessageType::Direct(iface),
                packet,
            })
            .await;
        return;
    }

    if let Some((packet, iface)) = handler.reverse_table.handle_proof(packet, receiving_iface) {
        handler.stats.record_proof_relayed();
        handler
            .send(TxMessage {
                tx_type: TxMessageType::Direct(iface),
                packet,
            })
            .await;
    }
}

async fn handle_transport_packet<'a>(
    packet: &Packet,
    received_from: AddressHash,
    handler: &mut MutexGuard<'a, TransportHandler>,
) -> bool {
    let transport_id = match packet.transport {
        Some(id) => id,
        None => return false,
    };

    if packet.header.packet_type == PacketType::Announce {
        return false;
    }

    let our_hash = handler.config.identity.address_hash();
    if transport_id != *our_hash {
        log::trace!(
            "tp({}): transport packet not for us: transport={} our_hash={} pkt_type={:?}",
            handler.config.name,
            transport_id,
            our_hash,
            packet.header.packet_type
        );
        return false;
    }

    let entry = match handler.path_table.next_hop_full(&packet.destination) {
        Some(e) => e,
        None => {
            log::debug!(
                "tp({}): transport packet for {} but no path to destination",
                handler.config.name,
                packet.destination
            );
            return false;
        }
    };

    let (next_hop, outbound_iface) = entry;
    let remaining_hops = handler.path_table.hops(&packet.destination).unwrap_or(0);

    // For link requests with MTU signalling bytes (67 bytes), strip the MTU bytes
    // since we don't track interface MTUs (disable MTU upgrade).
    // Link request data: ECPUBSIZE (64) or ECPUBSIZE + LINK_MTU_SIZE (67)
    const ECPUBSIZE: usize = 64;
    const LINK_MTU_SIZE: usize = 3;

    let forwarded_data = if packet.header.packet_type == PacketType::LinkRequest
        && packet.data.len() == ECPUBSIZE + LINK_MTU_SIZE
    {
        log::debug!(
            "tp({}): stripping MTU signalling bytes from link request (disabling MTU upgrade)",
            handler.config.name
        );
        PacketDataBuffer::new_from_slice(&packet.data.as_slice()[..ECPUBSIZE])
    } else {
        packet.data
    };

    // Python Transport.py lines 1433-1449
    let forwarded_packet = if remaining_hops > 1 {
        // More than 1 hop: keep Type2 header with new next_hop
        Packet {
            header: Header {
                ifac_flag: IfacFlag::Authenticated,
                header_type: HeaderType::Type2,
                propagation_type: packet.header.propagation_type,
                destination_type: packet.header.destination_type,
                packet_type: packet.header.packet_type,
                hops: packet.header.hops + 1,
            },
            ifac: None,
            destination: packet.destination,
            transport: Some(next_hop),
            context: packet.context,
            data: forwarded_data,
        }
    } else if remaining_hops == 1 {
        // Exactly 1 hop: strip transport headers, convert to Type1 broadcast
        Packet {
            header: Header {
                ifac_flag: IfacFlag::Authenticated,
                header_type: HeaderType::Type1,
                propagation_type: PropagationType::Broadcast,
                destination_type: packet.header.destination_type,
                packet_type: packet.header.packet_type,
                hops: packet.header.hops + 1,
            },
            ifac: None,
            destination: packet.destination,
            transport: None,
            context: packet.context,
            data: forwarded_data,
        }
    } else {
        // remaining_hops == 0: destination directly reachable, keep original header format
        Packet {
            header: Header {
                ifac_flag: packet.header.ifac_flag,
                header_type: packet.header.header_type,
                propagation_type: packet.header.propagation_type,
                destination_type: packet.header.destination_type,
                packet_type: packet.header.packet_type,
                hops: packet.header.hops + 1,
            },
            ifac: packet.ifac,
            destination: packet.destination,
            transport: packet.transport,
            context: packet.context,
            data: forwarded_data,
        }
    };

    if packet.header.packet_type == PacketType::LinkRequest {
        // Get the destination identity from single_out_destinations for signature validation
        let destination_identity = match handler.single_out_destinations.get(&packet.destination) {
            Some(dest) => dest.lock().await.identity,
            None => {
                log::debug!(
                    "tp({}): dropping link request for {} - no identity available (announce not received)",
                    handler.config.name,
                    packet.destination
                );
                return false;
            }
        };

        handler.link_table.add(
            packet,
            packet.destination,
            destination_identity,
            received_from,
            next_hop,
            outbound_iface,
            remaining_hops,
        );
        handler.stats.record_link_packet_relayed();
    } else {
        let truncated_hash = packet.truncated_hash();
        handler
            .reverse_table
            .add(truncated_hash, received_from, outbound_iface);
    }

    handler.stats.record_packet_relayed(packet.wire_size());

    // Refresh path table timestamp (Python line 1504)
    handler.path_table.refresh(&packet.destination);

    log::debug!(
        "tp({}): forwarding transport packet {} -> {} via {}",
        handler.config.name,
        packet.destination,
        next_hop,
        outbound_iface
    );

    handler
        .send(TxMessage {
            tx_type: TxMessageType::Direct(outbound_iface),
            packet: forwarded_packet,
        })
        .await;

    true
}

async fn send_to_next_hop<'a>(
    packet: &Packet,
    handler: &MutexGuard<'a, TransportHandler>,
    lookup: Option<AddressHash>,
) -> bool {
    let (packet, maybe_iface) = handler.path_table.handle_inbound_packet(packet, lookup);

    if let Some(iface) = maybe_iface {
        handler
            .send(TxMessage {
                tx_type: TxMessageType::Direct(iface),
                packet,
            })
            .await;
    }

    maybe_iface.is_some()
}

async fn handle_keepalive_response<'a>(
    packet: &Packet,
    handler: &MutexGuard<'a, TransportHandler>,
) -> bool {
    if packet.context == PacketContext::KeepAlive {
        if packet.data.as_slice()[0] == KEEP_ALIVE_RESPONSE {
            let lookup = handler.link_table.handle_keepalive(packet);

            if let Some((propagated, iface)) = lookup {
                handler
                    .send(TxMessage {
                        tx_type: TxMessageType::Direct(iface),
                        packet: propagated,
                    })
                    .await;
            }

            return true;
        }
    }

    false
}

async fn handle_data<'a>(
    packet: &Packet,
    mut handler: MutexGuard<'a, TransportHandler>,
    receiving_iface: AddressHash,
) {
    let mut data_handled = false;

    if packet.header.destination_type == DestinationType::Link {
        if let Some(link) = handler.in_links.get(&packet.destination).cloned() {
            let mut link = link.lock().await;
            let result = link.handle_packet(packet);
            match result {
                LinkHandleResult::KeepAlive => {
                    let packet = link.keep_alive_packet(KEEP_ALIVE_RESPONSE);
                    handler.send_packet(packet).await;
                }
                _ => {}
            }
        }

        log::trace!(
            "tp({}): handle_data for link dest={}, out_links count={}",
            handler.config.name,
            packet.destination,
            handler.out_links.len()
        );
        for link in handler.out_links.values() {
            let mut link = link.lock().await;
            log::trace!(
                "tp({}): checking out_link id={} for packet dest={}",
                handler.config.name,
                link.id(),
                packet.destination
            );
            let _ = link.handle_packet(packet);
            data_handled = true;
        }

        if handle_keepalive_response(packet, &handler).await {
            return;
        }

        if let Some((forwarded, outbound_iface)) = handler
            .link_table
            .forward_link_packet(packet, receiving_iface)
        {
            handler.stats.record_link_packet_relayed();
            handler
                .send(TxMessage {
                    tx_type: TxMessageType::Direct(outbound_iface),
                    packet: forwarded,
                })
                .await;

            log::trace!(
                "tp({}): forwarded packet to remote link {}",
                handler.config.name,
                packet.destination
            );
        }
    }

    if packet.header.destination_type == DestinationType::Single {
        if let Some(_destination) = handler
            .single_in_destinations
            .get(&packet.destination)
            .cloned()
        {
            data_handled = true;

            handler
                .received_data_tx
                .send(ReceivedData {
                    destination: packet.destination.clone(),
                    data: packet.data.clone(),
                })
                .ok();
        } else {
            data_handled = send_to_next_hop(packet, &handler, None).await;
        }
    }

    if data_handled {
        log::trace!(
            "tp({}): handle data request for {} dst={:2x} ctx={:2x}",
            handler.config.name,
            packet.destination,
            packet.header.destination_type as u8,
            packet.context as u8,
        );
    }
}

async fn handle_announce<'a>(
    packet: &Packet,
    mut handler: MutexGuard<'a, TransportHandler>,
    iface: AddressHash,
) {
    handler.stats.record_announce_received();

    if let Some(blocked_until) = handler.announce_limits.check(&packet.destination) {
        log::info!(
            "tp({}): too many announces from {}, blocked for {} seconds",
            handler.config.name,
            &packet.destination,
            blocked_until.as_secs(),
        );
        return;
    }

    let destination_known = handler.has_destination(&packet.destination);

    if let Ok(result) = DestinationAnnounce::validate(packet) {
        let destination = result.0;
        let app_data = result.1;
        let dest_hash = destination.identity.address_hash;
        let destination = Arc::new(Mutex::new(destination));

        if !destination_known {
            if !handler
                .single_out_destinations
                .contains_key(&packet.destination)
            {
                log::trace!(
                    "tp({}): new announce for {}",
                    handler.config.name,
                    packet.destination
                );

                handler
                    .single_out_destinations
                    .insert(packet.destination, destination.clone());
            }

            handler.announce_table.add(packet, dest_hash, iface);

            handler
                .path_table
                .handle_announce(packet, packet.transport, iface);
        }

        let retransmit = handler.config.retransmit;
        if retransmit {
            let transport_id = handler.config.identity.address_hash().clone();
            if let Some((recv_from, packet)) =
                handler.announce_table.new_packet(&dest_hash, &transport_id)
            {
                handler.stats.record_announce_relayed();
                handler
                    .send(TxMessage {
                        tx_type: TxMessageType::Broadcast(Some(recv_from)),
                        packet,
                    })
                    .await;
            }
        }

        let _ = handler.announce_tx.send(AnnounceEvent {
            destination,
            app_data: PacketDataBuffer::new_from_slice(&app_data),
        });
    }
}

async fn handle_link_request_as_destination<'a>(
    destination: Arc<Mutex<SingleInputDestination>>,
    packet: &Packet,
    mut handler: MutexGuard<'a, TransportHandler>,
) {
    let mut destination = destination.lock().await;
    match destination.handle_packet(packet) {
        DestinationHandleStatus::LinkProof => {
            let link_id = LinkId::from(packet);
            if !handler.in_links.contains_key(&link_id) {
                log::trace!(
                    "tp({}): send proof to {}",
                    handler.config.name,
                    packet.destination
                );

                let link = Link::new_from_request(
                    packet,
                    destination.sign_key().clone(),
                    destination.desc,
                    handler.link_in_event_tx.clone(),
                );

                if let Ok(mut link) = link {
                    handler.send_packet(link.prove()).await;

                    log::debug!(
                        "tp({}): save input link {} for destination {}",
                        handler.config.name,
                        link.id(),
                        link.destination().address_hash
                    );

                    handler
                        .in_links
                        .insert(*link.id(), Arc::new(Mutex::new(link)));
                }
            }
        }
        DestinationHandleStatus::None => {}
    }
}

async fn handle_link_request_as_intermediate<'a>(
    received_from: AddressHash,
    next_hop: AddressHash,
    next_hop_iface: AddressHash,
    destination_identity: crate::identity::Identity,
    remaining_hops: u8,
    packet: &Packet,
    mut handler: MutexGuard<'a, TransportHandler>,
) {
    handler.link_table.add(
        packet,
        packet.destination,
        destination_identity,
        received_from,
        next_hop,
        next_hop_iface,
        remaining_hops,
    );

    send_to_next_hop(packet, &handler, None).await;
}

async fn handle_link_request<'a>(
    packet: &Packet,
    iface: AddressHash,
    handler: MutexGuard<'a, TransportHandler>,
) {
    if let Some(destination) = handler
        .single_in_destinations
        .get(&packet.destination)
        .cloned()
    {
        log::trace!(
            "tp({}): handle link request for {}",
            handler.config.name,
            packet.destination
        );

        handle_link_request_as_destination(destination, packet, handler).await;
    } else if let Some(entry) = handler.path_table.next_hop_full(&packet.destination) {
        // Get the destination identity from single_out_destinations
        // This was populated when we received the announce for this destination
        let destination_identity = match handler.single_out_destinations.get(&packet.destination) {
            Some(dest) => dest.lock().await.identity,
            None => {
                log::debug!(
                    "tp({}): dropping link request for {} - no identity available (announce not received)",
                    handler.config.name,
                    packet.destination
                );
                return;
            }
        };

        log::trace!(
            "tp({}): handle link request for remote destination {}",
            handler.config.name,
            packet.destination
        );

        let (next_hop, next_iface) = entry;
        let remaining_hops = handler.path_table.hops(&packet.destination).unwrap_or(0);
        handle_link_request_as_intermediate(
            iface,
            next_hop,
            next_iface,
            destination_identity,
            remaining_hops,
            packet,
            handler,
        )
        .await;
    } else {
        log::trace!(
            "tp({}): dropping link request to unknown destination {}",
            handler.config.name,
            packet.destination
        );
    }
}

async fn handle_check_links<'a>(mut handler: MutexGuard<'a, TransportHandler>) {
    let mut links_to_remove: Vec<AddressHash> = Vec::new();

    // Clean up input links
    for link_entry in &handler.in_links {
        let mut link = link_entry.1.lock().await;
        if link.elapsed() > INTERVAL_INPUT_LINK_CLEANUP {
            link.close();
            links_to_remove.push(*link_entry.0);
        }
    }

    for addr in &links_to_remove {
        handler.in_links.remove(&addr);
    }

    links_to_remove.clear();

    for link_entry in &handler.out_links {
        let mut link = link_entry.1.lock().await;
        if link.status() == LinkStatus::Closed {
            link.close();
            links_to_remove.push(*link_entry.0);
        }
    }

    for addr in &links_to_remove {
        handler.out_links.remove(&addr);
    }

    for link_entry in &handler.out_links {
        let mut link = link_entry.1.lock().await;

        if link.status() == LinkStatus::Active && link.elapsed() > INTERVAL_OUTPUT_LINK_RESTART {
            link.restart();
        }

        if link.status() == LinkStatus::Pending {
            // Calculate establishment timeout based on hops (like Python RNS)
            // For now use a reasonable default since we don't track hops per link
            let establishment_timeout =
                LINK_ESTABLISHMENT_BASE_TIMEOUT + LINK_ESTABLISHMENT_TIMEOUT_PER_HOP * 3;
            if link.elapsed() > establishment_timeout {
                log::warn!(
                    "tp({}): link {} establishment timed out after {:?}",
                    handler.config.name,
                    link.id(),
                    link.elapsed()
                );
                link.close();
            }
        }
    }
}

async fn handle_keep_links<'a>(handler: MutexGuard<'a, TransportHandler>) {
    for link in handler.out_links.values() {
        let link = link.lock().await;

        if link.status() == LinkStatus::Active {
            handler
                .send_packet(link.keep_alive_packet(KEEP_ALIVE_REQUEST))
                .await;
        }
    }
}

async fn handle_cleanup<'a>(handler: MutexGuard<'a, TransportHandler>) {
    handler.iface_manager.lock().await.cleanup();
}

async fn retransmit_announces<'a>(mut handler: MutexGuard<'a, TransportHandler>) {
    let transport_id = handler.config.identity.address_hash().clone();
    let announces = handler.announce_table.to_retransmit(&transport_id);

    if announces.is_empty() {
        return;
    }

    for (received_from, announce) in announces {
        handler.stats.record_announce_relayed();
        let message = TxMessage {
            tx_type: TxMessageType::Broadcast(Some(received_from)),
            packet: announce,
        };

        handler.send(message).await;
    }
}

fn create_retransmit_packet(packet: &Packet) -> Packet {
    Packet {
        header: Header {
            ifac_flag: packet.header.ifac_flag,
            header_type: packet.header.header_type,
            propagation_type: packet.header.propagation_type,
            destination_type: packet.header.destination_type,
            packet_type: packet.header.packet_type,
            hops: packet.header.hops + 1,
        },
        ifac: packet.ifac,
        destination: packet.destination,
        transport: packet.transport,
        context: packet.context,
        data: packet.data,
    }
}

async fn manage_transport(
    handler: Arc<Mutex<TransportHandler>>,
    mut rx_receiver: InterfaceRxReceiver,
    mut cmd_rx: mpsc::Receiver<TransportCommand>,
    link_out_event_tx: broadcast::Sender<LinkEventData>,
    iface_messages_tx: broadcast::Sender<RxMessage>,
) {
    let cancel = handler.lock().await.cancel.clone();
    let retransmit = handler.lock().await.config.retransmit;
    let stats = handler.lock().await.stats.clone();

    let _packet_task = {
        let handler = handler.clone();
        let cancel = cancel.clone();
        let stats = stats.clone();

        log::trace!(
            "tp({}): start packet task",
            handler.lock().await.config.name
        );

        tokio::spawn(async move {
            log::info!("tp: main loop starting");
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else {
                            log::warn!("tp: command channel closed");
                            break;
                        };
                        log::debug!("tp: processing command {:?}", std::mem::discriminant(&cmd));
                        process_command(&handler, cmd, &link_out_event_tx).await;
                    }
                    message = rx_receiver.recv() => {
                        log::trace!("tp: rx_receiver branch fired, message={:?}", message.is_some());
                        let Some(message) = message else { continue };
                        let _ = iface_messages_tx.send(message);

                        let packet = message.packet;
                        stats.record_packet_received(packet.wire_size());

                        let mut handler = handler.lock().await;

                        if PACKET_TRACE {
                            log::trace!("tp: << rx({}) = {} {}", message.address, packet, packet.hash());
                        }

                        if let Some(cached_packet) = handler.handle_cache_request(&packet).await {
                            handler.send_packet(cached_packet).await;
                            continue;
                        }

                        if !handler.filter_duplicate_packets(&packet).await {
                            log::debug!(
                                "tp({}): dropping duplicate packet: dst={}, ctx={:?}, type={:?}",
                                handler.config.name,
                                packet.destination,
                                packet.context,
                                packet.header.packet_type
                            );
                            continue;
                        }

                        if TransportHandler::should_cache_packet(&packet) {
                            handler.packet_cache.lock().await.store_packet(&packet);
                        }

                        if handler.config.broadcast && packet.header.packet_type != PacketType::Announce {
                            handler.send(TxMessage { tx_type: TxMessageType::Broadcast(Some(message.address)), packet }).await;
                        }

                        if retransmit && handle_transport_packet(&packet, message.address, &mut handler).await {
                            continue;
                        }

                        match packet.header.packet_type {
                            PacketType::Announce => handle_announce(
                                &packet,
                                handler,
                                message.address
                            ).await,
                            PacketType::LinkRequest => handle_link_request(
                                &packet,
                                message.address,
                                handler
                            ).await,
                            PacketType::Proof => handle_proof(&packet, handler, message.address).await,
                            PacketType::Data => handle_data(&packet, handler, message.address).await,
                        }
                    }
                }
            }
        })
    };

    {
        let handler = handler.clone();
        let cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                if cancel.is_cancelled() {
                    break;
                }

                tokio::select! {
                    _ = cancel.cancelled() => {
                        break;
                    },
                    _ = time::sleep(INTERVAL_LINKS_CHECK) => {
                        handle_check_links(handler.lock().await).await;
                    }
                }
            }
        });
    }

    {
        let handler = handler.clone();
        let cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                if cancel.is_cancelled() {
                    break;
                }

                tokio::select! {
                    _ = cancel.cancelled() => {
                        break;
                    },
                    _ = time::sleep(INTERVAL_OUTPUT_LINK_KEEP) => {
                        handle_keep_links(handler.lock().await).await;
                    }
                }
            }
        });
    }

    {
        let handler = handler.clone();
        let cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                if cancel.is_cancelled() {
                    break;
                }

                tokio::select! {
                    _ = cancel.cancelled() => {
                        break;
                    },
                    _ = time::sleep(INTERVAL_IFACE_CLEANUP) => {
                        handle_cleanup(handler.lock().await).await;
                    }
                }
            }
        });
    }

    {
        let handler = handler.clone();
        let cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                if cancel.is_cancelled() {
                    break;
                }

                tokio::select! {
                    _ = cancel.cancelled() => {
                        break;
                    },
                    _ = time::sleep(INTERVAL_PACKET_CACHE_CLEANUP) => {
                        let mut handler = handler.lock().await;

                        handler
                            .packet_cache
                            .lock()
                            .await
                            .release(INTERVAL_KEEP_PACKET_CACHED);

                        handler.link_table.remove_stale();
                        handler.reverse_table.cleanup();
                    },
                }
            }
        });
    }

    if retransmit {
        let handler = handler.clone();
        let cancel = cancel.clone();

        tokio::spawn(async move {
            loop {
                if cancel.is_cancelled() {
                    break;
                }

                tokio::select! {
                    _ = cancel.cancelled() => {
                        break;
                    },
                    _ = time::sleep(INTERVAL_ANNOUNCES_RETRANSMIT) => {
                        retransmit_announces(handler.lock().await).await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::HeaderType;

    fn create_test_handler() -> TransportHandler {
        let config = TransportConfig::default();
        let iface_manager = Arc::new(Mutex::new(InterfaceManager::new(16)));
        let (announce_tx, _) = broadcast::channel(16);
        let (link_in_event_tx, _) = broadcast::channel(16);
        let (received_data_tx, _) = broadcast::channel(16);
        let stats = Arc::new(TransportStats::new());

        TransportHandler {
            config,
            iface_manager,
            announce_tx,
            path_table: PathTable::new(),
            announce_table: AnnounceTable::new(),
            link_table: LinkTable::new(),
            reverse_table: ReverseTable::new(),
            single_in_destinations: HashMap::new(),
            single_out_destinations: HashMap::new(),
            announce_limits: AnnounceLimits::new(),
            out_links: HashMap::new(),
            in_links: HashMap::new(),
            packet_cache: Mutex::new(PacketCache::new()),
            stats,
            link_in_event_tx,
            received_data_tx,
            cancel: CancellationToken::new(),
        }
    }

    #[tokio::test]
    async fn drop_duplicates() {
        let handler = create_test_handler();

        let next_hop_iface = AddressHash::new_from_slice(&[3u8; 32]);
        let destination = AddressHash::new_from_slice(&[4u8; 32]);

        let mut announce: Packet = Default::default();
        announce.header.header_type = HeaderType::Type2;
        announce.header.packet_type = PacketType::Announce;
        announce.header.hops = 3;
        announce.transport = Some(destination);

        assert!(
            handler.filter_duplicate_packets(&announce).await,
            "first announce should pass"
        );

        let mut data_packet: Packet = Default::default();
        data_packet.data = PacketDataBuffer::new_from_slice(b"foo");
        data_packet.destination = destination;
        let duplicate: Packet = data_packet;

        let mut different_packet = data_packet;
        different_packet.data = PacketDataBuffer::new_from_slice(b"bar");

        assert!(
            handler.filter_duplicate_packets(&data_packet).await,
            "first data packet should pass"
        );
        assert!(
            !handler.filter_duplicate_packets(&duplicate).await,
            "duplicate should be filtered"
        );
        assert!(
            handler.filter_duplicate_packets(&different_packet).await,
            "different packet should pass"
        );

        tokio::time::sleep(Duration::from_secs(2)).await;
        handler
            .packet_cache
            .lock()
            .await
            .release(Duration::from_secs(1));

        assert!(
            handler.filter_duplicate_packets(&duplicate).await,
            "after cache expiry, duplicate should pass again"
        );
    }
}
