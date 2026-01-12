use alloc::vec::Vec;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::time::{Duration, Instant};

use crate::hash::AddressHash;
use crate::packet::{
    DestinationType, Header, HeaderType, IfacFlag, Packet, PacketContext, PacketType,
    PropagationType,
};

const PATHFINDER_R: u8 = 1;
const PATHFINDER_G: Duration = Duration::from_secs(5);
const PATHFINDER_RW_MS: u64 = 500;
const LOCAL_REBROADCASTS_MAX: u8 = 2;

fn random_window_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_millis() as u64 % PATHFINDER_RW_MS)
        .unwrap_or(0)
}

pub struct AnnounceEntry {
    pub packet: Packet,
    pub timestamp: Instant,
    pub retransmit_timeout: Instant,
    pub received_from: AddressHash,
    pub retries: u8,
    pub local_rebroadcasts: u8,
    pub hops: u8,
}

impl AnnounceEntry {
    pub fn is_complete(&self) -> bool {
        self.retries > PATHFINDER_R || self.local_rebroadcasts >= LOCAL_REBROADCASTS_MAX
    }

    pub fn retransmit(&mut self, transport_id: &AddressHash) -> Option<(AddressHash, Packet)> {
        if self.is_complete() {
            return None;
        }

        let now = Instant::now();
        if now < self.retransmit_timeout {
            return None;
        }

        self.retries += 1;
        self.local_rebroadcasts += 1;
        self.retransmit_timeout = now + PATHFINDER_G + Duration::from_millis(random_window_ms());

        let new_packet = Packet {
            header: Header {
                ifac_flag: IfacFlag::Open,
                header_type: HeaderType::Type2,
                propagation_type: PropagationType::Broadcast,
                destination_type: DestinationType::Single,
                packet_type: PacketType::Announce,
                hops: self.hops,
            },
            ifac: None,
            destination: self.packet.destination,
            transport: Some(*transport_id),
            context: PacketContext::None,
            data: self.packet.data,
        };

        Some((self.received_from, new_packet))
    }
}

pub struct AnnounceTable {
    map: HashMap<AddressHash, AnnounceEntry>,
    stale: Vec<AddressHash>,
}

impl AnnounceTable {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            stale: Vec::new(),
        }
    }

    pub fn add(&mut self, announce: &Packet, destination: AddressHash, received_from: AddressHash) {
        if self.map.contains_key(&destination) {
            return;
        }

        let now = Instant::now();
        let hops = announce.header.hops + 1;

        let entry = AnnounceEntry {
            packet: announce.clone(),
            timestamp: now,
            // Initial timeout is just the random window (0-500ms), not PATHFINDER_G
            // PATHFINDER_G is used for subsequent retransmits
            retransmit_timeout: now + Duration::from_millis(random_window_ms()),
            received_from,
            retries: 0,
            local_rebroadcasts: 0,
            hops,
        };

        self.map.insert(destination, entry);
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.stale.clear();
    }

    pub fn stale(&mut self, destination: &AddressHash) {
        self.map.remove(destination);
    }

    pub fn new_packet(
        &mut self,
        dest_hash: &AddressHash,
        transport_id: &AddressHash,
    ) -> Option<(AddressHash, Packet)> {
        // temporary hack
        self.map
            .get_mut(dest_hash)
            .map_or(None, |e| e.retransmit(transport_id))
    }

    pub fn to_retransmit(&mut self, transport_id: &AddressHash) -> Vec<(AddressHash, Packet)> {
        let mut packets = vec![];
        let mut completed = vec![];

        for (destination, ref mut entry) in &mut self.map {
            if entry.is_complete() {
                completed.push(*destination);
            } else if let Some(pair) = entry.retransmit(transport_id) {
                packets.push(pair);
            }
        }

        if !(packets.is_empty() && completed.is_empty()) {
            log::trace!(
                "Announce cache: {} to retransmit, {} dropped",
                packets.len(),
                completed.len(),
            );
        }

        for destination in completed {
            self.map.remove(&destination);
        }

        packets
    }
}
