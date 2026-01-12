use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::hash::AddressHash;
use crate::packet::{Header, HeaderType, IfacFlag, Packet};

const REVERSE_TIMEOUT: Duration = Duration::from_secs(8 * 60);

pub struct ReverseEntry {
    pub timestamp: Instant,
    pub received_iface: AddressHash,
    pub outbound_iface: AddressHash,
}

pub struct ReverseTable {
    map: HashMap<AddressHash, ReverseEntry>,
}

impl ReverseTable {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    pub fn add(
        &mut self,
        packet_hash: AddressHash,
        received_iface: AddressHash,
        outbound_iface: AddressHash,
    ) {
        let entry = ReverseEntry {
            timestamp: Instant::now(),
            received_iface,
            outbound_iface,
        };
        self.map.insert(packet_hash, entry);
    }

    pub fn get(&self, packet_hash: &AddressHash) -> Option<&ReverseEntry> {
        self.map.get(packet_hash)
    }

    pub fn remove(&mut self, packet_hash: &AddressHash) -> Option<ReverseEntry> {
        self.map.remove(packet_hash)
    }

    pub fn handle_proof(
        &mut self,
        proof: &Packet,
        receiving_iface: AddressHash,
    ) -> Option<(Packet, AddressHash)> {
        let entry = self.map.remove(&proof.destination)?;

        if receiving_iface != entry.outbound_iface {
            log::debug!(
                "Proof received on wrong interface, not transporting. Expected {}, got {}",
                entry.outbound_iface,
                receiving_iface
            );
            return None;
        }

        log::trace!(
            "Proof received on correct interface, transporting via {}",
            entry.received_iface
        );

        let propagated = Packet {
            header: Header {
                ifac_flag: IfacFlag::Authenticated,
                header_type: HeaderType::Type1,
                propagation_type: proof.header.propagation_type,
                destination_type: proof.header.destination_type,
                packet_type: proof.header.packet_type,
                hops: proof.header.hops + 1,
            },
            ifac: None,
            destination: proof.destination,
            transport: None,
            context: proof.context,
            data: proof.data,
        };

        Some((propagated, entry.received_iface))
    }

    pub fn cleanup(&mut self) {
        let now = Instant::now();
        self.map
            .retain(|_, entry| now.duration_since(entry.timestamp) < REVERSE_TIMEOUT);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}
