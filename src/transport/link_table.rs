use std::collections::HashMap;
use tokio::time::{Duration, Instant};

use ed25519_dalek::{Signature, PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH};

use crate::destination::link::LinkId;
use crate::hash::{AddressHash, ADDRESS_HASH_SIZE};
use crate::identity::Identity;
use crate::packet::{Header, HeaderType, IfacFlag, Packet};

const LINK_MTU_SIZE: usize = 3;
const ESTABLISHMENT_TIMEOUT_PER_HOP: Duration = Duration::from_secs(6);
const EXTRA_LINK_PROOF_TIMEOUT: Duration = Duration::from_secs(30);

pub struct LinkEntry {
    pub timestamp: Instant,
    pub proof_timeout: Instant,
    pub next_hop: AddressHash,
    pub next_hop_iface: AddressHash,
    pub received_from: AddressHash,
    pub original_destination: AddressHash,
    pub destination_identity: Identity,
    pub taken_hops: u8,
    pub remaining_hops: u8,
    pub validated: bool,
}

fn send_backwards(packet: &Packet, entry: &LinkEntry) -> (Packet, AddressHash) {
    let propagated = Packet {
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
        transport: Some(entry.next_hop),
        context: packet.context,
        data: packet.data,
    };

    (propagated, entry.received_from)
}

pub struct LinkTable(HashMap<LinkId, LinkEntry>);

impl LinkTable {
    pub fn new() -> Self {
        Self(HashMap::new())
    }

    pub fn add(
        &mut self,
        link_request: &Packet,
        destination: AddressHash,
        destination_identity: Identity,
        received_from: AddressHash,
        next_hop: AddressHash,
        iface: AddressHash,
        remaining_hops: u8,
    ) {
        let link_id = LinkId::from(link_request);

        if self.0.contains_key(&link_id) {
            return;
        }

        let now = Instant::now();
        let taken_hops = link_request.header.hops + 1;

        let effective_hops = remaining_hops.max(1) as u32;
        let proof_timeout =
            now + ESTABLISHMENT_TIMEOUT_PER_HOP * effective_hops + EXTRA_LINK_PROOF_TIMEOUT;

        let entry = LinkEntry {
            timestamp: now,
            proof_timeout,
            next_hop,
            next_hop_iface: iface,
            received_from,
            original_destination: destination,
            destination_identity,
            taken_hops,
            remaining_hops,
            validated: false,
        };

        self.0.insert(link_id, entry);
    }

    pub fn original_destination(&self, link_id: &LinkId) -> Option<AddressHash> {
        self.0
            .get(link_id)
            .filter(|e| e.validated)
            .map(|e| e.original_destination)
    }

    pub fn handle_keepalive(&self, packet: &Packet) -> Option<(Packet, AddressHash)> {
        self.0
            .get(&packet.destination)
            .map(|entry| send_backwards(packet, entry))
    }

    pub fn handle_proof(
        &mut self,
        proof: &Packet,
        receiving_iface: AddressHash,
    ) -> Option<(Packet, AddressHash)> {
        let entry = self.0.get_mut(&proof.destination)?;

        // Validate receiving interface matches expected next_hop_iface
        if receiving_iface != entry.next_hop_iface {
            log::debug!(
                "Link request proof received on wrong interface, not transporting. Expected {}, got {}",
                entry.next_hop_iface,
                receiving_iface
            );
            return None;
        }

        // Validate hop count matches expected remaining_hops
        // Python: if packet.hops == link_entry[IDX_LT_REM_HOPS]:
        if proof.header.hops != entry.remaining_hops {
            log::debug!(
                "Link request proof hop mismatch, not transporting. Expected {}, got {}",
                entry.remaining_hops,
                proof.header.hops
            );
            return None;
        }

        // Validate proof signature before forwarding
        // Python reference: Transport.py lines 2021-2042
        // LRPROOF packet.data layout:
        //   [0:64] = signature (SIGLENGTH/8 = 512/8 = 64 bytes)
        //   [64:96] = peer_pub_bytes (X25519 public key, 32 bytes)
        //   [96:98 or 99] = optional signalling_bytes (MTU/mode)
        const MIN_PROOF_LEN: usize = SIGNATURE_LENGTH + PUBLIC_KEY_LENGTH;
        const MTU_PROOF_LEN: usize = SIGNATURE_LENGTH + PUBLIC_KEY_LENGTH + LINK_MTU_SIZE;

        let proof_data = proof.data.as_slice();
        if proof_data.len() != MIN_PROOF_LEN && proof_data.len() != MTU_PROOF_LEN {
            log::debug!(
                "Invalid link request proof length for transport, dropping. Expected {} or {}, got {}",
                MIN_PROOF_LEN,
                MTU_PROOF_LEN,
                proof_data.len()
            );
            return None;
        }

        // Extract signature and peer_pub_bytes from proof packet
        let signature_bytes = &proof_data[..SIGNATURE_LENGTH];
        let peer_pub_bytes = &proof_data[SIGNATURE_LENGTH..SIGNATURE_LENGTH + PUBLIC_KEY_LENGTH];

        // Get optional signalling bytes (MTU/mode) if present
        let signalling_bytes = if proof_data.len() == MTU_PROOF_LEN {
            &proof_data[SIGNATURE_LENGTH + PUBLIC_KEY_LENGTH..]
        } else {
            &[]
        };

        // Get the Ed25519 verifying key from the destination identity
        // Python: peer_sig_pub_bytes = peer_identity.get_public_key()[ECPUBSIZE//2:ECPUBSIZE]
        // In Rust, Identity.verifying_key is the Ed25519 key (second 32 bytes of combined key)
        let peer_sig_pub_bytes = entry.destination_identity.verifying_key.as_bytes();

        // Build signed_data = destination_hash + peer_pub_bytes + peer_sig_pub_bytes + signalling_bytes
        // Python: signed_data = packet.destination_hash + peer_pub_bytes + peer_sig_pub_bytes + signalling_bytes
        // Note: proof.destination is the link_id, but we need the original destination hash
        let mut signed_data = [0u8; ADDRESS_HASH_SIZE + PUBLIC_KEY_LENGTH * 2 + LINK_MTU_SIZE];
        let mut offset = 0;

        // destination_hash (16 bytes) - use the link_id (which is proof.destination)
        signed_data[offset..offset + ADDRESS_HASH_SIZE]
            .copy_from_slice(proof.destination.as_slice());
        offset += ADDRESS_HASH_SIZE;

        // peer_pub_bytes (32 bytes) - X25519 public key from proof
        signed_data[offset..offset + PUBLIC_KEY_LENGTH].copy_from_slice(peer_pub_bytes);
        offset += PUBLIC_KEY_LENGTH;

        // peer_sig_pub_bytes (32 bytes) - Ed25519 verifying key from destination identity
        signed_data[offset..offset + PUBLIC_KEY_LENGTH].copy_from_slice(peer_sig_pub_bytes);
        offset += PUBLIC_KEY_LENGTH;

        // signalling_bytes (0 or 3 bytes)
        if !signalling_bytes.is_empty() {
            signed_data[offset..offset + signalling_bytes.len()].copy_from_slice(signalling_bytes);
            offset += signalling_bytes.len();
        }

        let signed_data = &signed_data[..offset];

        // Validate signature
        let signature = match Signature::from_slice(signature_bytes) {
            Ok(sig) => sig,
            Err(_) => {
                log::debug!(
                    "Invalid link request proof signature format for link {}, dropping proof",
                    proof.destination
                );
                return None;
            }
        };

        if entry
            .destination_identity
            .verify(signed_data, &signature)
            .is_err()
        {
            log::debug!(
                "Invalid link request proof signature for transport link {}, dropping proof",
                proof.destination
            );
            return None;
        }

        log::trace!(
            "Link request proof validated for transport via {}",
            entry.received_from
        );

        // Python only sets validated=True here, remaining_hops was already set at link entry creation
        entry.validated = true;

        Some(send_backwards(proof, entry))
    }

    pub fn remove_stale(&mut self) {
        let mut stale = vec![];
        let now = Instant::now();

        for (link_id, entry) in &self.0 {
            if entry.validated {
                // TODO remove active timed out links
            } else if entry.proof_timeout <= now {
                stale.push(*link_id);
            }
        }

        for link_id in stale {
            self.0.remove(&link_id);
        }
    }

    pub fn forward_link_packet(
        &mut self,
        packet: &Packet,
        receiving_iface: AddressHash,
    ) -> Option<(Packet, AddressHash)> {
        let entry = self.0.get_mut(&packet.destination)?;

        if !entry.validated {
            return None;
        }

        let outbound_interface = if entry.next_hop_iface == entry.received_from {
            if packet.header.hops == entry.remaining_hops || packet.header.hops == entry.taken_hops
            {
                Some(entry.next_hop_iface)
            } else {
                None
            }
        } else if receiving_iface == entry.next_hop_iface {
            if packet.header.hops == entry.remaining_hops {
                Some(entry.received_from)
            } else {
                None
            }
        } else if receiving_iface == entry.received_from {
            if packet.header.hops == entry.taken_hops {
                Some(entry.next_hop_iface)
            } else {
                None
            }
        } else {
            None
        };

        let outbound_interface = outbound_interface?;

        // Refresh timestamp (Python line 1549)
        entry.timestamp = Instant::now();

        let forwarded = Packet {
            header: Header {
                ifac_flag: IfacFlag::Authenticated,
                header_type: HeaderType::Type1,
                propagation_type: packet.header.propagation_type,
                destination_type: packet.header.destination_type,
                packet_type: packet.header.packet_type,
                hops: packet.header.hops,
            },
            ifac: None,
            destination: packet.destination,
            transport: None,
            context: packet.context,
            data: packet.data,
        };

        Some((forwarded, outbound_interface))
    }
}
