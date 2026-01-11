use std::time::Instant;

use crate::hash::Hash;
use crate::packet::{DestinationType, Header, Packet, PacketContext, PacketDataBuffer, PacketType};

use super::advertisement::{ResourceAdvertisement, MAPHASH_LEN, RANDOM_HASH_SIZE};

const WINDOW_INITIAL: usize = 4;
const WINDOW_MIN: usize = 2;
const WINDOW_MAX_SLOW: usize = 10;

const HASHMAP_IS_NOT_EXHAUSTED: u8 = 0x00;
const HASHMAP_IS_EXHAUSTED: u8 = 0xFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceStatus {
    None,
    Transferring,
    Assembling,
    Complete,
    Failed,
    Corrupt,
}

#[derive(Debug, Clone)]
pub enum ResourceEvent {
    Started {
        hash: Hash,
        size: u32,
    },
    Progress {
        hash: Hash,
        received: usize,
        total: usize,
    },
    Complete {
        hash: Hash,
        data: Vec<u8>,
    },
    Failed {
        hash: Hash,
    },
}

pub struct Resource {
    pub status: ResourceStatus,
    pub hash: Hash,
    pub original_hash: Hash,
    pub random_hash: [u8; RANDOM_HASH_SIZE],
    pub transfer_size: u32,
    pub data_size: u32,
    pub encrypted: bool,
    pub compressed: bool,
    pub total_parts: usize,
    pub received_count: usize,
    pub outstanding_parts: usize,
    pub parts: Vec<Option<Vec<u8>>>,
    pub hashmap: Vec<Option<[u8; MAPHASH_LEN]>>,
    pub hashmap_height: usize,
    pub window: usize,
    pub window_max: usize,
    pub window_min: usize,
    pub waiting_for_hmu: bool,
    pub consecutive_completed_height: i32,
    pub last_activity: Instant,
    pub segment_index: u32,
    pub total_segments: u32,
    sdu: usize,
}

impl Resource {
    pub fn accept(adv: &ResourceAdvertisement, sdu: usize) -> Self {
        let total_parts = ((adv.transfer_size as f64) / (sdu as f64)).ceil() as usize;
        let total_parts = std::cmp::max(1, total_parts);

        let mut hashmap = vec![None; total_parts];
        let hashmap_raw = &adv.hashmap;
        let hashes = hashmap_raw.len() / MAPHASH_LEN;
        let hashes_to_copy = std::cmp::min(hashes, total_parts);
        for i in 0..hashes_to_copy {
            let mut h = [0u8; MAPHASH_LEN];
            h.copy_from_slice(&hashmap_raw[i * MAPHASH_LEN..(i + 1) * MAPHASH_LEN]);
            hashmap[i] = Some(h);
        }

        log::debug!(
            "resource: accepting {} transfer_size={} sdu={} parts={} hashmap_entries={}",
            adv.hash,
            adv.transfer_size,
            sdu,
            total_parts,
            hashes
        );

        Self {
            status: ResourceStatus::Transferring,
            hash: adv.hash,
            original_hash: adv.original_hash,
            random_hash: adv.random_hash,
            transfer_size: adv.transfer_size,
            data_size: adv.data_size,
            encrypted: adv.encrypted,
            compressed: adv.compressed,
            total_parts,
            received_count: 0,
            outstanding_parts: 0,
            parts: vec![None; total_parts],
            hashmap,
            hashmap_height: hashes,
            window: WINDOW_INITIAL,
            window_max: WINDOW_MAX_SLOW,
            window_min: WINDOW_MIN,
            waiting_for_hmu: false,
            consecutive_completed_height: -1,
            last_activity: Instant::now(),
            segment_index: adv.segment_index,
            total_segments: adv.total_segments,
            sdu,
        }
    }

    fn get_map_hash(&self, data: &[u8]) -> [u8; MAPHASH_LEN] {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.update(self.random_hash);
        let result = hasher.finalize();
        let mut h = [0u8; MAPHASH_LEN];
        h.copy_from_slice(&result[..MAPHASH_LEN]);
        h
    }

    pub fn receive_part(&mut self, data: &[u8]) -> bool {
        if self.status == ResourceStatus::Failed {
            return false;
        }

        self.last_activity = Instant::now();
        self.status = ResourceStatus::Transferring;

        let part_hash = self.get_map_hash(data);

        let consecutive_index = if self.consecutive_completed_height >= 0 {
            self.consecutive_completed_height as usize
        } else {
            0
        };

        let search_end = std::cmp::min(consecutive_index + self.window, self.hashmap.len());

        for i in consecutive_index..search_end {
            if let Some(map_hash) = &self.hashmap[i] {
                if *map_hash == part_hash && self.parts[i].is_none() {
                    self.parts[i] = Some(data.to_vec());
                    self.received_count += 1;
                    self.outstanding_parts = self.outstanding_parts.saturating_sub(1);

                    if i as i32 == self.consecutive_completed_height + 1 {
                        self.consecutive_completed_height = i as i32;
                    }

                    let mut cp = (self.consecutive_completed_height + 1) as usize;
                    while cp < self.parts.len() && self.parts[cp].is_some() {
                        self.consecutive_completed_height = cp as i32;
                        cp += 1;
                    }

                    log::trace!(
                        "resource {}: received part {}/{} (consecutive={})",
                        self.hash,
                        self.received_count,
                        self.total_parts,
                        self.consecutive_completed_height
                    );
                    return true;
                }
            }
        }

        false
    }

    pub fn is_complete(&self) -> bool {
        self.received_count == self.total_parts
    }

    pub fn should_request_next(&self) -> bool {
        self.outstanding_parts == 0
            && !self.waiting_for_hmu
            && self.status == ResourceStatus::Transferring
    }

    pub fn create_request_packet(&mut self, link_id: &crate::hash::AddressHash) -> Packet {
        self.outstanding_parts = 0;
        let mut hashmap_exhausted = HASHMAP_IS_NOT_EXHAUSTED;
        let mut requested_hashes = Vec::new();

        let search_start = (self.consecutive_completed_height + 1) as usize;
        let search_end = std::cmp::min(search_start + self.window, self.parts.len());

        for pn in search_start..search_end {
            if self.parts[pn].is_none() {
                if let Some(part_hash) = &self.hashmap[pn] {
                    requested_hashes.extend_from_slice(part_hash);
                    self.outstanding_parts += 1;
                } else {
                    hashmap_exhausted = HASHMAP_IS_EXHAUSTED;
                    break;
                }
            }
            if self.outstanding_parts >= self.window {
                break;
            }
        }

        let mut request_data = Vec::new();
        request_data.push(hashmap_exhausted);

        if hashmap_exhausted == HASHMAP_IS_EXHAUSTED {
            if self.hashmap_height > 0 {
                if let Some(last_hash) = &self.hashmap[self.hashmap_height - 1] {
                    request_data.extend_from_slice(last_hash);
                }
            }
            self.waiting_for_hmu = true;
        }

        request_data.extend_from_slice(self.hash.as_slice());
        request_data.extend_from_slice(&requested_hashes);

        log::debug!(
            "resource {}: requesting {} parts (exhausted={}, waiting_hmu={}, request_len={})",
            self.hash,
            self.outstanding_parts,
            hashmap_exhausted == HASHMAP_IS_EXHAUSTED,
            self.waiting_for_hmu,
            request_data.len()
        );
        log::trace!(
            "resource {}: request_data={}",
            self.hash,
            hex::encode(&request_data)
        );

        let mut packet_data = PacketDataBuffer::new();
        packet_data.safe_write(&request_data);

        Packet {
            header: Header {
                destination_type: DestinationType::Link,
                packet_type: PacketType::Data,
                ..Default::default()
            },
            ifac: None,
            destination: *link_id,
            transport: None,
            context: PacketContext::ResourceRequest,
            data: packet_data,
        }
    }

    pub fn hashmap_update(&mut self, segment: usize, hashmap_data: &[u8]) {
        if self.status == ResourceStatus::Failed {
            return;
        }

        self.status = ResourceStatus::Transferring;
        let hashmap_max_len = ResourceAdvertisement::hashmap_max_len(self.sdu);
        let hashes = hashmap_data.len() / MAPHASH_LEN;

        for i in 0..hashes {
            let idx = i + segment * hashmap_max_len;
            if idx < self.hashmap.len() {
                if self.hashmap[idx].is_none() {
                    self.hashmap_height += 1;
                }
                let mut h = [0u8; MAPHASH_LEN];
                h.copy_from_slice(&hashmap_data[i * MAPHASH_LEN..(i + 1) * MAPHASH_LEN]);
                self.hashmap[idx] = Some(h);
            }
        }

        log::debug!(
            "resource {}: hashmap update segment={} hashes={} height={}",
            self.hash,
            segment,
            hashes,
            self.hashmap_height
        );

        self.waiting_for_hmu = false;
    }

    pub fn assemble(&mut self, decrypt_fn: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
        if self.status == ResourceStatus::Failed {
            return None;
        }

        self.status = ResourceStatus::Assembling;

        let mut stream = Vec::new();
        for part in &self.parts {
            match part {
                Some(data) => stream.extend_from_slice(data),
                None => {
                    log::error!("resource {}: missing part during assembly", self.hash);
                    self.status = ResourceStatus::Corrupt;
                    return None;
                }
            }
        }

        let data = if self.encrypted {
            match decrypt_fn(&stream) {
                Some(d) => d,
                None => {
                    log::error!("resource {}: decryption failed", self.hash);
                    self.status = ResourceStatus::Corrupt;
                    return None;
                }
            }
        } else {
            stream
        };

        if data.len() < RANDOM_HASH_SIZE {
            log::error!("resource {}: data too short after decrypt", self.hash);
            self.status = ResourceStatus::Corrupt;
            return None;
        }

        let data = &data[RANDOM_HASH_SIZE..];

        let data = if self.compressed {
            match Self::decompress_bz2(data) {
                Some(d) => d,
                None => {
                    log::error!("resource {}: decompression failed", self.hash);
                    self.status = ResourceStatus::Corrupt;
                    return None;
                }
            }
        } else {
            data.to_vec()
        };

        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&data);
        hasher.update(self.random_hash);
        let calculated_hash = hasher.finalize();

        if &calculated_hash[..] != self.hash.as_slice() {
            log::error!(
                "resource {}: hash mismatch, calculated={}",
                self.hash,
                hex::encode(&calculated_hash[..16])
            );
            self.status = ResourceStatus::Corrupt;
            return None;
        }

        self.status = ResourceStatus::Complete;
        log::info!("resource {}: complete, {} bytes", self.hash, data.len());
        Some(data)
    }

    fn decompress_bz2(data: &[u8]) -> Option<Vec<u8>> {
        use bzip2::read::BzDecoder;
        use std::io::Read;

        let mut decoder = BzDecoder::new(data);
        let mut decompressed = Vec::new();
        decoder.read_to_end(&mut decompressed).ok()?;
        Some(decompressed)
    }

    pub fn create_proof_packet(&self, data: &[u8], link_id: &crate::hash::AddressHash) -> Packet {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(data);
        hasher.update(self.hash.as_slice());
        let proof = hasher.finalize();

        let mut proof_data = PacketDataBuffer::new();
        proof_data.safe_write(self.hash.as_slice());
        proof_data.safe_write(&proof[..]);

        Packet {
            header: Header {
                destination_type: DestinationType::Link,
                packet_type: PacketType::Proof,
                ..Default::default()
            },
            ifac: None,
            destination: *link_id,
            transport: None,
            context: PacketContext::ResourceProof,
            data: proof_data,
        }
    }

    pub fn cancel(&mut self) {
        self.status = ResourceStatus::Failed;
    }
}
