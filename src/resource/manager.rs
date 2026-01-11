use std::collections::HashMap;

use crate::hash::{AddressHash, Hash, HASH_SIZE};
use crate::packet::{Packet, PacketContext, PacketDataBuffer};

use super::advertisement::ResourceAdvertisement;
use super::receiver::{Resource, ResourceStatus};

// Link MDU calculation from Python RNS:
// MDU = floor((MTU - IFAC_MIN_SIZE - HEADER_MINSIZE - TOKEN_OVERHEAD) / AES128_BLOCKSIZE) * AES128_BLOCKSIZE - 1
// With MTU=500, IFAC_MIN_SIZE=1, HEADER_MINSIZE=19, TOKEN_OVERHEAD=48, AES128_BLOCKSIZE=16:
// MDU = floor((500 - 1 - 19 - 48) / 16) * 16 - 1 = 431
const LINK_MDU: usize = 431;

pub struct ResourceManager {
    incoming: HashMap<Hash, Resource>,
    sdu: usize,
}

impl Default for ResourceManager {
    fn default() -> Self {
        Self {
            incoming: HashMap::new(),
            sdu: LINK_MDU,
        }
    }
}

impl ResourceManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn handle_packet(
        &mut self,
        packet: &Packet,
        _link_id: &AddressHash,
        decrypt_fn: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> ResourceHandleResult {
        match packet.context {
            PacketContext::ResourceAdvrtisement => {
                log::trace!(
                    "resource_manager: raw advertisement ciphertext len={} hex={}",
                    packet.data.len(),
                    hex::encode(packet.data.as_slice())
                );
                let plaintext = match decrypt_fn(packet.data.as_slice()) {
                    Some(p) => p,
                    None => {
                        log::error!("resource_manager: failed to decrypt advertisement");
                        return ResourceHandleResult::None;
                    }
                };
                log::trace!(
                    "resource_manager: decrypted plaintext len={} hex={}",
                    plaintext.len(),
                    hex::encode(&plaintext)
                );

                match ResourceAdvertisement::unpack(&plaintext) {
                    Some(adv) => {
                        log::info!(
                            "resource_manager: received advertisement hash={} size={} parts={}",
                            adv.hash,
                            adv.transfer_size,
                            adv.num_parts
                        );

                        if self.incoming.contains_key(&adv.hash) {
                            log::debug!(
                                "resource_manager: resource {} already exists, re-requesting parts",
                                adv.hash
                            );
                            return ResourceHandleResult::RequestParts(adv.hash);
                        }

                        let resource = Resource::accept(&adv, self.sdu);
                        let hash = resource.hash;
                        self.incoming.insert(hash, resource);

                        ResourceHandleResult::RequestParts(hash)
                    }
                    None => {
                        log::error!("resource_manager: failed to parse advertisement");
                        ResourceHandleResult::None
                    }
                }
            }

            PacketContext::Resource => {
                // Resource data packets are NOT encrypted by the link -
                // the resource handles its own encryption at a higher level
                let part_data = packet.data.as_slice();

                for resource in self.incoming.values_mut() {
                    if resource.status == ResourceStatus::Transferring
                        && resource.receive_part(part_data)
                    {
                        if resource.is_complete() {
                            return ResourceHandleResult::Assemble(resource.hash);
                        } else if resource.should_request_next() {
                            return ResourceHandleResult::RequestParts(resource.hash);
                        }
                        return ResourceHandleResult::None;
                    }
                }

                log::warn!("resource_manager: received part for unknown resource");
                ResourceHandleResult::None
            }

            PacketContext::ResourceHashUpdate => {
                let plaintext = match decrypt_fn(packet.data.as_slice()) {
                    Some(p) => p,
                    None => {
                        log::error!("resource_manager: failed to decrypt hashmap update");
                        return ResourceHandleResult::None;
                    }
                };

                if plaintext.len() < HASH_SIZE {
                    log::error!("resource_manager: hashmap update too short");
                    return ResourceHandleResult::None;
                }

                let resource_hash = Hash::from_bytes(&plaintext[..HASH_SIZE]);

                if let Some(resource) = self.incoming.get_mut(&resource_hash) {
                    let update_data = &plaintext[HASH_SIZE..];
                    if let Some((segment, hashmap)) = Self::parse_hashmap_update(update_data) {
                        resource.hashmap_update(segment, &hashmap);
                        return ResourceHandleResult::RequestParts(resource_hash);
                    }
                }

                ResourceHandleResult::None
            }

            PacketContext::ResourceInitiatorCancel => {
                let plaintext = match decrypt_fn(packet.data.as_slice()) {
                    Some(p) => p,
                    None => return ResourceHandleResult::None,
                };

                if plaintext.len() >= HASH_SIZE {
                    let resource_hash = Hash::from_bytes(&plaintext[..HASH_SIZE]);
                    if let Some(resource) = self.incoming.get_mut(&resource_hash) {
                        resource.cancel();
                        log::info!(
                            "resource_manager: resource {} cancelled by initiator",
                            resource_hash
                        );
                    }
                }

                ResourceHandleResult::None
            }

            _ => ResourceHandleResult::None,
        }
    }

    fn parse_hashmap_update(data: &[u8]) -> Option<(usize, Vec<u8>)> {
        use rmpv::decode::read_value;

        let value = read_value(&mut &data[..]).ok()?;
        let arr = value.as_array()?;
        if arr.len() < 2 {
            return None;
        }

        let segment = arr[0].as_u64()? as usize;
        let hashmap = arr[1].as_slice()?.to_vec();

        Some((segment, hashmap))
    }

    pub fn create_request_packet(
        &mut self,
        resource_hash: &Hash,
        link_id: &AddressHash,
        encrypt_fn: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<Packet> {
        let resource = self.incoming.get_mut(resource_hash)?;
        let mut packet = resource.create_request_packet(link_id);

        let encrypted = encrypt_fn(packet.data.as_slice())?;
        let mut encrypted_data = PacketDataBuffer::new();
        encrypted_data.safe_write(&encrypted);
        packet.data = encrypted_data;

        Some(packet)
    }

    #[allow(dead_code)]
    pub fn assemble(
        &mut self,
        resource_hash: &Hash,
        decrypt_fn: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        let resource = self.incoming.get_mut(resource_hash)?;
        resource.assemble(decrypt_fn)
    }

    pub fn assemble_and_prove(
        &mut self,
        resource_hash: &Hash,
        link_id: &AddressHash,
        decrypt_fn: impl Fn(&[u8]) -> Option<Vec<u8>>,
    ) -> Option<(Vec<u8>, Packet)> {
        let resource = self.incoming.get_mut(resource_hash)?;
        let data = resource.assemble(&decrypt_fn)?;
        let proof_packet = resource.create_proof_packet(&data, link_id);
        self.incoming.remove(resource_hash);
        Some((data, proof_packet))
    }

    pub fn get_resource(&self, hash: &Hash) -> Option<&Resource> {
        self.incoming.get(hash)
    }

    pub fn resource_info(&self, hash: &Hash) -> Option<ResourceInfo> {
        self.incoming.get(hash).map(|r| ResourceInfo {
            total_parts: r.total_parts as u32,
            received_count: r.received_count as u32,
        })
    }

    pub fn remove_resource(&mut self, hash: &Hash) {
        self.incoming.remove(hash);
    }
}

pub struct ResourceInfo {
    pub total_parts: u32,
    pub received_count: u32,
}

pub enum ResourceHandleResult {
    None,
    RequestParts(Hash),
    Assemble(Hash),
}
