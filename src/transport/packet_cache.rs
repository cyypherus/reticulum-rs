use std::{
    cmp::min,
    collections::HashMap,
    time::{Duration, Instant},
};

use crate::{hash::Hash, packet::Packet};

const MAX_CACHED_PACKETS: usize = 1000;
const CACHE_EXPIRY: Duration = Duration::from_secs(300);

pub struct PacketTrack {
    pub time: Instant,
    pub min_hops: u8,
}

pub struct CachedPacket {
    pub packet: Packet,
    pub time: Instant,
}

pub struct PacketCache {
    map: HashMap<Hash, PacketTrack>,
    packet_store: HashMap<Hash, CachedPacket>,
    remove_cache: Vec<Hash>,
}

impl PacketCache {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            packet_store: HashMap::new(),
            remove_cache: Vec::new(),
        }
    }

    pub fn release(&mut self, duration: Duration) {
        for entry in &self.map {
            if entry.1.time.elapsed() > duration {
                self.remove_cache.push(*entry.0);
            }
        }

        for hash in &self.remove_cache {
            self.map.remove(hash);
        }

        self.remove_cache.clear();

        for entry in &self.packet_store {
            if entry.1.time.elapsed() > CACHE_EXPIRY {
                self.remove_cache.push(*entry.0);
            }
        }

        for hash in &self.remove_cache {
            self.packet_store.remove(hash);
        }

        self.remove_cache.clear();
    }

    pub fn update(&mut self, packet: &Packet) -> bool {
        let hash = packet.hash();

        let mut is_new_packet = false;

        let track = self.map.get_mut(&hash);
        if let Some(track) = track {
            track.time = Instant::now();
            track.min_hops = min(packet.header.hops, track.min_hops);
        } else {
            is_new_packet = true;

            self.map.insert(
                hash,
                PacketTrack {
                    time: Instant::now(),
                    min_hops: packet.header.hops,
                },
            );
        }

        is_new_packet
    }

    pub fn store_packet(&mut self, packet: &Packet) {
        let hash = packet.hash();

        if self.packet_store.contains_key(&hash) {
            return;
        }

        if self.packet_store.len() >= MAX_CACHED_PACKETS {
            let oldest = self
                .packet_store
                .iter()
                .min_by_key(|(_, v)| v.time)
                .map(|(k, _)| *k);
            if let Some(oldest_hash) = oldest {
                self.packet_store.remove(&oldest_hash);
            }
        }

        self.packet_store.insert(
            hash,
            CachedPacket {
                packet: *packet,
                time: Instant::now(),
            },
        );
    }

    pub fn get_packet(&self, hash: &Hash) -> Option<Packet> {
        self.packet_store.get(hash).map(|cp| cp.packet)
    }
}
