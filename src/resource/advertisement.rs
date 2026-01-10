use crate::hash::{Hash, HASH_SIZE};

pub const MAPHASH_LEN: usize = 4;
pub const RANDOM_HASH_SIZE: usize = 4;

#[derive(Debug, Clone)]
pub struct ResourceAdvertisement {
    pub transfer_size: u32,
    pub data_size: u32,
    pub num_parts: u32,
    pub hash: Hash,
    pub random_hash: [u8; RANDOM_HASH_SIZE],
    pub original_hash: Hash,
    pub segment_index: u32,
    pub total_segments: u32,
    pub request_id: Option<Vec<u8>>,
    pub flags: u8,
    pub hashmap: Vec<u8>,
    pub encrypted: bool,
    pub compressed: bool,
    pub split: bool,
    pub is_request: bool,
    pub is_response: bool,
    pub has_metadata: bool,
}

impl ResourceAdvertisement {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let value: rmpv::Value = rmpv::decode::read_value(&mut &data[..]).ok()?;
        let map = value.as_map()?;

        let mut adv = Self {
            transfer_size: 0,
            data_size: 0,
            num_parts: 0,
            hash: Hash::new_empty(),
            random_hash: [0u8; RANDOM_HASH_SIZE],
            original_hash: Hash::new_empty(),
            segment_index: 0,
            total_segments: 0,
            request_id: None,
            flags: 0,
            hashmap: Vec::new(),
            encrypted: false,
            compressed: false,
            split: false,
            is_request: false,
            is_response: false,
            has_metadata: false,
        };

        for (key, val) in map {
            let key_str = key.as_str()?;
            match key_str {
                "t" => adv.transfer_size = val.as_u64()? as u32,
                "d" => adv.data_size = val.as_u64()? as u32,
                "n" => adv.num_parts = val.as_u64()? as u32,
                "h" => {
                    let bytes = val.as_slice()?;
                    if bytes.len() >= HASH_SIZE {
                        adv.hash = Hash::new_from_slice(&bytes[..HASH_SIZE]);
                    }
                }
                "r" => {
                    let bytes = val.as_slice()?;
                    if bytes.len() >= RANDOM_HASH_SIZE {
                        adv.random_hash.copy_from_slice(&bytes[..RANDOM_HASH_SIZE]);
                    }
                }
                "o" => {
                    let bytes = val.as_slice()?;
                    if bytes.len() >= HASH_SIZE {
                        adv.original_hash = Hash::new_from_slice(&bytes[..HASH_SIZE]);
                    }
                }
                "i" => adv.segment_index = val.as_u64()? as u32,
                "l" => adv.total_segments = val.as_u64()? as u32,
                "q" => {
                    if !val.is_nil() {
                        adv.request_id = Some(val.as_slice()?.to_vec());
                    }
                }
                "f" => {
                    adv.flags = val.as_u64()? as u8;
                    adv.encrypted = (adv.flags & 0x01) != 0;
                    adv.compressed = ((adv.flags >> 1) & 0x01) != 0;
                    adv.split = ((adv.flags >> 2) & 0x01) != 0;
                    adv.is_request = ((adv.flags >> 3) & 0x01) != 0;
                    adv.is_response = ((adv.flags >> 4) & 0x01) != 0;
                    adv.has_metadata = ((adv.flags >> 5) & 0x01) != 0;
                }
                "m" => {
                    adv.hashmap = val.as_slice()?.to_vec();
                }
                _ => {}
            }
        }

        Some(adv)
    }

    pub fn hashmap_max_len(mdu: usize) -> usize {
        const OVERHEAD: usize = 134;
        (mdu.saturating_sub(OVERHEAD)) / MAPHASH_LEN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpack_advertisement() {
        // Msgpack-encoded advertisement from Python RNS
        // {t: 192, d: 500, n: 1, h: 32 bytes, r: 4 bytes, o: 32 bytes, i: 1, l: 1, q: nil, f: 3, m: 4 bytes}
        let data: Vec<u8> = vec![
            0x8b, // map with 11 entries
            0xa1, 0x74, 0xcc, 0xc0, // "t": 192
            0xa1, 0x64, 0xcd, 0x01, 0xf4, // "d": 500
            0xa1, 0x6e, 0x01, // "n": 1
            0xa1, 0x68, 0xc4, 0x20, // "h": bin 32
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20, 0xa1, 0x72, 0xc4, 0x04, // "r": bin 4
            0xaa, 0xbb, 0xcc, 0xdd, 0xa1, 0x6f, 0xc4, 0x20, // "o": bin 32
            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e,
            0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c,
            0x3d, 0x3e, 0x3f, 0x40, 0xa1, 0x69, 0x01, // "i": 1
            0xa1, 0x6c, 0x01, // "l": 1
            0xa1, 0x71, 0xc0, // "q": nil
            0xa1, 0x66, 0x03, // "f": 3 (encrypted + compressed)
            0xa1, 0x6d, 0xc4, 0x04, // "m": bin 4
            0x11, 0x22, 0x33, 0x44,
        ];

        let adv = ResourceAdvertisement::unpack(&data).expect("should parse");

        assert_eq!(adv.transfer_size, 192);
        assert_eq!(adv.data_size, 500);
        assert_eq!(adv.num_parts, 1);
        assert_eq!(adv.segment_index, 1);
        assert_eq!(adv.total_segments, 1);
        assert!(adv.encrypted);
        assert!(adv.compressed);
        assert!(!adv.split);
        assert!(adv.request_id.is_none());
        assert_eq!(adv.random_hash, [0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(adv.hashmap, vec![0x11, 0x22, 0x33, 0x44]);
    }

    #[test]
    fn hashmap_max_len_calculation() {
        assert_eq!(ResourceAdvertisement::hashmap_max_len(500), (500 - 134) / 4);
        assert_eq!(ResourceAdvertisement::hashmap_max_len(100), 0);
    }
}
