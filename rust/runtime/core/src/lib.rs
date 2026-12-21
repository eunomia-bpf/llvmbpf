#![no_std]
#![forbid(unsafe_code)]

pub struct Layout {
    pub entry: usize,
    pub size: usize,
    pub mapped: usize,
}

pub fn valid_header(magic: u32, tag: u32, arch: u32, flags: u32, reserved: u32) -> bool {
    magic == 0x46504256
        && (arch == 1 || arch == 2)
        && tag == 1 + arch * 65536
        && flags == 0
        && reserved == 0
}

pub fn valid_range(size: usize, entry: usize, len: usize, max: usize, arch: u32) -> bool {
    size > 0
        && size <= max
        && entry < size
        && len >= 32
        && len - 32 == size
        && (arch == 1 || (entry & 3 == 0 && size & 3 == 0))
}

pub fn page_aligned_size(size: usize, page: usize) -> Option<usize> {
    if page == 0 || !page.is_power_of_two() || size > usize::MAX - (page - 1) {
        return None;
    }
    Some((size + (page - 1)) & !(page - 1))
}

fn word(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]])
}

pub fn parse(bytes: &[u8], arch: u32, max: usize, page: usize) -> Option<Layout> {
    if bytes.len() < 32
        || !valid_header(
            word(bytes, 0),
            word(bytes, 4),
            arch,
            word(bytes, 24),
            word(bytes, 28),
        )
    {
        return None;
    }
    let entry = word(bytes, 8) as usize;
    let size = word(bytes, 12) as usize;
    if !valid_range(size, entry, bytes.len(), max, arch) {
        return None;
    }
    let mapped = page_aligned_size(size, page)?;
    Some(Layout {
        entry,
        size,
        mapped,
    })
}

#[repr(u32)]
pub enum Phase {
    Unmapped,
    Writable,
    Protected,
    Executable,
}
pub enum Event {
    Map,
    Protect,
    Sync,
    Unmap,
}

pub fn transition(p: Phase, e: Event) -> Option<Phase> {
    match (p, e) {
        (Phase::Unmapped, Event::Map) => Some(Phase::Writable),
        (Phase::Writable, Event::Protect) => Some(Phase::Protected),
        (Phase::Protected, Event::Sync) => Some(Phase::Executable),
        (Phase::Executable | Phase::Writable | Phase::Protected, Event::Unmap) => {
            Some(Phase::Unmapped)
        }
        _ => None,
    }
}
pub fn can_exec(p: &Phase) -> bool {
    matches!(p, Phase::Executable)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_invalid_layouts() {
        let mut b = [0; 36];
        b[..8].copy_from_slice(b"VBPF\x01\0\x02\0");
        b[12] = 4;
        assert_eq!(parse(&b, 2, 4, 4096).unwrap().mapped, 4096);
        for n in 0..36 {
            assert!(parse(&b[..n], 2, 4, 4096).is_none());
        }
        assert!(parse(&b, 1, 4, 4096).is_none());
        assert!(parse(&b, 2, 3, 4096).is_none());
        for i in [0, 4, 6, 24, 28] {
            b[i] ^= 1;
            assert!(parse(&b, 2, 4, 4096).is_none());
            b[i] ^= 1;
        }
        for page in [0, 3] {
            assert!(parse(&b, 2, 4, page).is_none());
        }
        assert!(!valid_range(0, 0, 32, 4, 1));
        assert!(!valid_range(4, 4, 36, 4, 1));
        assert!(!valid_range(4, 5, 36, 4, 1));
        assert!(!valid_range(3, 0, 35, 4, 2));
        b[8] = 1;
        assert!(parse(&b, 2, 4, 4096).is_none());
        assert_eq!(page_aligned_size(usize::MAX, 4096), None);
        assert!(!can_exec(&Phase::Protected));
        assert!(transition(Phase::Writable, Event::Sync).is_none());
    }
}

mod validator;
pub use validator::verify_native;
