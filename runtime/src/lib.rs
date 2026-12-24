#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
//! Linux loader for trusted, self-contained images.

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
#[derive(Clone, Copy)]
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

pub struct LoadedImage {
    pub base: usize,
    pub mapped: usize,
    pub entry: usize,
    pub phase: Phase,
}

pub trait RuntimeOs {
    fn page_size(&self) -> usize;
    fn mmap_rw(&mut self, len: usize) -> usize;
    fn copy_code(&mut self, base: usize, bytes: &[u8], offset: usize, size: usize);
    fn mprotect_rx(&mut self, base: usize, len: usize) -> i32;
    fn sync_icache(&mut self, base: usize, size: usize);
    fn munmap(&mut self, base: usize, len: usize) -> i32;
    fn exec_entry(&mut self, base: usize, entry: usize, data: usize, len: usize, env: usize)
        -> u64;
}

pub fn valid_c_load_args(input_non_null: bool, len: usize, out_non_null: bool) -> bool {
    input_non_null && len <= isize::MAX as usize && out_non_null
}

pub fn load_image<O: RuntimeOs>(
    os: &mut O,
    bytes: &[u8],
    arch: u32,
    max: usize,
) -> Option<LoadedImage> {
    let page = os.page_size();
    let layout = parse(bytes, arch, max, page)?;
    let base = os.mmap_rw(layout.mapped);
    if base == usize::MAX || base == 0 {
        return None;
    }
    let phase = transition(Phase::Unmapped, Event::Map)?;
    os.copy_code(base, bytes, 32, layout.size);
    if os.mprotect_rx(base, layout.mapped) != 0 {
        let _ = os.munmap(base, layout.mapped);
        let _ = transition(phase, Event::Unmap);
        return None;
    }
    let phase = transition(phase, Event::Protect)?;
    os.sync_icache(base, layout.size);
    let phase = transition(phase, Event::Sync)?;
    Some(LoadedImage {
        base,
        mapped: layout.mapped,
        entry: layout.entry,
        phase,
    })
}

pub fn exec_image<O: RuntimeOs>(
    os: &mut O,
    image: &LoadedImage,
    data: usize,
    len: usize,
    env: usize,
) -> u64 {
    if !can_exec(&image.phase) {
        return 0;
    }
    os.exec_entry(image.base, image.entry, data, len, env)
}

pub fn unload_image<O: RuntimeOs>(os: &mut O, image: LoadedImage) -> LoadedImage {
    let phase = if image.base != 0 && image.mapped != 0 {
        let _ = os.munmap(image.base, image.mapped);
        match transition(image.phase, Event::Unmap) {
            Some(p) => p,
            None => Phase::Unmapped,
        }
    } else {
        Phase::Unmapped
    };
    LoadedImage {
        base: 0,
        mapped: 0,
        entry: 0,
        phase,
    }
}

#[cfg(not(charon))]
mod sys;
#[cfg(not(charon))]
pub use sys::{llvmbpf_rt_exec, llvmbpf_rt_load, llvmbpf_rt_unload, Env, Helper, Image};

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
