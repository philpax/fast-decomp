//! The external test corpus (`FD_CORPUS`): where it is and what is in it.
//!
//! The corpus is not part of the repository. Tests that need it call
//! [`skip_without_corpus!`](crate::skip_without_corpus) and return early, with a printed notice,
//! when the variable is unset.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The corpus directory named by the `FD_CORPUS` environment variable, if it is set and exists.
pub fn corpus_dir() -> Option<PathBuf> {
    let dir = PathBuf::from(std::env::var_os("FD_CORPUS")?);
    dir.is_dir().then_some(dir)
}

/// Evaluates to the corpus directory, or prints a notice and returns from the calling test when
/// `FD_CORPUS` is unset (or does not name a directory).
#[macro_export]
macro_rules! skip_without_corpus {
    () => {
        match $crate::corpus::corpus_dir() {
            Some(dir) => dir,
            None => {
                eprintln!("skipped: FD_CORPUS is not set (see docs/CONTRIBUTING.md)");
                return;
            }
        }
    };
}

/// The container format and architecture of a corpus binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    ElfX64,
    PeX64,
    ElfX86,
    PeX86,
    MachoArm64,
}

/// The corpus subdirectory a binary lives in: `small/` (hand-written functions, kilobytes),
/// `bin/` (SQLite, Lua, zlib: around a megabyte), `big/` (100 MB and more: only for scale runs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Small,
    Bin,
    Big,
}

impl Tier {
    pub const ALL: [Tier; 3] = [Tier::Small, Tier::Bin, Tier::Big];

    pub fn dir_name(self) -> &'static str {
        match self {
            Tier::Small => "small",
            Tier::Bin => "bin",
            Tier::Big => "big",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusBinary {
    pub path: PathBuf,
    /// The file name, e.g. `sqlite-gcc-O2`.
    pub name: String,
    pub tier: Tier,
    pub target: Target,
}

fn u16_le(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_le(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Recognises the supported targets from the first bytes of a file (4 KiB are enough for
/// every corpus binary; a PE header beyond that is not recognised). Anything else is `None`.
pub fn detect_target(header: &[u8]) -> Option<Target> {
    const CPU_TYPE_ARM64: u32 = 0x0100_000C;
    match header.get(..4)? {
        b"\x7FELF" => match (header.get(4..6)?, u16_le(header, 18)?) {
            ([1, 1], 3) => Some(Target::ElfX86),
            ([2, 1], 62) => Some(Target::ElfX64),
            _ => None,
        },
        // 64-bit Mach-O, little-endian.
        [0xCF, 0xFA, 0xED, 0xFE] => (u32_le(header, 4)? == CPU_TYPE_ARM64).then_some(Target::MachoArm64),
        // Fat Mach-O (big-endian header): any arm64 slice counts. Java class files share the
        // magic; their "slice count" is a version number far above any real one.
        [0xCA, 0xFE, 0xBA, 0xBE] => {
            let count = u32_be(header, 4)? as usize;
            (count <= 16 && (0..count).any(|i| u32_be(header, 8 + 20 * i) == Some(CPU_TYPE_ARM64)))
                .then_some(Target::MachoArm64)
        }
        [b'M', b'Z', ..] => {
            let pe = u32_le(header, 0x3C)? as usize;
            let pe = header.get(pe..)?;
            if pe.get(..4)? != b"PE\0\0" || u16_le(pe, 20)? < 2 {
                return None;
            }
            match (u16_le(pe, 4)?, u16_le(pe, 24)?) {
                (0x014c, 0x10b) => Some(Target::PeX86),
                (0x8664, 0x20b) => Some(Target::PeX64),
                _ => None,
            }
        }
        _ => None,
    }
}

fn file_target(path: &Path) -> Option<Target> {
    let mut header = Vec::with_capacity(4096);
    File::open(path).ok()?.take(4096).read_to_end(&mut header).ok()?;
    detect_target(&header)
}

/// Every binary of a supported target directly inside `corpus/small`, `corpus/bin` and
/// `corpus/big` (sources, debug files and subdirectories are skipped), sorted by tier, then name.
pub fn binaries(corpus: &Path) -> Vec<CorpusBinary> {
    let mut out = Vec::new();
    for tier in Tier::ALL {
        let Ok(entries) = std::fs::read_dir(corpus.join(tier.dir_name())) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else { continue };
            if let Some(target) = file_target(&path) {
                out.push(CorpusBinary { path, name, tier, target });
            }
        }
    }
    out.sort_by(|a, b| (a.tier, &a.name).cmp(&(b.tier, &b.name)));
    out
}

/// The binaries of one target in the given tiers.
pub fn binaries_for(corpus: &Path, target: Target, tiers: &[Tier]) -> Vec<CorpusBinary> {
    binaries(corpus).into_iter().filter(|b| b.target == target && tiers.contains(&b.tier)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_the_corpus_targets() {
        let mut elf = vec![0u8; 64];
        elf[..6].copy_from_slice(b"\x7FELF\x02\x01");
        elf[18] = 62;
        assert_eq!(detect_target(&elf), Some(Target::ElfX64));
        elf[18] = 183; // aarch64
        assert_eq!(detect_target(&elf), None);
        elf[18] = 62;
        elf[4] = 1; // ELF32 paired with AMD64 is outside the corpus targets.
        assert_eq!(detect_target(&elf), None);
        elf[18] = 3;
        assert_eq!(detect_target(&elf), Some(Target::ElfX86));

        let mut pe = vec![0u8; 0x100];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C] = 0x80;
        pe[0x80..0x86].copy_from_slice(b"PE\0\0\x64\x86");
        pe[0x94] = 2; // The declared optional header contains its magic.
        pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        assert_eq!(detect_target(&pe), Some(Target::PeX64));
        pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
        assert_eq!(detect_target(&pe), None);
        pe[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
        assert_eq!(detect_target(&pe), Some(Target::PeX86));

        let macho = [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01];
        assert_eq!(detect_target(&macho), Some(Target::MachoArm64));
        let macho_x64 = [0xCF, 0xFA, 0xED, 0xFE, 0x07, 0x00, 0x00, 0x01];
        assert_eq!(detect_target(&macho_x64), None);

        let mut fat = vec![0u8; 8 + 40];
        fat[..8].copy_from_slice(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]);
        fat[8..12].copy_from_slice(&[0x01, 0x00, 0x00, 0x07]);
        fat[28..32].copy_from_slice(&[0x01, 0x00, 0x00, 0x0C]);
        assert_eq!(detect_target(&fat), Some(Target::MachoArm64));
        let java = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0x34];
        assert_eq!(detect_target(&java), None);
    }

    #[test]
    fn truncated_and_foreign_files_are_not_binaries() {
        assert_eq!(detect_target(b""), None);
        assert_eq!(detect_target(b"\x7FEL"), None);
        assert_eq!(detect_target(b"\x7FELF"), None);
        assert_eq!(detect_target(b"MZ"), None);
        let mut pe = vec![0u8; 0x40];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(detect_target(&pe), None);
        assert_eq!(detect_target(b"#include <stdio.h>\n"), None);
        assert_eq!(detect_target(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 3]), None);
    }
}
