//! Finding and reading the debug information of an image (`docs/internals/NAMES.md`, "Debug
//! information"): the PDB a PE's CodeView record names, the DWARF inside an ELF.

use std::path::{Path, PathBuf};

use fd_image::{Arch, Format, Image};
use fd_names::debug::DebugInfo;

/// What was found.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub info: Option<DebugInfo>,
    /// The file the names come from (the PDB, or the image for DWARF).
    pub file: Option<PathBuf>,
    /// What a user should know: files that do not match, what was not read.
    pub messages: Vec<String>,
}

/// Loads the debug names of `image` (whose file is in `dir`, when known). `pdb` is a PDB the
/// user named: it must match the image, else this is an error; one found by itself that does
/// not match is reported in the messages and not used.
pub(crate) fn load(image: &Image, dir: Option<&Path>, pdb: Option<&Path>) -> Result<Loaded, String> {
    if image.arch() == Arch::X86 {
        if pdb.is_some() {
            return Err("PDB reading is not supported on IA-32".into());
        }
        let debug = image.debug_info();
        let messages = if debug.has_dwarf || debug.codeview.is_some() {
            vec!["debug information not read: IA-32 debug metadata is not supported".into()]
        } else {
            Vec::new()
        };
        return Ok(Loaded { messages, ..Loaded::default() });
    }
    match image.format() {
        Format::Pe => load_pdb(image, dir, pdb),
        Format::Elf if pdb.is_none() => Ok(load_dwarf(image)),
        _ => match pdb {
            Some(path) => Err(format!(
                "{}: a PDB belongs to a PE image, this one is {:?}",
                path.display(),
                image.format()
            )),
            None => Ok(Loaded::default()),
        },
    }
}

fn load_dwarf(image: &Image) -> Loaded {
    let mut loaded = Loaded::default();
    if !image.debug_info().has_dwarf {
        return loaded;
    }
    match fd_names::dwarf::read(image.data()) {
        Ok(info) => {
            loaded.messages.extend(info.notes.iter().cloned());
            loaded.info = Some(info);
        }
        Err(reason) => loaded.messages.push(format!("DWARF not read: {reason}")),
    }
    loaded
}

fn load_pdb(image: &Image, dir: Option<&Path>, explicit: Option<&Path>) -> Result<Loaded, String> {
    let mut loaded = Loaded::default();
    let codeview = image.debug_info().codeview;
    let candidates: Vec<PathBuf> = match (explicit, &codeview) {
        (Some(path), _) => vec![path.to_path_buf()],
        (None, None) => return Ok(loaded),
        (None, Some(cv)) => {
            // The path the linker wrote (when absolute), then its file name next to the image.
            let written = Path::new(cv.pdb_path);
            let mut c = Vec::new();
            if written.is_absolute() {
                c.push(written.to_path_buf());
            }
            if let Some(dir) = dir {
                let leaf = cv.pdb_path.rsplit(['/', '\\']).next().unwrap_or(cv.pdb_path);
                if !leaf.is_empty() {
                    c.push(dir.join(leaf));
                }
            }
            c.dedup();
            c
        }
    };
    let image_base = image.image_base();
    let sections: Vec<u64> = image.sections().map(|s| s.va.saturating_sub(image_base)).collect();
    for path in candidates {
        let data = match std::fs::read(&path) {
            Ok(data) => data,
            Err(e) if explicit.is_some() => return Err(format!("{}: {e}", path.display())),
            Err(_) => continue,
        };
        let identity = match fd_names::pdb::identity(&data) {
            Ok(id) => id,
            Err(e) if explicit.is_some() => return Err(format!("{}: {e}", path.display())),
            Err(e) => {
                loaded.messages.push(format!("{}: {e}: not used", path.display()));
                continue;
            }
        };
        let Some(cv) = &codeview else {
            return Err(format!(
                "{}: the image has no CodeView record, so the PDB cannot be checked against it",
                path.display()
            ));
        };
        if !identity.matches(&cv.guid, cv.age) {
            let ages = match identity.dbi_age {
                Some(dbi) if dbi != identity.age => {
                    format!("age {dbi} (information stream {})", identity.age)
                }
                Some(dbi) => format!("age {dbi}"),
                None => format!("age {} (no DBI stream)", identity.age),
            };
            let what = format!(
                "{} does not match the image: the image names GUID {} age {}, the PDB is GUID {} {ages}",
                path.display(),
                fd_names::pdb::guid_text(&cv.guid),
                cv.age,
                fd_names::pdb::guid_text(&identity.guid),
            );
            if explicit.is_some() {
                return Err(what);
            }
            loaded.messages.push(format!("{what}: not used"));
            continue;
        }
        match fd_names::pdb::read(&data, image_base, &sections) {
            Ok((_, info)) => {
                loaded.messages.extend(info.notes.iter().map(|n| format!("{}: {n}", path.display())));
                loaded.info = Some(info);
                loaded.file = Some(path);
                return Ok(loaded);
            }
            Err(e) if explicit.is_some() => return Err(format!("{}: {e}", path.display())),
            Err(e) => loaded.messages.push(format!("{}: {e}: not used", path.display())),
        }
    }
    Ok(loaded)
}
