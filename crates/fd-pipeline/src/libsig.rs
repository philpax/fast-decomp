//! Library recognition in a session (docs/internals/LIBID.md): finding the signature files,
//! choosing those that apply to the image, naming its functions from them at open; and what
//! `fast-decomp libsig` builds and measures.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fd_discover::{FuncId, Program};
use fd_image::Image;
use fd_libid::file::{Builder, SigFile};
use fd_libid::matcher::{Evidence, Matches, Rules};
use fd_libid::sig::ProgramSigs;
use fd_libid::toolset::{Rule, Selection, Toolset};
use fd_names::debug::DebugInfo;

/// Where signature files come from, and whether recognition runs.
#[derive(Clone, Debug, Default)]
pub struct LibsigOptions {
    /// No recognition: no file is read, no signature computed (the text of a build without it).
    pub off: bool,
    /// Further files to use (`--libsig FILE`).
    pub files: Vec<PathBuf>,
    /// Only the files named here: not the project's, the user's or the shipped ones.
    pub only_files: bool,
}

/// One signature file and where it was found.
pub struct Found {
    /// The path, or `shipped:<name>`.
    pub origin: String,
    pub file: SigFile,
}

/// What recognition did for a session.
pub struct Recognition {
    pub toolset: Toolset,
    /// The files found (of the image's family; others are not read past their header).
    pub found: Vec<Found>,
    pub selection: Selection,
    /// The files the matches use (indices into `found`) and why; `Matches` index this list.
    pub used: Vec<(usize, Rule)>,
    pub matches: Matches,
    /// Wall time: reading the files, the signatures, the matching.
    pub time: Duration,
    /// The program's signatures, kept for measurements (`libsig match`) only.
    pub sigs: Option<ProgramSigs>,
}

/// Candidates a header lists at most.
pub const MAX_SHOWN: usize = 4;

/// The library name of one function.
#[derive(Clone, Copy, Debug)]
pub struct LibName<'r> {
    /// As the file stores it: decorated (`?_Xlength_error@std@@YAXPEBD@Z`) or plain (`memcpy`).
    pub name: &'r str,
    /// The library its object came from (`libcmt`, `libcpmt`, `vcruntime140.dll`).
    pub library: &'r str,
    /// The toolsets of the file (`14.38`), and its library builds (`19.30.30795`).
    pub toolsets: &'r [String],
    pub builds: &'r [String],
    pub family: &'r str,
    pub evidence: Evidence,
}

impl Recognition {
    fn file(&self, k: u16) -> Option<&SigFile> {
        Some(&self.found.get(self.used.get(usize::from(k))?.0)?.file)
    }

    pub fn name(&self, id: FuncId) -> Option<LibName<'_>> {
        let named = self.matches.named(id)?;
        let file = self.file(named.file)?;
        let entry = file.entry(named.entry)?;
        Some(LibName {
            name: file.name(entry.name),
            library: file.library(entry.library),
            toolsets: &file.meta.toolsets,
            builds: &file.meta.builds,
            family: &file.meta.family,
            evidence: named.evidence,
        })
    }

    /// The candidate names of a function the files describe with several names, and whether a
    /// program's own code looks the same.
    pub fn candidates(&self, id: FuncId) -> Option<(Vec<&str>, bool)> {
        let (cands, own) = self.matches.candidates(id)?;
        Some((cands.iter().filter_map(|&(k, n)| Some(self.file(k)?.name(n))).collect(), own))
    }

    /// The candidates a header lists for a function without a name: a few library functions
    /// whose code it has, none of them a program's own look-alike, and the function long
    /// enough to say something ([`MAX_SHOWN`] at most, else none).
    pub fn shown_candidates(&self, id: FuncId) -> Option<Vec<&str>> {
        let (cands, own) = self.candidates(id)?;
        (!own && cands.len() <= MAX_SHOWN).then_some(cands)
    }

    /// The files used, as `&SigFile` in the order the matches index them.
    pub fn used_files(&self) -> Vec<&SigFile> {
        self.used.iter().filter_map(|&(i, _)| self.found.get(i).map(|f| &f.file)).collect()
    }
}

/// The signature files shipped with the tool: (name, family, bytes).
fn shipped() -> &'static [(&'static str, &'static str, &'static [u8])] {
    fd_libid::shipped::FILES
}

/// The directories of the user's signature files: `$FD_LIBSIG_PATH` (separated like `PATH`),
/// else `$XDG_DATA_HOME/fast-decomp/libsig`, else `~/.local/share/fast-decomp/libsig`.
pub fn user_dirs() -> Vec<PathBuf> {
    if let Some(path) = std::env::var_os("FD_LIBSIG_PATH") {
        return std::env::split_paths(&path).filter(|p| !p.as_os_str().is_empty()).collect();
    }
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")));
    data.map(|d| vec![d.join("fast-decomp").join("libsig")]).unwrap_or_default()
}

/// The `*.libsig` files of a directory, sorted by name.
fn dir_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(read) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut out: Vec<PathBuf> = read
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "libsig"))
        .collect();
    out.sort();
    out
}

/// Finds and reads the files that may apply to an image of `family`, in this order: those
/// named in the options, the project's (`<project>/libsig/*.libsig`), the user's, the shipped
/// ones. A file that cannot be read is reported in `messages` and skipped.
pub fn find_files(
    options: &LibsigOptions,
    project_dir: Option<&Path>,
    family: &str,
    messages: &mut Vec<String>,
) -> Vec<Found> {
    let mut paths: Vec<PathBuf> = options.files.clone();
    if !options.only_files {
        if let Some(dir) = project_dir {
            paths.extend(dir_files(&dir.join("libsig")));
        }
        for dir in user_dirs() {
            paths.extend(dir_files(&dir));
        }
    }
    let mut found = Vec::new();
    for path in paths {
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| SigFile::parse(std::borrow::Cow::Owned(bytes)).map_err(|e| e.to_string()))
        {
            Ok(file) => found.push(Found { origin: path.display().to_string(), file }),
            Err(e) => messages.push(format!("{}: {e}: not used", path.display())),
        }
    }
    if !options.only_files {
        for &(name, file_family, bytes) in shipped() {
            if file_family != family {
                continue;
            }
            match SigFile::parse(std::borrow::Cow::Borrowed(bytes)) {
                Ok(file) => found.push(Found { origin: format!("shipped:{name}"), file }),
                Err(e) => messages.push(format!("shipped signature file {name}: {e}")),
            }
        }
    }
    found
}

/// The name each function already has from the image (recognition does not run on an image
/// with debug information).
pub(crate) fn known_name<'a>(
    image: &'a Image,
    program: &'a Program,
) -> impl Fn(FuncId) -> Option<&'a str> + Sync + 'a {
    move |id| {
        let f = program.function(id);
        if let Some(name) = f.name() {
            return Some(name);
        }
        let import = f.thunk_import().and_then(|i| image.import_by_index(i))?;
        (!import.name.is_empty()).then_some(import.name)
    }
}

/// Recognises the library functions of a discovered image. `None` when recognition is off or
/// no file applies (then nothing was computed). The session does not call it for an image
/// with debug information, whose names every function has.
pub(crate) fn recognize(
    image: &Image,
    program: &Program,
    options: &LibsigOptions,
    project_dir: Option<&Path>,
    pool: &rayon::ThreadPool,
    messages: &mut Vec<String>,
    keep: bool,
) -> Option<Recognition> {
    if options.off || image.arch() != fd_image::Arch::X86_64 {
        return None;
    }
    let clock = Instant::now();
    let toolset = fd_libid::toolset::identify(image);
    let found = find_files(options, project_dir, toolset.family, messages);
    if found.is_empty() {
        return None;
    }
    let metas: Vec<&fd_libid::file::Meta> = found.iter().map(|f| &f.file.meta).collect();
    let selection = fd_libid::toolset::select(&metas, &toolset);
    if selection.files.is_empty() {
        return None;
    }
    // Only functions of a length some selected file has can match: the others are not signed.
    let mut lengths = vec![false; 0];
    for &(i, _, _) in &selection.files {
        for len in found[i].file.lengths() {
            let len = len as usize;
            if len >= lengths.len() {
                lengths.resize(len + 1, false);
            }
            lengths[len] = true;
        }
    }
    let want = |len: u32| lengths.get(len as usize).copied().unwrap_or(false);
    let sigs = pool.install(|| fd_libid::sig::compute(image, program, &want));
    let known = known_name(image, program);
    let (used, matches) = pool.install(|| match_selection(&found, &selection, program, &sigs, &known));
    Some(Recognition {
        toolset,
        found,
        selection,
        used,
        matches,
        time: clock.elapsed(),
        sigs: keep.then_some(sigs),
    })
}

/// Matches with the selected files together, after keeping, of each component chosen by
/// [`Rule::Best`], the one file that names the most functions alone (the first of equals).
fn match_selection<'k>(
    found: &[Found],
    selection: &Selection,
    program: &Program,
    sigs: &ProgramSigs,
    known: &(dyn Fn(FuncId) -> Option<&'k str> + Sync),
) -> (Vec<(usize, Rule)>, Matches) {
    let rules = Rules::default();
    let twins: Vec<&SigFile> = found.iter().map(|f| &f.file).collect();
    let mut used: Vec<(usize, Rule)> = Vec::new();
    let mut groups: Vec<u16> = selection.files.iter().map(|f| f.2).collect();
    groups.dedup();
    for g in groups {
        let members: Vec<(usize, Rule)> =
            selection.files.iter().filter(|f| f.2 == g).map(|f| (f.0, f.1)).collect();
        if members.len() > 1 && members.iter().all(|m| m.1 == Rule::Best) {
            let mut best: Option<(usize, usize)> = None;
            for &(i, _) in &members {
                let named =
                    fd_libid::matcher::run(&[&found[i].file], &[false], &twins, program, sigs, known, rules)
                        .named
                        .len();
                if best.is_none_or(|(_, n)| named > n) {
                    best = Some((i, named));
                }
            }
            used.extend(best.map(|(i, _)| (i, Rule::Best)));
        } else {
            used.extend(members);
        }
    }
    let files: Vec<&SigFile> = used.iter().map(|&(i, _)| &found[i].file).collect();
    let exact: Vec<bool> = used.iter().map(|u| u.1.exact()).collect();
    let m = fd_libid::matcher::run(&files, &exact, &twins, program, sigs, known, rules);
    (used, m)
}

/// The signatures of the session's functions.
pub fn signatures(session: &crate::Session) -> ProgramSigs {
    session.pool().install(|| fd_libid::sig::compute(session.image(), session.program(), &|_| true))
}

/// A PDB of the session's image: the GUID must be the CodeView record's, and the age the
/// record's in the information or the DBI stream (tools that rewrite a PDB raise the first:
/// Microsoft's symbol server does).
fn read_pdb(image: &Image, path: &Path) -> Result<(DebugInfo, fd_names::pdb::PdbModules), String> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let base = image.image_base();
    let sections: Vec<u64> = image.sections().map(|s| s.va.saturating_sub(base)).collect();
    let identity = fd_names::pdb::identity(&data).map_err(|e| format!("{}: {e}", path.display()))?;
    let modules =
        fd_names::pdb::modules(&data, base, &sections).map_err(|e| format!("{}: {e}", path.display()))?;
    let cv = image
        .debug_info()
        .codeview
        .ok_or_else(|| format!("{}: the image has no CodeView record", path.display()))?;
    if identity.guid != cv.guid || (identity.age != cv.age && modules.dbi_age != cv.age) {
        return Err(format!("{}: not the PDB of the image (GUID or age differ)", path.display()));
    }
    let (_, info) =
        fd_names::pdb::read(&data, base, &sections).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((info, modules))
}

/// What a build put in its file.
#[derive(Clone, Copy, Debug, Default)]
pub struct BuildStats {
    pub library_functions: usize,
    pub own_entries: usize,
}

/// `libsig build` from a PE and its PDB: one entry per library function (by the PDB's module
/// of its entry), with every name its address has; `whole` makes every function library code
/// of that name (a runtime DLL's own PDB). `origin` is recorded in the file.
pub fn build_from_pdb(
    session: &crate::Session,
    pdb: &Path,
    whole: Option<&str>,
    own_std: bool,
    origin: &str,
) -> Result<(Builder, BuildStats), String> {
    let image = session.image();
    if image.arch() != fd_image::Arch::X86_64 {
        return Err("library signature generation requires x86-64".into());
    }
    let program = session.program();
    let (info, modules) = read_pdb(image, pdb)?;
    let names = fd_libid::build::names_by_address(&info);
    let sigs = signatures(session);
    let mut bases = Vec::new();
    let mut labels = fd_libid::build::pdb_labels(program, &names, &modules, whole, &mut bases);
    if own_std {
        // The standard library compiled into the program's own objects (template instances,
        // inline functions), as library `std`: a measurement of LIBID.md, section 8.
        let mut demangler = fd_names::Demangler::new();
        for f in program.functions() {
            let i = f.id().index();
            let own = modules
                .module_at(f.entry().0)
                .is_some_and(|m| fd_libid::build::module_class(m) == fd_libid::build::ModuleClass::Own);
            if own
                && labels.library[i].is_none()
                && labels.names[i].first().is_some_and(|n| fd_libid::truth::is_std_name(&mut demangler, n))
            {
                labels.library[i] = Some("std");
            }
        }
    }
    let mut b = Builder::default();
    b.meta.family = "msvc".to_string();
    b.meta.libraries = fd_libid::build::runtime_builds(&modules, whole);
    b.meta.origin.push(origin.to_string());
    b.meta.derive();
    b.meta.linked = b.meta.toolsets.clone();
    fd_libid::build::add_program(&mut b, image, program, &sigs, &labels);
    let stats = count(&b);
    Ok((b, stats))
}

fn count(b: &Builder) -> BuildStats {
    let own = b.entries.iter().filter(|e| e.flags & fd_libid::file::OWN != 0).count();
    BuildStats { library_functions: b.entries.len() - own, own_entries: own }
}

/// `libsig build` from an image with symbols (an ELF, a mingw PE): the functions whose symbol
/// one of `archives` defines (every named function with `all`) are library code of `library`.
pub fn build_from_symbols(
    session: &crate::Session,
    archives: &[PathBuf],
    all: bool,
    library: &str,
    family: &str,
    origin: &str,
) -> Result<(Builder, BuildStats), String> {
    let image = session.image();
    if image.arch() != fd_image::Arch::X86_64 {
        return Err("library signature generation requires x86-64".into());
    }
    let program = session.program();
    let mut defined = rustc_hash::FxHashSet::default();
    for path in archives {
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        defined
            .extend(fd_libid::build::archive_symbols(&data).map_err(|e| format!("{}: {e}", path.display()))?);
    }
    let sigs = signatures(session);
    let names: Vec<Vec<String>> =
        program.functions().map(|f| f.name().map(|n| vec![n.to_string()]).unwrap_or_default()).collect();
    let labels = fd_libid::build::Labels {
        names: names.iter().map(Vec::as_slice).collect(),
        library: program
            .functions()
            .map(|f| f.name().filter(|n| all || defined.contains(*n)).map(|_| library))
            .collect(),
    };
    let mut b = Builder::default();
    b.meta.family = family.to_string();
    b.meta.libraries.push((library.to_string(), Vec::new()));
    b.meta.origin.push(origin.to_string());
    b.meta.derive();
    fd_libid::build::add_program(&mut b, image, program, &sigs, &labels);
    let stats = count(&b);
    Ok((b, stats))
}

/// The truth of a PDB for `libsig match --truth`.
pub fn truth(session: &crate::Session, pdb: &Path) -> Result<fd_libid::truth::Truth, String> {
    let (info, modules) = read_pdb(session.image(), pdb)?;
    let names = fd_libid::build::names_by_address(&info);
    Ok(fd_libid::truth::Truth::new(session.program(), &names, &modules))
}

/// `libsig match`: recognition with `options` on the session's image (whatever the session
/// itself used), its debug information ignored.
pub fn recognize_with(
    session: &crate::Session,
    options: &LibsigOptions,
    messages: &mut Vec<String>,
) -> Option<Recognition> {
    let options = LibsigOptions { off: false, ..options.clone() };
    recognize(session.image(), session.program(), &options, None, session.pool(), messages, true)
}

/// The evidence as the header says it.
pub fn evidence_text(e: Evidence) -> String {
    match e {
        Evidence::Code => "code".to_string(),
        Evidence::Calls(round) => format!("code and calls, round {round}"),
        Evidence::Unchecked => "code; its calls not checked".to_string(),
    }
}
