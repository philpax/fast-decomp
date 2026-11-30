//! Where a run's text goes.
//!
//! Workers hand each function's text to the sink as soon as it is done, in no particular order
//! and from several threads at once; [`Sink::finish`] then gets every function's record in
//! address order. A sink that needs address order in one stream (the single file) spools per
//! worker and merges at the end, so no sink holds all the text in memory.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use fd_core::{Diagnostic, Va};
use fd_discover::FuncId;

use crate::names::{FuncName, FunctionName};
use crate::session::Session;
use crate::stats::State;

/// One function of a run, as sinks see it.
#[derive(Clone, Copy, Debug)]
pub struct Entry<'s> {
    pub id: FuncId,
    pub entry: Va,
    pub size: u64,
    /// The raw name (or `sub_<hex>`).
    pub name: FuncName<'s>,
    /// Every form of the name and its source.
    pub names: FunctionName<'s>,
    pub state: State,
}

impl Entry<'_> {
    /// The name in file names and lists: the C identifier, else `sub_<hex>`.
    pub fn c_name(&self) -> CName<'_> {
        CName(self)
    }
}

/// See [`Entry::c_name`].
pub struct CName<'a>(&'a Entry<'a>);

impl std::fmt::Display for CName<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0.names.forms {
            Some(forms) => f.write_str(forms.ident),
            None => self.0.name.fmt(f),
        }
    }
}

pub trait Sink: Sync {
    /// Called once before the run with the functions whose text will be delivered, by address,
    /// and the number of workers.
    fn start(&mut self, session: &Session, functions: &[FuncId], workers: usize) -> io::Result<()>;

    /// The text of one function, from worker `worker` (an index below the `workers` of
    /// `start`). Calls come concurrently, in any order.
    fn function(&self, worker: usize, entry: &Entry<'_>, text: &str) -> io::Result<()>;

    /// A second text for a function already delivered (its demand or the class flow changed
    /// it), which replaces the text it had; `old_len` is that text's length. Calls come after
    /// every [`function`](Self::function) call, concurrently; a function may get several, one
    /// after the other: the last one is its text.
    fn replace(&self, worker: usize, entry: &Entry<'_>, text: &str, old_len: u64) -> io::Result<()>;

    /// Called once after the function phase of a run over every function, before
    /// [`finish`](Self::finish), with the program's data index. Returns the bytes written.
    fn data(&mut self, _session: &Session, _index: &fd_data::DataIndex) -> io::Result<u64> {
        Ok(0)
    }

    /// Whether each function's text declares the structures it uses (TYPES.md). A sink that
    /// puts every text into one file says no: [`types`](Self::types) gives it the declarations
    /// once.
    fn inline_declarations(&self) -> bool {
        true
    }

    /// Whether the sink keeps [`types`](Self::types) (a benchmark's sink does not: the
    /// declarations are not even written).
    fn takes_types(&self) -> bool {
        true
    }

    /// The image's structure declarations (the merged ones, `types.h`), once after every
    /// function, after [`data`](Self::data) and before [`finish`](Self::finish); not called
    /// when there are none.
    fn types(&mut self, _session: &Session, _declarations: &str) -> io::Result<()> {
        Ok(())
    }

    /// Header lines known only after every function ran (a method's virtual callers,
    /// CLASSES.md part 2), for a function already delivered: they go at the end of its header
    /// comment. Called after [`replace`](Self::replace), before [`finish`](Self::finish), at most
    /// once per function.
    fn annotate(&mut self, _session: &Session, _entry: &Entry<'_>, _lines: &str) -> io::Result<()> {
        Ok(())
    }

    /// [`annotate`](Self::annotate) for several functions at once (a sink may write them in
    /// parallel on the session's thread pool).
    fn annotate_all(&mut self, session: &Session, items: &[(&Entry<'_>, &str)]) -> io::Result<()> {
        for (entry, lines) in items {
            self.annotate(session, entry, lines)?;
        }
        Ok(())
    }

    /// The index of the groups of functions that share the structure of their first parameter
    /// (`structs.tsv`, TYPES.md section 3b), once, before [`finish`](Self::finish); not called
    /// when there is no group.
    fn structures(&mut self, _session: &Session, _index: &str) -> io::Result<()> {
        Ok(())
    }

    /// Called once after the run, with every delivered function in address order and the
    /// diagnostics of the run (per function, in address order). Returns the bytes written.
    fn finish(
        &mut self,
        session: &Session,
        functions: &[Entry<'_>],
        diagnostics: &[(FuncId, Diagnostic)],
    ) -> io::Result<u64>;
}

/// Discards the text (for benchmarking); counts its bytes.
#[derive(Default)]
pub struct NullSink {
    bytes: AtomicU64,
}

impl Sink for NullSink {
    fn start(&mut self, _: &Session, _: &[FuncId], _: usize) -> io::Result<()> {
        Ok(())
    }

    fn takes_types(&self) -> bool {
        false
    }

    fn function(&self, _: usize, _: &Entry<'_>, text: &str) -> io::Result<()> {
        self.bytes.fetch_add(text.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn replace(&self, _: usize, _: &Entry<'_>, text: &str, old_len: u64) -> io::Result<()> {
        self.bytes.fetch_add(text.len() as u64, Ordering::Relaxed);
        self.bytes.fetch_sub(old_len, Ordering::Relaxed);
        Ok(())
    }

    fn annotate(&mut self, _: &Session, _: &Entry<'_>, lines: &str) -> io::Result<()> {
        self.bytes.fetch_add(lines.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn finish(&mut self, _: &Session, _: &[Entry<'_>], _: &[(FuncId, Diagnostic)]) -> io::Result<u64> {
        Ok(self.bytes.load(Ordering::Relaxed))
    }
}

/// Keeps every text in memory, by function (for tests and small programs).
#[derive(Default)]
pub struct MemorySink {
    texts: Vec<OnceLock<String>>,
    /// Second texts (`Sink::replace`), which win: during the run in `latest`, after it (the
    /// first call with `&mut self`) in `replaced`.
    latest: Vec<Mutex<Option<String>>>,
    replaced: Vec<OnceLock<String>>,
    order: Vec<FuncId>,
    declarations: String,
    /// Texts without their own structure declarations, as a single-file export has them.
    single_file: bool,
}

impl MemorySink {
    /// A sink whose texts are those of a single-file export (the structures are declared once,
    /// in [`declarations`](Self::declarations), not in each text).
    pub fn like_single_file() -> MemorySink {
        MemorySink { single_file: true, ..MemorySink::default() }
    }

    /// The structure declarations of the image (`Sink::types`).
    pub fn declarations(&self) -> &str {
        &self.declarations
    }

    /// The text of function `id`: its replacement, else its first text.
    pub fn text(&self, id: FuncId) -> Option<&str> {
        let i = id.index();
        self.replaced
            .get(i)
            .and_then(OnceLock::get)
            .or_else(|| self.texts.get(i).and_then(OnceLock::get))
            .map(String::as_str)
    }

    /// The texts by address, with the function ids.
    pub fn texts(&self) -> impl Iterator<Item = (FuncId, &str)> {
        self.order.iter().filter_map(|&id| self.text(id).map(|text| (id, text)))
    }

    /// Everything, concatenated in address order.
    pub fn concatenated(&self) -> String {
        self.texts().map(|(_, text)| text).collect()
    }

    /// Moves the second texts of the run where `text` reads them.
    fn settle(&mut self) {
        for (i, latest) in std::mem::take(&mut self.latest).into_iter().enumerate() {
            if let Some(text) = latest.into_inner().unwrap_or_else(|e| e.into_inner()) {
                self.replaced[i] = OnceLock::from(text);
            }
        }
    }
}

impl Sink for MemorySink {
    fn start(&mut self, session: &Session, functions: &[FuncId], _: usize) -> io::Result<()> {
        self.texts = (0..session.program().num_functions()).map(|_| OnceLock::new()).collect();
        self.latest = (0..session.program().num_functions()).map(|_| Mutex::new(None)).collect();
        self.replaced = (0..session.program().num_functions()).map(|_| OnceLock::new()).collect();
        self.order = functions.to_vec();
        Ok(())
    }

    fn function(&self, _: usize, entry: &Entry<'_>, text: &str) -> io::Result<()> {
        let _ = self.texts[entry.id.index()].set(text.to_string());
        Ok(())
    }

    fn replace(&self, _: usize, entry: &Entry<'_>, text: &str, _: u64) -> io::Result<()> {
        *self.latest[entry.id.index()].lock().unwrap_or_else(|e| e.into_inner()) = Some(text.to_string());
        Ok(())
    }

    fn data(&mut self, _: &Session, _: &fd_data::DataIndex) -> io::Result<u64> {
        self.settle();
        Ok(0)
    }

    fn inline_declarations(&self) -> bool {
        !self.single_file
    }

    fn types(&mut self, _: &Session, declarations: &str) -> io::Result<()> {
        self.settle();
        self.declarations = declarations.to_string();
        Ok(())
    }

    fn annotate(&mut self, _: &Session, entry: &Entry<'_>, lines: &str) -> io::Result<()> {
        self.settle();
        if let Some(text) = self.text(entry.id) {
            let new = with_header_lines(text, lines);
            self.replaced[entry.id.index()] = OnceLock::from(new);
        }
        Ok(())
    }

    fn finish(&mut self, _: &Session, _: &[Entry<'_>], _: &[(FuncId, Diagnostic)]) -> io::Result<u64> {
        self.settle();
        let ids = (0..self.texts.len() as u32).map(FuncId::from_u32);
        Ok(ids.filter_map(|id| self.text(id)).map(|t| t.len() as u64).sum())
    }
}

/// The name of the C header every export ships with.
pub const PRELUDE_FILE: &str = "fd_prelude.h";

fn write_prelude(path: &Path, session: &Session) -> io::Result<()> {
    let header = match session.image().arch() {
        fd_image::Arch::X86 => fd_emit::PRELUDE_IA32,
        _ => fd_emit::PRELUDE,
    };
    fs::write(path, header)
}

/// The header of a directory export that declares the image's structures (TYPES.md).
pub const TYPES_FILE: &str = "types.h";
pub const STRUCTS_FILE: &str = "structs.tsv";

/// The header that declares the globals the texts name (DATA.md); a single-file export
/// includes it.
pub const GLOBALS_FILE: &str = "globals.h";

/// Bytes of address space per bucket directory: 64 KiB of code holds at most a few thousand
/// functions, so no directory gets huge even with half a million functions.
const BUCKET_SHIFT: u32 = 16;
/// Longest function name kept in a file name.
const MAX_NAME_IN_FILE: usize = 96;

/// The path of a function's file relative to the export directory:
/// `functions/<address >> 16, hex>/<address hex>_<sanitized name>.c` (the C identifier is the
/// name used).
pub fn function_file(entry: Va, name: impl std::fmt::Display) -> String {
    use std::fmt::Write as _;
    let mut path = String::new();
    let _ = write!(path, "functions/{:x}/{:x}_", entry.0 >> BUCKET_SHIFT, entry.0);
    let start = path.len();
    let _ = write!(path, "{name}");
    let sanitized: String = path[start..]
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') { c } else { '_' })
        .take(MAX_NAME_IN_FILE)
        .collect();
    path.truncate(start);
    path.push_str(&sanitized);
    path.push_str(".c");
    path
}

/// One file per function under bucketed directories, plus `index.tsv`, `diagnostics.tsv` and
/// `fd_prelude.h`.
pub struct DirSink {
    root: PathBuf,
    bytes: AtomicU64,
}

impl DirSink {
    pub fn new(root: impl Into<PathBuf>) -> DirSink {
        DirSink { root: root.into(), bytes: AtomicU64::new(0) }
    }
}

impl Sink for DirSink {
    fn start(&mut self, session: &Session, functions: &[FuncId], _: usize) -> io::Result<()> {
        let mut last = None;
        for &id in functions {
            let bucket = session.program().function(id).entry().0 >> BUCKET_SHIFT;
            if last != Some(bucket) {
                fs::create_dir_all(self.root.join(format!("functions/{bucket:x}")))?;
                last = Some(bucket);
            }
        }
        Ok(())
    }

    fn function(&self, _: usize, entry: &Entry<'_>, text: &str) -> io::Result<()> {
        let path = self.root.join(function_file(entry.entry, entry.c_name()));
        fs::write(&path, text)?;
        self.bytes.fetch_add(text.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn replace(&self, worker: usize, entry: &Entry<'_>, text: &str, old_len: u64) -> io::Result<()> {
        self.function(worker, entry, text)?;
        self.bytes.fetch_sub(old_len, Ordering::Relaxed);
        Ok(())
    }

    fn annotate(&mut self, _: &Session, entry: &Entry<'_>, lines: &str) -> io::Result<()> {
        add_header_lines(&self.root.join(function_file(entry.entry, entry.c_name())), lines)?;
        self.bytes.fetch_add(lines.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn annotate_all(&mut self, session: &Session, items: &[(&Entry<'_>, &str)]) -> io::Result<()> {
        use rayon::prelude::*;
        let root = &self.root;
        session.pool().install(|| {
            items.par_iter().try_for_each(|(entry, lines)| {
                add_header_lines(&root.join(function_file(entry.entry, entry.c_name())), lines)
            })
        })?;
        let bytes: usize = items.iter().map(|(_, lines)| lines.len()).sum();
        self.bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        Ok(())
    }

    fn structures(&mut self, _: &Session, index: &str) -> io::Result<()> {
        fs::write(self.root.join(STRUCTS_FILE), index)?;
        self.bytes.fetch_add(index.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// `strings.tsv`, `globals.tsv`, `xrefs.tsv`, `vtables.tsv` and `globals.h` (CLI.md).
    fn data(&mut self, session: &Session, index: &fd_data::DataIndex) -> io::Result<u64> {
        crate::data::write_files(&self.root, session, index)
    }

    fn types(&mut self, _: &Session, declarations: &str) -> io::Result<()> {
        let mut text = String::from("#pragma once\n#include \"fd_prelude.h\"\n\n");
        text.push_str(declarations);
        fs::write(self.root.join(TYPES_FILE), &text)?;
        self.bytes.fetch_add(text.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn finish(
        &mut self,
        session: &Session,
        functions: &[Entry<'_>],
        diagnostics: &[(FuncId, Diagnostic)],
    ) -> io::Result<u64> {
        let mut index = BufWriter::new(File::create(self.root.join("index.tsv"))?);
        writeln!(
            index,
            "address\tsize\tname\tstate\tfile\tc_name\tdemangled\tshort\tsource\tsource_file\tsource_lines\tother_files"
        )?;
        let mut files = String::new();
        for f in functions {
            let (full, short) = f.names.forms.map_or(("-", "-"), |n| (n.full, n.short));
            crate::strnames::index_columns(session, f.id, &mut files);
            writeln!(
                index,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{files}",
                f.entry,
                f.size,
                tsv(&f.name.to_string()),
                f.state.name(),
                function_file(f.entry, f.c_name()),
                tsv(&f.c_name().to_string()),
                tsv(full),
                tsv(short),
                f.names.source.map_or("-", crate::names::NameSource::name)
            )?;
        }
        index.flush()?;
        write_prelude(&self.root.join(PRELUDE_FILE), session)?;
        let mut diag = BufWriter::new(File::create(self.root.join("diagnostics.tsv"))?);
        write_diagnostics(&mut diag, session, diagnostics)?;
        diag.flush()?;
        Ok(self.bytes.load(Ordering::Relaxed))
    }
}

/// `function`, `address`, `severity`, `code`, `message` rows: discovery's first (function
/// `-`), then the run's per function.
fn write_diagnostics(
    out: &mut impl Write,
    session: &Session,
    diagnostics: &[(FuncId, Diagnostic)],
) -> io::Result<()> {
    writeln!(out, "function\taddress\tseverity\tcode\tmessage")?;
    let row = |out: &mut dyn Write, function: &str, d: &Diagnostic| {
        let va = d.va.map_or_else(|| "-".to_string(), |va| va.to_string());
        writeln!(out, "{function}\t{va}\t{:?}\t{}\t{}", d.severity, d.code.name(), tsv(&d.message))
    };
    for d in session.program().diagnostics() {
        row(out, "-", d)?;
    }
    for (id, d) in diagnostics {
        row(out, &session.program().function(*id).entry().to_string(), d)?;
    }
    Ok(())
}

/// A TSV field: tabs and line breaks become spaces.
fn tsv(text: &str) -> String {
    text.replace(['\t', '\n', '\r'], " ")
}

/// One `.c` file for the whole image, functions in address order, starting with
/// `#include "fd_prelude.h"` (the header is written next to it). Workers append to a spool
/// file each; `finish` copies the texts in address order and removes the spools.
pub struct FileSink {
    path: PathBuf,
    spools: Vec<Mutex<Spool>>,
    /// Per function: (worker, offset in its spool, length).
    places: Vec<OnceLock<(u32, u64, u64)>>,
    /// Where the second texts (`Sink::replace`) are, which win (the last one of a function).
    replaced: Vec<Mutex<Option<(u32, u64, u64)>>>,
    /// The structure declarations, written after the prelude.
    declarations: String,
    /// `globals.h` was written next to the file (`Sink::data`): the file includes it.
    globals: bool,
    /// Header lines to add to functions' texts (`Sink::annotate`).
    annotations: Vec<(FuncId, String)>,
}

struct Spool {
    path: PathBuf,
    file: Option<BufWriter<File>>,
    len: u64,
}

impl FileSink {
    pub fn new(path: impl Into<PathBuf>) -> FileSink {
        FileSink {
            path: path.into(),
            spools: Vec::new(),
            places: Vec::new(),
            replaced: Vec::new(),
            declarations: String::new(),
            globals: false,
            annotations: Vec::new(),
        }
    }

    fn spool_path(&self, worker: usize) -> PathBuf {
        let mut name = self.path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(format!(".spool{worker}"));
        self.path.with_file_name(name)
    }
}

impl Sink for FileSink {
    fn start(&mut self, session: &Session, _: &[FuncId], workers: usize) -> io::Result<()> {
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        self.spools = (0..workers)
            .map(|w| Mutex::new(Spool { path: self.spool_path(w), file: None, len: 0 }))
            .collect();
        self.places = (0..session.program().num_functions()).map(|_| OnceLock::new()).collect();
        self.replaced = (0..session.program().num_functions()).map(|_| Mutex::new(None)).collect();
        Ok(())
    }

    fn function(&self, worker: usize, entry: &Entry<'_>, text: &str) -> io::Result<()> {
        let place = self.spool(worker, text)?;
        let _ = self.places[entry.id.index()].set(place);
        Ok(())
    }

    fn replace(&self, worker: usize, entry: &Entry<'_>, text: &str, _: u64) -> io::Result<()> {
        let place = self.spool(worker, text)?;
        *self.replaced[entry.id.index()].lock().unwrap_or_else(|e| e.into_inner()) = Some(place);
        Ok(())
    }

    fn inline_declarations(&self) -> bool {
        false
    }

    fn annotate(&mut self, _: &Session, entry: &Entry<'_>, lines: &str) -> io::Result<()> {
        self.annotations.push((entry.id, lines.to_string()));
        Ok(())
    }

    fn types(&mut self, _: &Session, declarations: &str) -> io::Result<()> {
        self.declarations = declarations.to_string();
        Ok(())
    }

    /// `globals.h` next to the file (the declarations of the globals the texts name), included
    /// after the prelude.
    fn data(&mut self, session: &Session, index: &fd_data::DataIndex) -> io::Result<u64> {
        let path = self.path.with_file_name(GLOBALS_FILE);
        if self.path.file_name().is_some_and(|name| name == GLOBALS_FILE) {
            return Ok(0);
        }
        self.globals = true;
        crate::data::write_globals_file(&path, session, index)
    }

    fn finish(
        &mut self,
        session: &Session,
        functions: &[Entry<'_>],
        _: &[(FuncId, Diagnostic)],
    ) -> io::Result<u64> {
        let mut readers: Vec<Option<File>> = Vec::with_capacity(self.spools.len());
        for spool in &self.spools {
            let mut spool = spool.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut file) = spool.file.take() {
                file.flush()?;
            }
            readers.push(if spool.len > 0 { Some(File::open(&spool.path)?) } else { None });
        }
        let mut out = BufWriter::with_capacity(1 << 20, File::create(&self.path)?);
        let mut header = format!(
            "/* fast-decomp output: {} functions of a {:?} {:?} image, in address order */\n\
             #include \"{PRELUDE_FILE}\"\n",
            functions.len(),
            session.image().format(),
            session.image().arch()
        );
        if self.globals {
            header.push_str(&format!("#include \"{GLOBALS_FILE}\"\n"));
        }
        header.push('\n');
        if self.path.file_name().is_some_and(|name| name != PRELUDE_FILE) {
            write_prelude(&self.path.with_file_name(PRELUDE_FILE), session)?;
        }
        out.write_all(header.as_bytes())?;
        out.write_all(self.declarations.as_bytes())?;
        let mut written = (header.len() + self.declarations.len()) as u64;
        let mut buffer = Vec::new();
        self.annotations.sort_unstable_by_key(|a| a.0);
        for f in functions {
            let replaced = *self.replaced[f.id.index()].get_mut().unwrap_or_else(|e| e.into_inner());
            let place = replaced.or_else(|| self.places[f.id.index()].get().copied());
            let Some((worker, offset, len)) = place else { continue };
            let Some(reader) = readers.get_mut(worker as usize).and_then(Option::as_mut) else { continue };
            reader.seek(SeekFrom::Start(offset))?;
            buffer.resize(len as usize, 0);
            reader.read_exact(&mut buffer)?;
            match self.annotations.binary_search_by_key(&f.id, |a| a.0) {
                Ok(i) => {
                    let text = with_header_lines(&String::from_utf8_lossy(&buffer), &self.annotations[i].1);
                    out.write_all(text.as_bytes())?;
                    written += text.len() as u64 + 1;
                }
                Err(_) => {
                    out.write_all(&buffer)?;
                    written += len + 1;
                }
            }
            out.write_all(b"\n")?;
        }
        out.flush()?;
        drop(readers);
        for spool in &self.spools {
            let spool = spool.lock().unwrap_or_else(|e| e.into_inner());
            if spool.len > 0 {
                fs::remove_file(&spool.path)?;
            }
        }
        Ok(written)
    }
}

impl FileSink {
    /// Appends `text` to worker `worker`'s spool file; returns where it is.
    fn spool(&self, worker: usize, text: &str) -> io::Result<(u32, u64, u64)> {
        let mut spool = self.spools[worker].lock().unwrap_or_else(|e| e.into_inner());
        let offset = spool.len;
        if spool.file.is_none() {
            spool.file = Some(BufWriter::with_capacity(1 << 20, File::create(&spool.path)?));
        }
        if let Some(file) = spool.file.as_mut() {
            file.write_all(text.as_bytes())?;
        }
        spool.len += text.len() as u64;
        Ok((worker as u32, offset, text.len() as u64))
    }
}

/// Whether the directory `path` holds an earlier export (it has an `index.tsv`). The CLI
/// replaces an earlier export and refuses to write into any other non-empty directory.
pub fn looks_like_export(path: &Path) -> bool {
    path.join("index.tsv").is_file()
}

/// `text` with `lines` inserted at the end of its header comment (before its closing line).
/// `text` with `lines` added at the end of its header comment (before its ` */`).
/// [`with_header_lines`] on a file, in place: the text only grows, so the file is written from
/// the place of the new lines on, without truncating it (half the cost of writing it anew,
/// which is what annotating tens of thousands of files is made of).
fn add_header_lines(path: &Path, lines: &str) -> io::Result<()> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    let Some(at) = text.find("\n */\n") else { return Ok(()) };
    let mut tail = String::with_capacity(lines.len() + text.len() - at);
    tail.push_str(lines);
    tail.push_str(&text[at + 1..]);
    file.seek(SeekFrom::Start(at as u64 + 1))?;
    file.write_all(tail.as_bytes())
}

pub fn with_header_lines(text: &str, lines: &str) -> String {
    match text.find("\n */\n") {
        Some(at) => {
            let mut out = String::with_capacity(text.len() + lines.len());
            out.push_str(&text[..at + 1]);
            out.push_str(lines);
            out.push_str(&text[at + 1..]);
            out
        }
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_are_bucketed_and_sanitized() {
        assert_eq!(
            function_file(Va(0x140012340), FuncName::Sub(Va(0x140012340))),
            "functions/14001/140012340_sub_140012340.c"
        );
        assert_eq!(
            function_file(Va(0x401000), FuncName::Symbol("operator new(unsigned long)")),
            "functions/40/401000_operator_new_unsigned_long_.c"
        );
        let long = "x".repeat(300);
        let path = function_file(Va(0x10), FuncName::Symbol(&long));
        assert_eq!(path.len(), "functions/0/10_".len() + MAX_NAME_IN_FILE + 2);
        assert_eq!(function_file(Va(0x10), FuncName::Symbol("../../etc")), "functions/0/10_.._.._etc.c");
    }
}
