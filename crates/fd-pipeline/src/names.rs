//! One name resolver for the whole program: functions, imports, data symbols, string literals;
//! and the session's name table (`docs/internals/NAMES.md`): every name demangled once, its short form and
//! the C identifier the text spells it as.
//!
//! The table is built on first use, in parallel; afterwards every answer is a binary search or
//! an index, and allocates nothing.

use rustc_hash::{FxHashMap, FxHashSet};
use std::fmt;

use fd_core::Va;
use fd_discover::{FuncId, Program};
use fd_image::{Format, Image, Import, SectionKind, SymbolKind};
use fd_names::debug::{DebugFunction, DebugInfo, DebugSource};
use fd_names::{Demangler, Kind, Scheme};

use fd_x86::Mode;

use crate::cnames::{is_reserved, unreserved, usable};

/// Shortest string literal the resolver reports, in bytes (without the terminating NUL).
pub const MIN_STRING_LEN: usize = 4;
/// Longest string literal the resolver looks for; a longer run is not reported.
pub const MAX_STRING_LEN: usize = 4096;

/// Resolves addresses to names. Cheap to copy.
#[derive(Clone, Copy)]
pub struct Names<'s> {
    image: &'s Image,
    program: &'s Program,
    table: &'s NameTable,
}

/// The display name of a function, without allocation: what the image (or its debug
/// information) calls it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FuncName<'s> {
    /// The raw (mangled) name: of a symbol or an export at the entry, else of the debug
    /// information.
    Symbol(&'s str),
    /// An import stub or thunk: the name of the import it forwards to.
    Import(ImportName<'s>),
    /// The project's name (`docs/reference/PROJECT.md`), as written (`Player::take_damage`).
    User(&'s str),
    /// No name in the image: the one its strings or the class model give it
    /// (`Control::get_minimum_size`, `Window::vf12`).
    Derived(&'s str),
    /// No name: `sub_<hex address>`.
    Sub(Va),
}

/// The name of an import: its symbol name, or `ordinal_<n>` for a PE import by ordinal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ImportName<'s> {
    pub name: &'s str,
    pub ordinal: Option<u32>,
    pub library: &'s str,
}

impl fmt::Display for FuncName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FuncName::Symbol(name) | FuncName::Derived(name) | FuncName::User(name) => f.write_str(name),
            FuncName::Import(import) => import.fmt(f),
            FuncName::Sub(va) => write!(f, "sub_{:x}", va.0),
        }
    }
}

impl fmt::Display for ImportName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.name, self.ordinal) {
            ("", Some(ordinal)) => write!(f, "ordinal_{ordinal}"),
            ("", None) => f.write_str("import_unnamed"),
            (name, _) => f.write_str(name),
        }
    }
}

impl<'s> ImportName<'s> {
    pub(crate) fn of(import: Import<'s>) -> Self {
        ImportName { name: import.name, ordinal: import.ordinal, library: import.library }
    }
}

/// Where a function's name comes from (its trust: the image's own tables first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameSource {
    /// The project (`docs/reference/PROJECT.md`): what the user asserts, trusted above everything.
    User,
    /// The symbol table (ELF `.symtab`/`.dynsym`, COFF).
    Symbol,
    /// The export table.
    Export,
    /// An import stub or thunk, named after the import.
    Import,
    Pdb,
    Dwarf,
    /// Library recognition: the function's code is that of a library function a signature file
    /// names (`docs/internals/LIBID.md`): `likely`. Trusted below debug information, above the
    /// program's strings.
    Library,
    /// The function's own reporter calls (`docs/internals/NAMES.md`, "Names from strings"): `likely`.
    /// Trusted below the image's tables and debug information, above the class model's slot
    /// names (a string-derived method name is combined with the slot's class).
    String,
    /// A registration table binds the function to this name (`{"print", luaB_print}`, `docs/
    /// NAMES.md`, "Registration tables"): `likely`, trusted below the reporter calls' names.
    Table,
    /// The class model: a function only vtables know (`docs/internals/CLASSES.md`, "Names"). Trusted
    /// below every other source, above `sub_<hex>`.
    Vtable,
}

impl NameSource {
    pub fn name(self) -> &'static str {
        match self {
            NameSource::User => "user",
            NameSource::Symbol => "symbol",
            NameSource::Export => "export",
            NameSource::Import => "import",
            NameSource::Pdb => "pdb",
            NameSource::Dwarf => "dwarf",
            NameSource::Library => "library",
            NameSource::String => "string",
            NameSource::Table => "table",
            NameSource::Vtable => "vtable",
        }
    }
}

/// Every form of one name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NameForms<'s> {
    /// As the image or the debug information writes it.
    pub raw: &'s str,
    /// Demangled (`Rect::area() const`); the raw name when it is not mangled.
    pub full: &'s str,
    /// Without parameters and return type, long template arguments as `<…>` (`Rect::area`).
    pub short: &'s str,
    /// The C identifier the text uses (`Rect__area`), unique in the image.
    pub ident: &'s str,
    pub scheme: Scheme,
    pub kind: Kind,
}

/// A function's name in every form, and where it comes from; `forms` is `None` for a function
/// without a name (`sub_<hex>`) and an import by ordinal only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FunctionName<'s> {
    pub forms: Option<NameForms<'s>>,
    pub source: Option<NameSource>,
}

/// A range of [`NameTable::text`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Span {
    start: u32,
    len: u32,
}

#[derive(Clone, Copy, Debug)]
struct Record {
    raw: Span,
    full: Span,
    short: Span,
    ident: Span,
    scheme: Scheme,
    kind: Kind,
}

const NONE: u32 = u32::MAX;

/// The names of the image, demangled, with their identifiers.
#[derive(Clone, Debug, Default)]
pub(crate) struct NameTable {
    text: String,
    ia32: bool,
    /// Every distinct raw name, in the order they were collected.
    records: Vec<Record>,
    /// Raw name hash → its record; `collisions` has the other records of a hash.
    lookup: FxHashMap<u64, u32>,
    collisions: Vec<(u64, u32)>,
    /// Per function: its record (`NONE`: no name) and source.
    functions: Vec<(u32, Option<NameSource>)>,
    /// The identifiers of functions and data objects that share their raw name with another
    /// one at a lower address (`foo_2`): by address.
    by_address: Vec<(u64, Span)>,
    /// Data names from the debug information, by address: their records.
    debug_data: Vec<(u64, u32)>,
    /// The hashes of every identifier given (what a new one must not be).
    taken: FxHashSet<u64>,
    /// The project's names of globals: (address, record), sorted.
    user_data: Vec<(u64, u32)>,
    /// What the project's names replaced: (function index, its earlier record and source),
    /// sorted.
    replaced: Vec<(u32, u32, Option<NameSource>)>,
    /// The project's names that could not be used as written: (line of the record, message).
    pub(crate) user_issues: Vec<(u32, String)>,
}

/// The parameter list of a function as an identifier suffix: `(int, char const*)` →
/// `int_char_const_ptr`, `()` → `void`, `() const` → `void_const`; past
/// [`fd_names::MAX_SPELLED`] characters, or for anything else, `h` and the hash of the raw name.
fn disambiguator(params: &str, raw: &str, out: &mut String) {
    let start = out.len();
    if let Some(inner) = params.strip_prefix('(') {
        let close = inner.rfind(')').unwrap_or(inner.len());
        let (list, quals) = (&inner[..close], inner.get(close + 1..).unwrap_or(""));
        if list.trim().is_empty() || list.trim() == "void" {
            out.push_str("void");
        } else {
            fd_names::sanitize(list, out);
        }
        if !quals.trim().is_empty() {
            out.push('_');
            fd_names::sanitize(quals, out);
        }
        if out.len() - start <= 2 * fd_names::MAX_SPELLED {
            return;
        }
        out.truncate(start);
    }
    // A Rust legacy hash (`h0123456789abcdef`): its first 8 digits.
    if let Some(hash) = params.strip_prefix('h')
        && hash.len() == 16
    {
        out.push('h');
        out.push_str(&hash[..8]);
        return;
    }
    use std::fmt::Write as _;
    let _ = write!(out, "h{:08x}", fd_names::fnv1a(raw.as_bytes()));
}

/// One demangled name before identifiers are assigned.
struct Pending {
    record: Record,
    /// Its parameter text, in the chunk's parameter text.
    params: Span,
}

/// The parameter texts of the records (what tells overloads apart), kept only while
/// identifiers are assigned.
#[derive(Default)]
struct Params {
    text: String,
    spans: Vec<Span>,
}

impl Params {
    fn get(&self, i: usize) -> &str {
        let Some(s) = self.spans.get(i) else { return "" };
        self.text.get(s.start as usize..(s.start + s.len) as usize).unwrap_or("")
    }
}

impl NameTable {
    fn mode(&self) -> Mode {
        if self.ia32 { Mode::Ia32 } else { Mode::Long }
    }

    fn str(&self, span: Span) -> &str {
        self.text.get(span.start as usize..(span.start + span.len) as usize).unwrap_or("")
    }

    fn forms(&self, index: u32) -> Option<NameForms<'_>> {
        let r = self.records.get(index as usize)?;
        Some(NameForms {
            raw: self.str(r.raw),
            full: self.str(r.full),
            short: self.str(r.short),
            ident: self.str(r.ident),
            scheme: r.scheme,
            kind: r.kind,
        })
    }

    fn find(&self, raw: &str) -> Option<u32> {
        let hash = hash_str(raw);
        let &first = self.lookup.get(&hash)?;
        if self.records.get(first as usize).is_some_and(|r| self.str(r.raw) == raw) {
            return Some(first);
        }
        // Another name with the same 64-bit hash.
        self.collisions
            .iter()
            .filter(|&&(h, _)| h == hash)
            .map(|&(_, i)| i)
            .find(|&i| self.records.get(i as usize).is_some_and(|r| self.str(r.raw) == raw))
    }

    fn override_at(&self, va: u64) -> Option<&str> {
        let i = self.by_address.binary_search_by_key(&va, |e| e.0).ok()?;
        self.by_address.get(i).map(|&(_, span)| self.str(span))
    }

    /// Builds the table of every name the resolver can return: function names (symbols,
    /// exports, the import a thunk forwards to, debug names, library recognition's), import names, data symbols and
    /// debug data names. Demangling runs on `pool`.
    pub(crate) fn build(
        image: &Image,
        program: &Program,
        debug: Option<&DebugInfo>,
        library: Option<&crate::libsig::Recognition>,
        pool: &rayon::ThreadPool,
    ) -> NameTable {
        let format = image.format();
        // Each function's raw name and its source (in parallel: a binary search each). ELF and
        // Mach-O exports are symbols; a PE export is an export unless a COFF symbol names it.
        let function_names: Vec<(Option<&str>, Option<NameSource>)> = {
            use rayon::prelude::*;
            pool.install(|| {
                (0..program.num_functions())
                    .into_par_iter()
                    .map(|i| {
                        let f = program.function(FuncId::from_u32(i as u32));
                        let entry = f.entry().0;
                        if let Some(name) = f.name() {
                            let symbol =
                                format != Format::Pe || image.symbols_at(entry).any(|s| s.name == name);
                            (Some(name), Some(if symbol { NameSource::Symbol } else { NameSource::Export }))
                        } else if let Some(import) = f.thunk_import().and_then(|i| image.import_by_index(i)) {
                            ((!import.name.is_empty()).then_some(import.name), Some(NameSource::Import))
                        } else if let Some(d) = debug.and_then(|d| d.function_at(entry)) {
                            (Some(d.name.as_str()), Some(debug_source(debug)))
                        } else if let Some(n) = library.and_then(|r| r.name(f.id())) {
                            (Some(n.name), Some(NameSource::Library))
                        } else {
                            (None, None)
                        }
                    })
                    .collect()
            })
        };
        let symbols: Vec<(&str, u64)> =
            image.symbols().filter(|s| s.kind != SymbolKind::Function).map(|s| (s.name, s.va)).collect();
        // Distinct names.
        let mut seen: FxHashSet<&str> =
            FxHashSet::with_capacity_and_hasher(program.num_functions() + symbols.len(), Default::default());
        let all = function_names
            .iter()
            .filter_map(|(n, _)| *n)
            .chain(image.imports().map(|i| i.name))
            .chain(symbols.iter().map(|s| s.0))
            .chain(debug.into_iter().flat_map(|d| d.data.iter().map(|d| d.name.as_str())));
        // Collection order (functions by address, imports, symbols, debug data): identifiers do
        // not depend on it.
        let raw: Vec<&str> = all.filter(|n| !n.is_empty() && seen.insert(n)).collect();
        drop(seen);
        let (mut table, params) = NameTable::demangle_all(&raw, format, pool);
        table.ia32 = image.arch() == fd_image::Arch::X86;
        let mut taken = table.assign_identifiers(&params, format, pool);
        // Raw name → record, by hash (queries use it too).
        table.index(&raw);
        table.functions = function_names
            .iter()
            .map(|&(name, source)| (name.and_then(|n| table.find(n)).unwrap_or(NONE), source))
            .collect();
        if let Some(debug) = debug {
            table.debug_data = debug.data.iter().filter_map(|d| Some((d.va, table.find(&d.name)?))).collect();
        }
        // Everything with an address and a name, for the names several addresses share.
        let mut items: Vec<(u32, u64)> = {
            use rayon::prelude::*;
            let table = &table;
            let functions = &table.functions;
            pool.install(|| {
                let from_functions = (0..functions.len()).into_par_iter().filter_map(|i| {
                    let (record, source) = functions[i];
                    let entry = program.function(FuncId::from_u32(i as u32)).entry().0;
                    (record != NONE && source != Some(NameSource::Import)).then_some((record, entry))
                });
                let from_symbols = symbols.par_iter().filter_map(|&(name, va)| Some((table.find(name)?, va)));
                from_functions.chain(from_symbols).collect()
            })
        };
        items.extend(table.debug_data.iter().map(|&(va, record)| (record, va)));
        table.number_duplicates(&mut items, &mut taken, pool);
        table.taken = taken;
        table
    }

    /// Gives the functions without a name the names the class model derives for them
    /// (`docs/internals/CLASSES.md`, "Names"): `Window::vf12` / `Window__vf12`, `Label::~Label` /
    /// `Label__dtor`, `Label::~Label (deleting)` / `Label__deleting_dtor`, `Label::Label` /
    /// `Label__ctor` (`_2`, `_3` for the further candidates of a class, by address), a thunk
    /// `<target>_thunk`. An identifier already taken gets `_2`, `_3`, … (in address order).
    pub(crate) fn add_derived(&mut self, program: &Program, classes: &fd_classes::ClassIndex) {
        let mut display = String::new();
        let mut ident = String::new();
        // Thunks last: their name is their target's.
        for thunks in [false, true] {
            for &(entry, name) in classes.derived_names() {
                if matches!(name, fd_classes::DerivedName::Thunk { .. }) != thunks {
                    continue;
                }
                let Some(id) = program.function_at(Va(entry)) else { continue };
                if self.functions.get(id.index()).is_none_or(|f| f.0 != NONE || f.1.is_some()) {
                    continue;
                }
                display.clear();
                ident.clear();
                let kind = match crate::classes::spell(classes, name, &mut display, &mut ident, |target| {
                    let t = program.function_at(Va(target))?;
                    let (record, _) = *self.functions.get(t.index())?;
                    self.forms(record).map(|f| f.ident.to_string())
                }) {
                    Some(kind) => kind,
                    None => continue,
                };
                let mut candidate = unreserved(std::mem::take(&mut ident), self.mode());
                if !self.taken.insert(hash_str(&candidate)) {
                    let mut k = 2;
                    loop {
                        let next = unreserved(format!("{candidate}_{k}"), self.mode());
                        if self.taken.insert(hash_str(&next)) {
                            candidate = next;
                            break;
                        }
                        k += 1;
                    }
                }
                let raw = self.push_text(&display);
                let ident_span = self.push_text(&candidate);
                let record = self.records.len() as u32;
                self.records.push(Record {
                    raw,
                    full: raw,
                    short: raw,
                    ident: ident_span,
                    scheme: Scheme::Plain,
                    kind,
                });
                self.functions[id.index()] = (record, Some(NameSource::Vtable));
            }
        }
    }

    /// Gives the functions that have no name of their own the names their reporter calls give
    /// them (`docs/internals/NAMES.md`, "Names from strings"), replacing the class model's slot name
    /// (`Control::vf91` becomes `Control::get_minimum_size`); an identifier already taken gets
    /// `_2`, `_3`, … (in address order). Returns how many had no name before and how many had
    /// the class model's.
    pub(crate) fn add_strings(
        &mut self,
        program: &Program,
        strings: &fd_names::strnames::StringNames,
        classes: &fd_classes::ClassIndex,
    ) -> (u32, u32) {
        let mut ident = String::new();
        let mut tmp = String::new();
        let (mut from_sub, mut from_vtable) = (0, 0);
        let class_names = crate::strnames::class_names(classes);
        for f in &strings.functions {
            if f.chosen.is_none() {
                continue;
            }
            let Some(&(record, source)) = self.functions.get(f.function.index()) else { continue };
            let derived = match source {
                None if record == NONE => None,
                Some(NameSource::Vtable) => classes.derived_name(program.function(f.function).entry().0),
                _ => continue,
            };
            let Some(display) = crate::strnames::spell(strings, classes, &class_names, f.function, derived)
            else {
                continue;
            };
            fd_names::from_qualified(&display, &mut ident, &mut tmp);
            let mut candidate = unreserved(std::mem::take(&mut ident), self.mode());
            if !self.taken.insert(hash_str(&candidate)) {
                let mut k = 2;
                loop {
                    let next = unreserved(format!("{candidate}_{k}"), self.mode());
                    if self.taken.insert(hash_str(&next)) {
                        candidate = next;
                        break;
                    }
                    k += 1;
                }
            }
            let raw = self.push_text(&display);
            let ident_span = self.push_text(&candidate);
            let record_index = self.records.len() as u32;
            self.records.push(Record {
                raw,
                full: raw,
                short: raw,
                ident: ident_span,
                scheme: Scheme::Plain,
                kind: Kind::FUNCTION,
            });
            self.functions[f.function.index()] = (record_index, Some(NameSource::String));
            if source.is_none() {
                from_sub += 1;
            } else {
                from_vtable += 1;
            }
        }
        (from_sub, from_vtable)
    }

    /// Gives the functions that still have no name the one a registration table binds them to
    /// (`print` for `{"print", luaB_print}`), when it binds them to one name and no other
    /// function to it; an identifier already taken gets `_2`, `_3`, … (in address order).
    /// Returns how many it named.
    pub(crate) fn add_tables(&mut self, program: &Program, strings: &fd_names::strnames::StringNames) -> u32 {
        let mut named = 0;
        let mut entry = None;
        for r in &strings.registrations {
            if entry == Some(r.function) {
                continue;
            }
            entry = Some(r.function);
            let Some(id) = program.function_at(Va(r.function)) else { continue };
            if self.functions.get(id.index()).is_none_or(|f| f.0 != NONE || f.1.is_some()) {
                continue;
            }
            let Some(name) = strings.registered_name(r.function) else { continue };
            let mut ident = String::new();
            fd_names::sanitize(name, &mut ident);
            if ident.is_empty() || ident.starts_with(|c: char| c.is_ascii_digit()) {
                ident.insert(0, '_');
            }
            let mut candidate = unreserved(ident, self.mode());
            if !usable(&candidate, self.mode()) || !self.taken.insert(hash_str(&candidate)) {
                let mut k = 2;
                loop {
                    let next = unreserved(format!("{candidate}_{k}"), self.mode());
                    if self.taken.insert(hash_str(&next)) {
                        candidate = next;
                        break;
                    }
                    k += 1;
                }
            }
            let raw = self.push_text(name);
            let ident_span = self.push_text(&candidate);
            let record = self.records.len() as u32;
            self.records.push(Record {
                raw,
                full: raw,
                short: raw,
                ident: ident_span,
                scheme: Scheme::Plain,
                kind: Kind::FUNCTION,
            });
            self.functions[id.index()] = (record, Some(NameSource::Table));
            named += 1;
        }
        named
    }

    /// Gives the functions and globals the project names their names (`docs/reference/PROJECT.md`): the
    /// most trusted source. A name's identifier is its C++-qualified form spelled as C
    /// (`Player::take_damage` → `Player__take_damage`); one that is reserved or that another
    /// name of the image has gets `_2`, `_3`, … (in address order) and is reported (`annotate`
    /// refuses such names before they are written).
    pub(crate) fn add_user(
        &mut self,
        program: &Program,
        bound: &crate::project::Bound,
        pool: &rayon::ThreadPool,
    ) {
        let line_of = |subject: fd_project::Subject| {
            bound.project.get(&subject, fd_project::Prop::Name).map_or(0, |a| a.line)
        };
        // The identifiers the project's names replace are free again (a swap of two names
        // must work).
        let mut functions: Vec<(FuncId, &str)> = Vec::new();
        for (id, f) in bound.funcs() {
            let Some(name) = f.name.as_deref() else { continue };
            if let Some(&(record, _)) = self.functions.get(id.index())
                && record != NONE
            {
                let entry = program.function(id).entry().0;
                let old = self
                    .override_at(entry)
                    .map(str::to_string)
                    .or_else(|| self.forms(record).map(|f| f.ident.to_string()));
                if let Some(old) = old {
                    self.taken.remove(&hash_str(&old));
                }
            }
            functions.push((id, name));
        }
        let mut globals: Vec<(u64, &str)> = Vec::new();
        for (va, g) in bound.globals() {
            let Some(name) = g.name.as_deref() else { continue };
            if let Some(old) = self.override_at(va).map(str::to_string).or_else(|| {
                let at = self.debug_data.binary_search_by_key(&va, |e| e.0).ok();
                at.and_then(|i| self.forms(self.debug_data[i].1)).map(|f| f.ident.to_string())
            }) {
                self.taken.remove(&hash_str(&old));
            }
            globals.push((va, name));
        }
        // The identifiers as spelled (in parallel: the names' spelling is most of the cost).
        let spelled: Vec<String> = {
            use rayon::prelude::*;
            let displays: Vec<&str> =
                functions.iter().map(|f| f.1).chain(globals.iter().map(|g| g.1)).collect();
            pool.install(|| {
                displays
                    .par_iter()
                    .map_init(
                        || (String::new(), String::new()),
                        |(ident, tmp), display| {
                            ident.clear();
                            fd_names::from_qualified(display, ident, tmp);
                            ident.clone()
                        },
                    )
                    .collect()
            })
        };
        let mut next = spelled.into_iter();
        let mut spell = |this: &mut NameTable, _display: &str, line: u32| -> Span {
            let wanted = next.next().unwrap_or_default();
            let mut candidate = unreserved(wanted.clone(), this.mode());
            if candidate != wanted {
                this.user_issues.push((
                    line,
                    format!("`{wanted}` is a name the decompiled text uses itself: printed as `{candidate}`"),
                ));
            }
            if !this.taken.insert(hash_str(&candidate)) {
                let base = candidate.clone();
                let mut k = 2;
                loop {
                    let next = unreserved(format!("{base}_{k}"), this.mode());
                    if this.taken.insert(hash_str(&next)) {
                        candidate = next;
                        break;
                    }
                    k += 1;
                }
                this.user_issues.push((line, format!("`{base}` is already the identifier of another name of the image: printed as `{candidate}`")));
            }
            this.push_text(&candidate)
        };
        for (id, display) in functions {
            let line = line_of(fd_project::Subject::Func(program.function(id).entry().0));
            let ident_span = spell(self, display, line);
            let raw = self.push_text(display);
            let record = self.records.len() as u32;
            self.records.push(Record {
                raw,
                full: raw,
                short: raw,
                ident: ident_span,
                scheme: Scheme::Plain,
                kind: Kind::FUNCTION,
            });
            if let Some(slot) = self.functions.get_mut(id.index()) {
                self.replaced.push((id.index() as u32, slot.0, slot.1));
                *slot = (record, Some(NameSource::User));
            }
        }
        for (va, display) in globals {
            let line = line_of(fd_project::Subject::Global(va));
            let ident_span = spell(self, display, line);
            let raw = self.push_text(display);
            let record = self.records.len() as u32;
            self.records.push(Record {
                raw,
                full: raw,
                short: raw,
                ident: ident_span,
                scheme: Scheme::Plain,
                kind: Kind::empty(),
            });
            self.user_data.push((va, record));
        }
        self.user_data.sort_unstable_by_key(|e| e.0);
        self.replaced.sort_unstable_by_key(|e| e.0);
    }

    /// Whether `ident` is the identifier of some name of the image (functions, imports, data,
    /// the project's names): what a new name must not be.
    pub(crate) fn is_taken(&self, ident: &str) -> bool {
        self.taken.contains(&hash_str(ident))
    }

    /// Demangles every name, in chunks on the pool; the records keep the input's order. Also
    /// gives each record's parameter text (in the table's text).
    fn demangle_all(raw: &[&str], format: Format, pool: &rayon::ThreadPool) -> (NameTable, Params) {
        use rayon::prelude::*;
        const CHUNK: usize = 2048;
        let chunks: Vec<(String, String, Vec<Pending>)> = pool.install(|| {
            raw.par_chunks(CHUNK)
                .map_init(Demangler::new, |d, names| {
                    let mut text = String::new();
                    let mut params_text = String::new();
                    let mut out = Vec::with_capacity(names.len());
                    let push = |text: &mut String, s: &str| {
                        let span = Span { start: text.len() as u32, len: s.len() as u32 };
                        text.push_str(s);
                        span
                    };
                    for &name in names {
                        let n = d.demangle(name, format);
                        let raw = push(&mut text, name);
                        // Equal forms share their bytes.
                        let full = if n.full == name { raw } else { push(&mut text, n.full) };
                        let short = if n.short == n.full { full } else { push(&mut text, n.short) };
                        let ident = if n.ident == name { raw } else { push(&mut text, n.ident) };
                        let params = push(&mut params_text, n.params);
                        out.push(Pending {
                            record: Record { raw, full, short, ident, scheme: n.scheme, kind: n.kind },
                            params,
                        });
                    }
                    (text, params_text, out)
                })
                .collect()
        });
        let mut table = NameTable::default();
        table.text.reserve(chunks.iter().map(|c| c.0.len()).sum());
        table.records.reserve(raw.len());
        let mut params = Params { text: String::new(), spans: Vec::with_capacity(raw.len()) };
        for (text, params_text, pending) in chunks {
            let base = table.text.len() as u32;
            let params_base = params.text.len() as u32;
            let shift = |s: Span| Span { start: s.start + base, len: s.len };
            for p in pending {
                let r = p.record;
                table.records.push(Record {
                    raw: shift(r.raw),
                    full: shift(r.full),
                    short: shift(r.short),
                    ident: shift(r.ident),
                    ..r
                });
                params.spans.push(Span { start: p.params.start + params_base, len: p.params.len });
            }
            table.text.push_str(&text);
            params.text.push_str(&params_text);
        }
        (table, params)
    }

    /// Gives every record its C identifier (`docs/internals/NAMES.md`, "Identifiers").
    ///
    /// 1. A plain name that is a usable identifier is its own (`main`, `memcpy`).
    /// 2. Any other name gets the identifier its demangler spelled (`Rect__area`), made
    ///    unreserved (`v1_`, `x_local_x_`).
    /// 3. When several names (other than ELF versions of one name) give the same identifier,
    ///    each one not of rule 1 gets `_` and its disambiguator: its parameter list spelled
    ///    (`Rect__area_int`, `Rect__area_void_const`), else a hash of the raw name.
    /// 4. What still collides gets `_2`, `_3`, … in the order of (rule 1 first, canonical name).
    ///
    /// Each step depends only on the names that give the same identifier, never on addresses or
    /// on unrelated names. The common case (a unique candidate) costs one hash insertion.
    fn assign_identifiers(
        &mut self,
        params: &Params,
        format: Format,
        pool: &rayon::ThreadPool,
    ) -> FxHashSet<u64> {
        use rayon::prelude::*;
        // Per record, in parallel: its canonical name (a part of the raw one), rule 1, and the
        // candidate of rules 1 and 2 (a new name when it had to be made unreserved).
        let this = &*self;
        let per_record: Vec<(Span, bool, Span, Option<String>)> = pool.install(|| {
            this.records
                .par_iter()
                .map(|r| {
                    let raw = this.str(r.raw);
                    let c = fd_names::canonical(raw, format);
                    let offset = c.as_ptr() as usize - raw.as_ptr() as usize;
                    let canon = Span { start: r.raw.start + offset as u32, len: c.len() as u32 };
                    let fixed = r.scheme == Scheme::Plain && usable(c, this.mode());
                    let span = if fixed { canon } else { r.ident };
                    let text = this.str(span);
                    let renamed = (!fixed && is_reserved(text, this.mode()))
                        .then(|| unreserved(text.to_string(), this.mode()));
                    (canon, fixed, span, renamed)
                })
                .collect()
        });
        let mut canon: Vec<Span> = Vec::with_capacity(per_record.len());
        let mut fixed: Vec<bool> = Vec::with_capacity(per_record.len());
        let mut chosen: Vec<Span> = Vec::with_capacity(per_record.len());
        for (c, f, span, renamed) in per_record {
            canon.push(c);
            fixed.push(f);
            chosen.push(match renamed {
                Some(name) => self.push_text(&name),
                None => span,
            });
        }
        // Rule 3, for the candidates several records share.
        let mut renamed: Vec<(usize, String)> = Vec::new();
        for group in self.groups(&chosen) {
            let mut members = group;
            members.sort_unstable_by(|&a, &b| self.str(canon[a]).cmp(self.str(canon[b])).then(a.cmp(&b)));
            let entities =
                1 + members.windows(2).filter(|w| self.str(canon[w[0]]) != self.str(canon[w[1]])).count();
            if entities < 2 {
                continue;
            }
            for &m in &members {
                if fixed[m] {
                    continue;
                }
                let mut name = self.str(chosen[m]).to_string();
                name.push('_');
                disambiguator(params.get(m), self.str(canon[m]), &mut name);
                renamed.push((m, unreserved(name, self.mode())));
            }
        }
        for (m, name) in renamed {
            chosen[m] = self.push_text(&name);
        }
        // Rule 4, for the identifiers several entities still share. A fresh name is one whose
        // hash no identifier has (a hash collision only skips a number).
        let mut renamed: Vec<(usize, String)> = Vec::new();
        let this = &*self;
        let mut taken: FxHashSet<u64> =
            pool.install(|| chosen.par_iter().map(|&s| hash_str(this.str(s))).collect());
        let groups = self.groups(&chosen);
        if !groups.is_empty() {
            for group in groups {
                let mut members = group;
                members.sort_unstable_by(|&a, &b| {
                    (!fixed[a], self.str(canon[a]), a).cmp(&(!fixed[b], self.str(canon[b]), b))
                });
                let name = self.str(chosen[members[0]]);
                let mut suffix = 2;
                let mut previous = self.str(canon[members[0]]);
                let mut current: Option<String> = None;
                for &m in &members[1..] {
                    let c = self.str(canon[m]);
                    if c != previous {
                        previous = c;
                        let fresh = loop {
                            let candidate = unreserved(format!("{name}_{suffix}"), self.mode());
                            suffix += 1;
                            if taken.insert(hash_str(&candidate)) {
                                break candidate;
                            }
                        };
                        current = Some(fresh);
                    }
                    if let Some(fresh) = &current {
                        renamed.push((m, fresh.clone()));
                    }
                }
            }
        }
        for (m, name) in renamed {
            chosen[m] = self.push_text(&name);
        }
        for (r, span) in self.records.iter_mut().zip(chosen) {
            r.ident = span;
        }
        taken
    }

    /// The records that share an identifier with another one, by identifier (each group in
    /// record order).
    fn groups(&self, chosen: &[Span]) -> Vec<Vec<usize>> {
        let mut first: FxHashMap<&str, usize> =
            FxHashMap::with_capacity_and_hasher(chosen.len(), Default::default());
        let mut groups: FxHashMap<usize, Vec<usize>> = FxHashMap::default();
        for (i, &span) in chosen.iter().enumerate() {
            match first.entry(self.str(span)) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(i);
                }
                std::collections::hash_map::Entry::Occupied(e) => {
                    groups.entry(*e.get()).or_insert_with(|| vec![*e.get()]).push(i);
                }
            }
        }
        // Each group is resolved on its own, so their order does not matter; sorted anyway.
        let mut out: Vec<Vec<usize>> = groups.into_values().collect();
        out.sort_unstable_by_key(|g| g[0]);
        out
    }

    /// The query index of the records of `raw` (in record order).
    fn index(&mut self, raw: &[&str]) {
        self.lookup = FxHashMap::with_capacity_and_hasher(raw.len(), Default::default());
        for (i, &n) in raw.iter().enumerate() {
            let hash = hash_str(n);
            match self.lookup.entry(hash) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    e.insert(i as u32);
                }
                std::collections::hash_map::Entry::Occupied(_) => self.collisions.push((hash, i as u32)),
            }
        }
    }

    fn push_text(&mut self, text: &str) -> Span {
        let span = Span { start: self.text.len() as u32, len: text.len() as u32 };
        self.text.push_str(text);
        span
    }

    /// Functions and data objects at different addresses with the same raw name (static
    /// functions of two files): the one at the lowest address keeps the identifier, the others
    /// get `_2`, `_3`, … by address. Import thunks are the import and keep its identifier.
    fn number_duplicates(
        &mut self,
        items: &mut Vec<(u32, u64)>,
        taken: &mut FxHashSet<u64>,
        pool: &rayon::ThreadPool,
    ) {
        {
            use rayon::prelude::*;
            pool.install(|| items.par_sort_unstable());
        }
        items.dedup();
        let duplicated = items.windows(2).any(|w| w[0].0 == w[1].0);
        if !duplicated {
            return;
        }
        let mut by_address: Vec<(u64, String)> = Vec::new();
        let mut i = 0;
        while i < items.len() {
            let record = items[i].0;
            let mut j = i + 1;
            let mut suffix = 2;
            while j < items.len() && items[j].0 == record {
                let ident = self.forms(record).map_or("", |f| f.ident);
                let fresh = loop {
                    let candidate = unreserved(format!("{ident}_{suffix}"), self.mode());
                    suffix += 1;
                    if taken.insert(hash_str(&candidate)) {
                        break candidate;
                    }
                };
                by_address.push((items[j].1, fresh));
                j += 1;
            }
            i = j;
        }
        let mut by_address: Vec<(u64, Span)> =
            by_address.into_iter().map(|(va, name)| (va, self.push_text(&name))).collect();
        by_address.sort_unstable_by_key(|e| e.0);
        self.by_address = by_address;
    }
}

#[cfg(test)]
impl NameTable {
    /// A table of these raw names alone (no functions, no addresses).
    fn of(raw: &[&str], format: Format) -> NameTable {
        let pool = rayon::ThreadPoolBuilder::new().num_threads(2).build().expect("a pool");
        let mut raw = raw.to_vec();
        raw.sort_unstable();
        raw.dedup();
        let (mut table, params) = NameTable::demangle_all(&raw, format, &pool);
        let _ = table.assign_identifiers(&params, format, &pool);
        table.index(&raw);
        table
    }

    fn ident(&self, raw: &str) -> &str {
        self.find(raw).and_then(|i| self.forms(i)).map_or("", |f| f.ident)
    }
}

/// FxHash of a string: fixed, the same in every run.
fn hash_str(text: &str) -> u64 {
    use std::hash::Hasher;
    let mut h = rustc_hash::FxHasher::default();
    h.write(text.as_bytes());
    h.finish()
}

fn debug_source(debug: Option<&DebugInfo>) -> NameSource {
    match debug.map(|d| d.source) {
        Some(DebugSource::Dwarf) => NameSource::Dwarf,
        _ => NameSource::Pdb,
    }
}

impl<'s> Names<'s> {
    pub(crate) fn new(image: &'s Image, program: &'s Program, table: &'s NameTable) -> Self {
        Names { image, program, table }
    }

    pub fn program(&self) -> &'s Program {
        self.program
    }

    /// The name of function `id`: its symbol, else the import its thunk forwards to, else its
    /// debug name, else the class model's name, else `sub_<hex>`.
    pub fn function(&self, id: FuncId) -> FuncName<'s> {
        let function = self.program.function(id);
        match self.table.functions.get(id.index()).copied() {
            Some((_, Some(NameSource::Import))) => {
                if let Some(import) =
                    function.thunk_import().and_then(|index| self.image.import_by_index(index))
                {
                    return FuncName::Import(ImportName::of(import));
                }
            }
            Some((record, Some(NameSource::Vtable | NameSource::String | NameSource::Table))) => {
                if let Some(forms) = self.table.forms(record) {
                    return FuncName::Derived(forms.raw);
                }
            }
            Some((record, Some(NameSource::User))) => {
                if let Some(forms) = self.table.forms(record) {
                    return FuncName::User(forms.raw);
                }
            }
            Some((record, _)) if record != NONE => {
                if let Some(forms) = self.table.forms(record) {
                    return FuncName::Symbol(forms.raw);
                }
            }
            _ => {}
        }
        FuncName::Sub(function.entry())
    }

    /// Every form of function `id`'s name and where it comes from.
    pub fn function_name(&self, id: FuncId) -> FunctionName<'s> {
        let Some(&(record, source)) = self.table.functions.get(id.index()) else {
            return FunctionName { forms: None, source: None };
        };
        let mut forms = self.table.forms(record);
        if let Some(f) = forms.as_mut()
            && !matches!(source, Some(NameSource::Import | NameSource::User))
            && let Some(ident) = self.table.override_at(self.program.function(id).entry().0)
        {
            f.ident = ident;
        }
        FunctionName { forms, source }
    }

    /// The name function `id` had before the project's name replaced it.
    pub fn replaced_name(&self, id: FuncId) -> Option<FunctionName<'s>> {
        let at = self.table.replaced.binary_search_by_key(&(id.index() as u32), |e| e.0).ok()?;
        let &(_, record, source) = self.table.replaced.get(at)?;
        let mut forms = self.table.forms(record);
        if let Some(f) = forms.as_mut()
            && source != Some(NameSource::Import)
            && let Some(ident) = self.table.override_at(self.program.function(id).entry().0)
        {
            f.ident = ident;
        }
        Some(FunctionName { forms, source })
    }

    /// The project's name of the global at `va`: its forms (raw as written, identifier).
    pub fn user_data(&self, va: Va) -> Option<NameForms<'s>> {
        let at = self.table.user_data.binary_search_by_key(&va.0, |e| e.0).ok()?;
        self.table.forms(self.table.user_data.get(at)?.1)
    }

    /// The forms of a raw name the image uses (an import's, a data symbol's).
    pub fn forms(&self, raw: &str) -> Option<NameForms<'s>> {
        self.table.forms(self.table.find(raw)?)
    }

    /// The name of the function that starts at `va`, if one does.
    pub fn function_at(&self, va: Va) -> Option<FuncName<'s>> {
        self.program.function_at(va).map(|id| self.function(id))
    }

    /// The import a call or jump instruction at `site` goes to.
    pub fn import_at(&self, site: Va) -> Option<ImportName<'s>> {
        let index = self.program.import_at(site)?;
        self.image.import_by_index(index).map(ImportName::of)
    }

    /// The import whose slot is at `va` (an IAT or GOT entry read by the code).
    pub fn import_slot(&self, va: Va) -> Option<ImportName<'s>> {
        self.image.import_by_slot(va.0).map(ImportName::of)
    }

    /// The raw name of the data object that starts exactly at `va`: a symbol, else a name from
    /// the debug information.
    pub fn data(&self, va: Va) -> Option<&'s str> {
        if let Some(user) = self.user_data(va) {
            return Some(user.raw);
        }
        if let Some(symbol) = self.image.symbols_at(va.0).find(|symbol| symbol.kind == SymbolKind::Object) {
            return Some(symbol.name);
        }
        let i = self.table.debug_data.binary_search_by_key(&va.0, |e| e.0).ok()?;
        let &(_, record) = self.table.debug_data.get(i)?;
        self.table.forms(record).map(|f| f.raw)
    }

    /// The C identifier of the data object at `va`.
    pub fn data_ident(&self, va: Va) -> Option<&'s str> {
        if let Some(user) = self.user_data(va) {
            return Some(user.ident);
        }
        let raw = self.data(va)?;
        if let Some(ident) = self.table.override_at(va.0) {
            return Some(ident);
        }
        self.forms(raw).map(|f| f.ident)
    }

    /// The forms of the name of the symbol at `va` that is not a function's (an object's
    /// first), else of the debug information's data name there.
    pub fn symbol_forms(&self, va: Va) -> Option<NameForms<'s>> {
        if let Some(user) = self.user_data(va) {
            return Some(user);
        }
        let mut at = self.image.symbols_at(va.0).filter(|s| s.kind != SymbolKind::Function);
        let first = at.next();
        let symbol =
            std::iter::once(first).flatten().chain(at).find(|s| s.kind == SymbolKind::Object).or(first);
        match symbol {
            Some(symbol) => {
                let mut forms = self.forms(symbol.name)?;
                if let Some(ident) = self.table.override_at(va.0) {
                    forms.ident = ident;
                }
                Some(forms)
            }
            None => self.data(va).and_then(|raw| self.forms(raw)),
        }
    }

    /// The identifier of [`symbol_forms`](Self::symbol_forms).
    pub fn symbol_ident(&self, va: Va) -> Option<&'s str> {
        self.symbol_forms(va).map(|f| f.ident)
    }

    /// The C identifier of an import (by its raw name); `None` for an import by ordinal.
    pub fn import_ident(&self, import: ImportName<'_>) -> Option<&'s str> {
        if import.name.is_empty() {
            return None;
        }
        self.forms(import.name).map(|f| f.ident)
    }

    /// The bytes of the string literal at `va`, without its NUL: `va` is in a mapping that is
    /// readable and not writable, and the bytes from `va` up to the first NUL are at least
    /// [`MIN_STRING_LEN`] and at most [`MAX_STRING_LEN`] long, printable ASCII (tab, newline and
    /// carriage return included) or valid UTF-8 above ASCII.
    pub fn string_literal(&self, va: Va) -> Option<&'s [u8]> {
        let mapping = self.image.mapping_at(va.0)?;
        if !mapping.perm.readable() || mapping.perm.writable() {
            return None;
        }
        let bytes = self.image.bytes_from(va.0)?;
        let window = &bytes[..bytes.len().min(MAX_STRING_LEN + 1)];
        let len = window.iter().position(|&b| b == 0)?;
        let text = &window[..len];
        (len >= MIN_STRING_LEN && is_printable(text)).then_some(text)
    }

    /// The fixed format operand proves why these bytes are being read as text; unlike a name
    /// candidate it can be as short as `%d`, but its terminator must also be file-backed.
    pub(crate) fn printf_format_at(&self, va: u64) -> Option<&'s [u8]> {
        let section = self.image.section_at(va)?;
        let mapping = self.image.mapping_at(va)?;
        if section.kind != SectionKind::ReadOnlyData || !mapping.perm.readable() || mapping.perm.writable() {
            return None;
        }
        let bytes = self.image.bytes_from(va)?;
        let remaining = section.size.min(section.file_size).checked_sub(va - section.va)?;
        let cap = remaining.min((MAX_STRING_LEN + 1) as u64) as usize;
        let window = &bytes[..bytes.len().min(cap)];
        let text = &window[..window.iter().position(|&b| b == 0)?];
        is_printable(text).then_some(text)
    }
}

/// The debug function the session's debug information gives for `entry`.
pub(crate) fn debug_function(debug: Option<&DebugInfo>, entry: Va) -> Option<&DebugFunction> {
    debug?.function_at(entry.0)
}

fn is_printable(text: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(text) else { return false };
    text.chars().all(|c| matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{7f}' && !c.is_control()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_text() {
        assert!(is_printable(b"hello world\n"));
        assert!(is_printable("caf\u{e9} \u{2192}".as_bytes()));
        assert!(!is_printable(b"bell\x07"));
        assert!(!is_printable(b"del\x7f"));
        assert!(!is_printable(b"\xff\xfe"));
        assert!(!is_printable("c1\u{85}".as_bytes()));
    }

    #[test]
    fn display_names() {
        assert_eq!(FuncName::Sub(Va(0x401a30)).to_string(), "sub_401a30");
        assert_eq!(FuncName::Symbol("main").to_string(), "main");
        let ordinal = ImportName { name: "", ordinal: Some(17), library: "WS2_32.dll" };
        assert_eq!(FuncName::Import(ordinal).to_string(), "ordinal_17");
    }

    #[test]
    fn identifiers_of_overloads_and_collisions() {
        let names = [
            "_ZN4Rect4areaEv",
            "_ZN4Rect4areaEi",
            "_ZNK4Rect4areaEv",
            "_ZN4Rect5widthEv",
            "_ZN4RectC1Eii",
            "_ZN4RectC2Eii",
            "_ZN4RectD0Ev",
            "_ZN4RectD1Ev",
            "Rect__height",
            "_ZN4Rect6heightEv",
            "stdout@GLIBC_2.2.5",
            "stdout",
            "v1",
            "local_x",
            "_ZN4core3ptr13drop_in_place17h0000000011111111E",
            "_ZN4core3ptr13drop_in_place17h0000000022222222E",
            "_ZN4core3ptr13drop_in_place17h1234567833333333E",
        ];
        let t = NameTable::of(&names, Format::Elf);
        let expect = [
            ("_ZN4Rect4areaEv", "Rect__area_void"),
            ("_ZN4Rect4areaEi", "Rect__area_int"),
            ("_ZNK4Rect4areaEv", "Rect__area_void_const"),
            // Unique: no suffix.
            ("_ZN4Rect5widthEv", "Rect__width"),
            ("_ZN4RectC1Eii", "Rect__Rect"),
            ("_ZN4RectC2Eii", "Rect__Rect_base"),
            ("_ZN4RectD0Ev", "Rect__dtor_deleting"),
            ("_ZN4RectD1Ev", "Rect__dtor"),
            // A plain name keeps itself; the C++ name it collides with is suffixed.
            ("Rect__height", "Rect__height"),
            ("_ZN4Rect6heightEv", "Rect__height_void"),
            // ELF versions of one name are one name.
            ("stdout@GLIBC_2.2.5", "stdout"),
            ("stdout", "stdout"),
            ("v1", "v1_"),
            ("local_x", "x_local_x_"),
            // Rust instances: the hash, then a number for the hashes that start alike.
            ("_ZN4core3ptr13drop_in_place17h0000000011111111E", "core__ptr__drop_in_place_h00000000"),
            ("_ZN4core3ptr13drop_in_place17h0000000022222222E", "core__ptr__drop_in_place_h00000000_2"),
            ("_ZN4core3ptr13drop_in_place17h1234567833333333E", "core__ptr__drop_in_place_h12345678"),
        ];
        for (raw, ident) in expect {
            assert_eq!(t.ident(raw), ident, "{raw}");
        }
    }

    #[test]
    fn identifiers_are_stable_and_unique() {
        let names = [
            "_ZN4Rect4areaEv",
            "_ZN4Rect4areaEi",
            "_ZN5Shape4nameEv",
            "main",
            "main.cold",
            "main_cold",
            "_Z3foov",
            "foo",
            "_Z3foov.isra.0",
        ];
        let t = NameTable::of(&names, Format::Elf);
        let idents: FxHashSet<&str> = names.iter().map(|n| t.ident(n)).collect();
        assert_eq!(idents.len(), names.len(), "unique: {idents:?}");
        // Input order and unrelated names do not change an identifier.
        let mut more = names.to_vec();
        more.reverse();
        more.extend(["_ZN5Other4areaEv", "unrelated", "_ZN5Shape4sizeEv"]);
        let u = NameTable::of(&more, Format::Elf);
        for n in names {
            assert_eq!(t.ident(n), u.ident(n), "{n}");
        }
        assert_eq!(t.ident("foo"), "foo");
        assert_eq!(t.ident("_Z3foov"), "foo_void");
        assert_eq!(t.ident("main_cold"), "main_cold");
        // A rewritten plain name that collides gets the hash of its raw name.
        assert_eq!(t.ident("main.cold"), format!("main_cold_h{:08x}", fd_names::fnv1a(b"main.cold")));
    }

    #[test]
    fn disambiguators() {
        let mut out = String::new();
        let mut check = |params: &str, expected: &str| {
            out.clear();
            disambiguator(params, "raw", &mut out);
            assert_eq!(out, expected, "{params}");
        };
        check("(int)", "int");
        check("()", "void");
        check("() const", "void_const");
        check("(char const*, unsigned long)", "char_const_ptr_unsigned_long");
        check("(void) const", "void_const");
        check("h0123456789abcdef", "h01234567");
        check("", &format!("h{:08x}", fd_names::fnv1a(b"raw")));
        let long = format!("({})", "std::vector<int, std::allocator<int> >, ".repeat(3));
        check(&long, &format!("h{:08x}", fd_names::fnv1a(b"raw")));
    }
}
