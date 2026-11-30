//! Names and source locations from a program's own strings (`docs/internals/NAMES.md`, "Names from
//! strings").
//!
//! Programs pass their source locations to error and assertion functions:
//! `_err_print_error("get_minimum_size", "scene/gui/control.cpp", 1689, "…")`,
//! `__assert_fail("n > 0", "lapi.c", 120, "lua_pushvalue")`. From the image alone (no list of
//! engine functions):
//!
//! 1. [`scan`]: the call sites that pass a string that reads as a source path, with the
//!    constant values of their argument positions, read from the machine code before the
//!    function phase;
//! 2. [`roles`]: the *reporters* among their callees, and per argument position whether it
//!    holds the file, the line, the function's name or a message;
//! 3. [`rules`]: per function, the files and lines its calls name, and its name when the rules
//!    can tell it (every such fact is `likely`).
//!
//! ```ignore
//! let names = StringNames::build(&Input { view: &view, runs: &statics.runs, program, convention: WIN64, unique_min_calls: 2 });
//! for r in &names.reporters { /* callee, roles, statistics */ }
//! if let Some(f) = names.of(id) { /* f.files, f.name() */ }
//! ```

pub mod roles;
pub mod rules;
pub mod scan;
pub mod tables;
pub mod text;

use std::time::{Duration, Instant};

use fd_data::{Run, View};
use fd_discover::{FuncId, Program};

pub use roles::{PositionStats, Reporter, Role};
pub use rules::{FileLines, FunctionFacts, NameEvidence, Rule};
pub use scan::{Arg, Callee, Convention, MAX_ARGS, SYSV, Site, WIN64};
pub use text::{FunctionText, SourcePath, function_text, source_path};

/// What the build reads.
pub struct Input<'a> {
    pub view: &'a View<'a>,
    /// fd-data's string runs, sorted.
    pub runs: &'a [Run],
    pub program: &'a Program,
    pub convention: Convention,
    /// The reporter calls a function's one name needs to name it ([`Rule::Unique`]): 1, or 2
    /// for Microsoft's compiler, whose inlining (link-time code generation) puts a helper's one
    /// reporter call into its caller often enough to name that caller wrongly (OpenRCT2: 112
    /// right of 167 names from one call, 91 of 92 from two or more; on gcc's Lua and SQLite two
    /// calls would halve the names at the same precision: NAMES.md section 5).
    pub unique_min_calls: u32,
}

/// Counters of a build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// String runs that read as source paths.
    pub path_strings: u32,
    /// Functions whose code references one.
    pub candidates: u32,
    /// Calls that pass one.
    pub path_sites: u32,
    /// Calls of reporters that pass the file.
    pub reporter_sites: u32,
    pub functions_with_file: u32,
    pub functions_named: u32,
    /// Functions whose calls carry names but which got none.
    pub functions_with_candidates: u32,
}

/// What the program's strings say about its functions.
#[derive(Debug, Default)]
pub struct StringNames {
    pub reporters: Vec<Reporter>,
    /// By function id.
    pub functions: Vec<FunctionFacts>,
    /// The registrations of the image's tables ([`tables`]), by function then table.
    pub registrations: Vec<tables::Registration>,
    texts: Vec<String>,
    pub stats: Stats,
    /// Wall time of the scan (prescan and walk) and of the rest.
    pub scan_time: Duration,
    pub rules_time: Duration,
}

impl StringNames {
    /// Scans the program (on the current rayon pool) and applies the rules.
    pub fn build(input: &Input<'_>) -> StringNames {
        if input.view.arch() != fd_image::Arch::X86_64 {
            return StringNames::default();
        }
        let clock = Instant::now();
        let paths = scan::PathRuns::find(input.view, input.runs);
        let candidates = scan::prescan(input.view, input.program, &paths);
        let mut sites = scan::walk(input.view, input.program, &paths, input.convention, &candidates);
        let scan_time = clock.elapsed();
        let clock = Instant::now();
        sites.sort_unstable_by_key(|s| (s.callee, s.function, s.va));
        let mut texts = roles::Texts::new(input.view, input.runs);
        texts.read_all(&sites);
        let reporters = roles::find(input.program, &sites, &mut texts);
        let functions = rules::facts(&reporters, &sites, &mut texts, input.unique_min_calls);
        let mut registrations = tables::find(input.view);
        registrations.sort_by_key(|r| (r.function, r.table));
        let stats = Stats {
            path_strings: paths.len() as u32,
            candidates: candidates.len() as u32,
            path_sites: sites.len() as u32,
            reporter_sites: reporters.iter().map(|r| r.sites).sum(),
            functions_with_file: functions.len() as u32,
            functions_named: functions.iter().filter(|f| f.chosen.is_some()).count() as u32,
            functions_with_candidates: functions
                .iter()
                .filter(|f| f.chosen.is_none() && !f.names.is_empty())
                .count() as u32,
        };
        StringNames {
            reporters,
            functions,
            registrations,
            texts: texts.texts,
            stats,
            scan_time,
            rules_time: clock.elapsed(),
        }
    }

    /// The facts of function `id`, when its calls say something.
    pub fn of(&self, id: FuncId) -> Option<&FunctionFacts> {
        let i = self.functions.binary_search_by_key(&id, |f| f.function).ok()?;
        self.functions.get(i)
    }

    /// The registrations of the function at `entry`.
    pub fn registered(&self, entry: u64) -> &[tables::Registration] {
        let start = self.registrations.partition_point(|r| r.function < entry);
        let end = start + self.registrations[start..].partition_point(|r| r.function == entry);
        &self.registrations[start..end]
    }

    /// The name the function at `entry` is registered as, when it is one name and no other
    /// function is registered as it (`print` for `luaB_print`; `close` names nothing when the
    /// `io` and the file tables both have one).
    pub fn registered_name(&self, entry: u64) -> Option<&str> {
        let mine = self.registered(entry);
        let name = &mine.first()?.name;
        if mine.iter().any(|r| r.name != *name) {
            return None;
        }
        let others = self.registrations.iter().filter(|r| r.name == *name && r.function != entry).count();
        (others == 0).then_some(name.as_str())
    }

    /// A text the facts refer to (a path, a name as written).
    pub fn text(&self, id: u32) -> &str {
        self.texts.get(id as usize).map_or("", String::as_str)
    }
}
