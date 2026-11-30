//! `fast-decomp`: the command-line tool. See `docs/reference/CLI.md`.
//!
//! Arguments are parsed by hand: eight commands with a handful of flags each do not justify a
//! dependency.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use fd_pipeline::{
    Diagnostic, DirSink, Entry, FileSink, FuncId, FuncOptions, IrStage, JsonWriter, NullSink, Options,
    RunOptions, RunStats, SelectError, Selector, Session, Sink, State, TextOptions, Va, VerifyOptions,
};

/// The command ran and found problems (internal errors, verification failures).
const EXIT_FAILURES: u8 = 1;
/// Bad usage or an input that cannot be processed.
const EXIT_USAGE: u8 = 2;

struct Command {
    name: &'static str,
    usage: &'static str,
    about: &'static str,
    /// Flags and whether they take a value.
    flags: &'static [(&'static str, bool)],
    run: fn(&Args) -> Result<ExitCode, Failure>,
}

/// Positional arguments after FILE that a command takes (`annotate FILE func 0x1234`).
fn extra_positionals(command: &Command) -> usize {
    if command.name == "annotate" { 3 } else { 0 }
}

const JOBS: (&str, bool) = ("--jobs", true);
const PDB: (&str, bool) = ("--pdb", true);
const NO_DEBUG: (&str, bool) = ("--no-debug", false);
const NO_LIBSIG: (&str, bool) = ("--no-libsig", false);
const LIBSIG: (&str, bool) = ("--libsig", true);
const COMPILER: (&str, bool) = ("--compiler", true);
const NO_CLASS_METADATA: (&str, bool) = ("--no-class-metadata", false);
const NO_UNTHREAD: (&str, bool) = ("--no-unthread", false);
const PROFILE: (&str, bool) = ("--profile", false);
const PROJECT: (&str, bool) = ("--project", true);
const NO_PROJECT: (&str, bool) = ("--no-project", false);
const FORCE: (&str, bool) = ("--force", false);

const COMMANDS: &[Command] = &[
    Command {
        name: "info",
        usage: "info FILE",
        about: "Format, architecture, sections, imports, function hints, debug pointers; and the\n\
                discovery counters when the image is x86 or x86-64.",
        flags: &[JOBS, PDB, NO_DEBUG, NO_LIBSIG, COMPILER, LIBSIG, NO_CLASS_METADATA],
        run: cmd_info,
    },
    Command {
        name: "functions",
        usage: "functions FILE [--name SUBSTR] [--source PATH] [--reporters] [--json] [--jobs N]",
        about: "Lists the discovered functions: address, size in bytes, instructions, name, flags, the\n\
                name's source and the source file the function's reporter calls name (likely).\n\
                --name keeps the functions whose name contains SUBSTR (case-insensitive); --source\n\
                those whose reporter calls name a file containing PATH (case-insensitive);\n\
                --reporters prints the reporters found instead (functions passing their source\n\
                file, line and name) with the roles of their arguments and the statistics behind them.",
        flags: &[
            ("--name", true),
            ("--source", true),
            ("--reporters", false),
            ("--json", false),
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_functions,
    },
    Command {
        name: "disasm",
        usage: "disasm FILE (--function NAME | --address VA) [--jobs N]",
        about: "Disassembly of one function, block by block, with each block's end and edges.",
        flags: &[
            ("--function", true),
            ("--address", true),
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_disasm,
    },
    Command {
        name: "ir",
        usage: "ir FILE (--function NAME | --address VA) [--stage lifted|ssa|opt|analyzed] [--addresses] [--jobs N]",
        about: "The IR of one function at a stage (default: opt, after simplification; analyzed: after the\n\
                stack analysis, what the C text is printed from). --addresses keeps the machine address\n\
                of every instruction.",
        flags: &[
            ("--function", true),
            ("--address", true),
            ("--stage", true),
            ("--addresses", false),
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_ir,
    },
    Command {
        name: "decompile",
        usage: "decompile FILE (--function NAME | --address VA) [--exact | --local] [--json] [--verify] [--seeds N] [--addresses] [--no-unthread] [--jobs N]",
        about: "Decompiles one function to C on standard output (the types and helpers it uses are\n\
                in fd_prelude.h, which export writes). --exact prints the text a full export writes\n\
                (the whole program is analysed first: about the time of an export); --local analyses\n\
                the function and its callees only, and its header says what that leaves out. Default:\n\
                exact for images of at most 25000 functions, else local. A session (`serve`) prints\n\
                exact texts in milliseconds after analysing once. --verify runs every checker after every stage\n\
                (--seeds N random states for the equivalence checks, default 4). --addresses ends\n\
                every statement with the address of its machine instruction. --json prints one JSON\n\
                object: the text and the facts an agent wants without parsing C (names by source,\n\
                signature, callees and callers, strings, globals, classes, the project's facts,\n\
                diagnostics; docs/reference/CLI.md has the schema).",
        flags: &[
            ("--function", true),
            ("--address", true),
            ("--exact", false),
            ("--local", false),
            ("--json", false),
            ("--verify", false),
            ("--seeds", true),
            ("--addresses", false),
            NO_UNTHREAD,
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_decompile,
    },
    Command {
        name: "export",
        usage: "export FILE --out PATH [--single-file] [--name SUBSTR [--exact | --local]] [--verify] [--seeds N] [--addresses] [--no-demand] [--no-unthread] [--jobs N]",
        about: "Decompiles every function. PATH is a directory receiving functions/<bucket>/<address>_<name>.c,\n\
                index.tsv, diagnostics.tsv and fd_prelude.h; with --single-file PATH is one .c file\n\
                holding every function in address order (fd_prelude.h is written next to it).\n\
                --name restricts to names containing SUBSTR: their texts are those of a full export with\n\
                --exact (the whole program is analysed), or local ones (each function with its callees,\n\
                said in its header) with --local; default exact up to 25000 functions. --no-demand skips\n\
                return demand (the second pass over the functions whose result the callers' use decides;\n\
                only when every function is exported).",
        flags: &[
            ("--out", true),
            ("--single-file", false),
            ("--name", true),
            ("--exact", false),
            ("--local", false),
            ("--verify", false),
            ("--seeds", true),
            ("--addresses", false),
            ("--no-demand", false),
            NO_UNTHREAD,
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_export,
    },
    Command {
        name: "strings",
        usage: "strings FILE [--grep TEXT] [--jobs N]",
        about: "The strings of the data index (strings.tsv's rows): those code references and, marked\n\
                `referenced no`, plausible text found by scanning. --grep keeps the strings whose text\n\
                contains TEXT (ignoring ASCII case). Analyses every function (no text is written).",
        flags: &[
            ("--grep", true),
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_strings,
    },
    Command {
        name: "xrefs",
        usage: "xrefs FILE (--address VA | --function NAME | --string TEXT | --class NAME) [--jobs N]",
        about: "Cross references: who uses an address (and calls it, when it is a function); what a\n\
                function uses and who calls it (NAME may be a name the class model gives,\n\
                `Window::vf12`); who uses the strings containing TEXT; who uses a class's vtables and\n\
                calls its constructor and destructor candidates. Analyses every function (no text is\n\
                written).",
        flags: &[
            ("--address", true),
            ("--function", true),
            ("--string", true),
            ("--class", true),
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_xrefs,
    },
    Command {
        name: "classes",
        usage: "classes FILE [--name SUBSTR] [--tree] [--jobs N]",
        about: "The C++ classes of the image (classes.tsv's rows): bases, vtables, slot count, size,\n\
                constructor and destructor candidates. --name keeps the classes whose name contains\n\
                SUBSTR (case-insensitive); --tree prints the hierarchy as an indented tree (with\n\
                --name: the matching classes, their bases and their derived classes). Needs no\n\
                decompilation (docs/internals/CLASSES.md).",
        flags: &[
            ("--name", true),
            ("--tree", false),
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_classes,
    },
    Command {
        name: "class",
        usage: "class FILE (--name NAME | --id N) [--jobs N]",
        about: "One class: bases, derived classes, vtables, every slot with its function and owner,\n\
                constructor and destructor candidates, and the functions that refer to its vtables.\n\
                NAME is the demangled name, the C identifier or the RTTI name, exactly.",
        flags: &[
            ("--name", true),
            ("--id", true),
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_class,
    },
    Command {
        name: "vtables",
        usage: "vtables FILE [--jobs N]",
        about: "The tables of virtual functions (vtables.tsv's rows): address point, class name when\n\
                known, evidence, slot, function, installers. Analyses every function (no text is\n\
                written). On PE32, instead lists validated MSVC RTTI address points, code-pointer\n\
                prefixes and PMDs without the function-analysis pass.",
        flags: &[
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_vtables,
    },
    Command {
        name: "bench",
        usage: "bench FILE [--jobs N] [--repeat N] [--json] [--no-demand] [--no-types] [--no-unthread] [--profile]",
        about: "Runs the whole pipeline (load, discovery, every function) into a null sink and prints\n\
                the time per stage, functions/s, machine instructions/s, peak RSS and the counters of\n\
                what was not understood. --repeat N reports the fastest of N complete runs. --no-types\n\
                skips the type stage (to measure it). --no-unthread structures the IR without the\n\
                rewrites that undo jump threading (docs/internals/OPT.md section 5). --profile also times the\n\
                phases inside each stage and prints them ranked by thread time (docs/internals/PERF.md).",
        flags: &[
            ("--repeat", true),
            PROFILE,
            ("--json", false),
            ("--no-demand", false),
            ("--no-types", false),
            NO_UNTHREAD,
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_bench,
    },
    Command {
        name: "selfcheck",
        usage: "selfcheck FILE [--sample N] [--seeds N] [--no-unthread] [--jobs N] [--profile]",
        about: "Runs every checker (IR verifier after lift, SSA, simplification and analysis;\n\
                equivalence of lifted and optimized IR, frame-aware equivalence of optimized and\n\
                analyzed IR, AST against IR, each on --seeds random states, default 4; region\n\
                verifier) over all functions, or a deterministic sample of N. Exit code 1 on any\n\
                failure. --profile prints the thread time of every phase and checker.",
        flags: &[
            ("--sample", true),
            ("--seeds", true),
            NO_UNTHREAD,
            PROFILE,
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: cmd_selfcheck,
    },
    Command {
        name: "serve",
        usage: "serve FILE [--project DIR] [--jobs N]",
        about: "A resident session for agents (docs/reference/SERVE.md): analyses the whole program once, then answers\n\
                newline-delimited JSON requests on standard input with one JSON line each on standard\n\
                output ({\"id\":1,\"op\":\"decompile\",\"function\":\"main\"}; {\"op\":\"help\"} lists the\n\
                operations). Every decompiled text equals what a full export writes with the current\n\
                project; annotations go through `annotate` (or the project's files: edits are noticed)\n\
                and `changes_since` lists the texts they changed. Logs go to standard error.",
        flags: &[
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: serve::cmd_serve,
    },
    Command {
        name: "mcp",
        usage: "mcp FILE [--project DIR] [--jobs N]",
        about: "The resident session of `serve` as a Model Context Protocol server over standard input and\n\
                output (JSON-RPC, one message per line): every operation is a tool (docs/reference/SERVE.md).",
        flags: &[
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
            PROJECT,
            NO_PROJECT,
            FORCE,
        ],
        run: mcp::cmd_mcp,
    },
    Command {
        name: "project init",
        usage: "project init FILE [--dir DIR] [--jobs N]",
        about: "Creates the project of FILE: FILE.fdproj/ next to it (or DIR) with project.toml (the\n\
                binary's name, size and SHA-256), annotations.jsonl (empty), types.h and AGENTS.md (how\n\
                to work with the project, with examples from this binary). Every command that reads\n\
                FILE then shows the project's names, types and comments (docs/reference/PROJECT.md).",
        flags: &[("--dir", true), JOBS, PDB, NO_DEBUG, NO_LIBSIG, COMPILER, LIBSIG, NO_CLASS_METADATA],
        run: project::cmd_init,
    },
    Command {
        name: "project check",
        usage: "project check FILE [--json] [--project DIR] [--force] [--jobs N]",
        about: "Validates the project against FILE: every record and declaration, with its file and\n\
                line (malformed, dangling, conflicting and shadowed records, names that collide,\n\
                fingerprints that do not match, structures nothing anchors), and the binary's\n\
                SHA-256. Exit code 1 when there is an error. --json: one object (docs/reference/CLI.md).",
        flags: &[
            ("--json", false),
            PROJECT,
            FORCE,
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
        ],
        run: project::cmd_check,
    },
    Command {
        name: "project status",
        usage: "project status FILE [--json] [--project DIR] [--jobs N]",
        about: "Counts of the project's records by kind, and coverage: functions and globals named by\n\
                the project, by the image or its debug information, and unnamed; the types declared.",
        flags: &[
            ("--json", false),
            PROJECT,
            FORCE,
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
        ],
        run: project::cmd_status,
    },
    Command {
        name: "project compact",
        usage: "project compact FILE [--project DIR] [--force]",
        about: "Rewrites annotations.jsonl with one line per subject (the current value of each\n\
                property), in a stable order, without retracted and replaced records. Refuses while\n\
                a line does not read (it would be lost) unless --force.",
        flags: &[PROJECT, FORCE, JOBS, PDB, NO_DEBUG, NO_LIBSIG, COMPILER, LIBSIG, NO_CLASS_METADATA],
        run: project::cmd_compact,
    },
    Command {
        name: "annotate",
        usage: "annotate FILE (func ADDR | global ADDR | line ADDR | field STRUCT OFFSET | param FUNC N | frame FUNC OFFSET | types)\n\
                [--name NAME] [--sig PROTOTYPE] [--type TYPE] [--comment TEXT] [--decl C] [--delete]\n\
                [--by WHO] [--note WHY] [--json] [--dry-run]\n\
         or: annotate FILE --batch RECORDS.jsonl [--json] [--dry-run]",
        about: "Adds records to the project after validating them against the binary: the address is\n\
                a function, an instruction, a global; the C reads against types.h; a name is a free\n\
                identifier (else the error says what it collides with and suggests another). Writes\n\
                nothing that does not validate. `types --decl \"struct X {...};\"` appends declarations to\n\
                types.h. --batch reads one record per line (the annotations.jsonl format; `--batch -`:\n\
                standard input): the valid ones are written, each line gets its result. --dry-run\n\
                validates without writing. Exit code 1 when a record was refused.",
        flags: &[
            ("--name", true),
            ("--sig", true),
            ("--type", true),
            ("--comment", true),
            ("--decl", true),
            ("--delete", false),
            ("--by", true),
            ("--note", true),
            ("--batch", true),
            ("--json", false),
            ("--dry-run", false),
            PROJECT,
            FORCE,
            JOBS,
            PDB,
            NO_DEBUG,
            NO_LIBSIG,
            COMPILER,
            LIBSIG,
            NO_CLASS_METADATA,
        ],
        run: project::cmd_annotate,
    },
];

struct Args {
    command: &'static Command,
    file: String,
    /// Positional arguments after FILE (`annotate FILE func 0x1234`).
    rest: Vec<String>,
    flags: BTreeMap<&'static str, String>,
}

/// A command's failure: message and exit code.
struct Failure {
    message: String,
    code: u8,
}

fn usage_error(message: impl Into<String>) -> Failure {
    Failure { message: message.into(), code: EXIT_USAGE }
}

impl Args {
    fn has(&self, flag: &str) -> bool {
        self.flags.contains_key(flag)
    }

    fn value(&self, flag: &str) -> Option<&str> {
        self.flags.get(flag).map(String::as_str)
    }

    fn number(&self, flag: &str, default: u64) -> Result<u64, Failure> {
        match self.value(flag) {
            None => Ok(default),
            Some(text) => {
                parse_number(text).ok_or_else(|| usage_error(format!("{flag}: not a number: {text}")))
            }
        }
    }

    fn options(&self) -> Result<Options, Failure> {
        Ok(Options {
            jobs: self.number("--jobs", 0)? as usize,
            no_types: self.has("--no-types"),
            no_unthread: self.has("--no-unthread"),
            pdb: self.value("--pdb").map(std::path::PathBuf::from),
            no_debug: self.has("--no-debug"),
            no_class_metadata: self.has("--no-class-metadata"),
            project_dir: self.project_dir()?,
            project_force: self.has("--force"),
            compiler: match self.value("--compiler") {
                None => None,
                Some("msvc") => Some(fd_pipeline::Compiler::Msvc),
                Some("gnu") => Some(fd_pipeline::Compiler::Gnu),
                Some(other) => return Err(usage_error(format!("--compiler {other}: msvc or gnu"))),
            },
            libsig: fd_pipeline::libsig::LibsigOptions {
                off: self.has("--no-libsig"),
                files: self
                    .value("--libsig")
                    .map(|v| v.split(',').filter(|f| !f.is_empty()).map(std::path::PathBuf::from).collect())
                    .unwrap_or_default(),
                only_files: false,
            },
            ..Options::default()
        })
    }

    /// The project directory the command uses: `--project DIR`, else `<FILE>.fdproj` when it
    /// holds a project; none with `--no-project`.
    fn project_dir(&self) -> Result<Option<std::path::PathBuf>, Failure> {
        if self.has("--no-project") {
            if self.has("--project") {
                return Err(usage_error("--project and --no-project exclude each other"));
            }
            return Ok(None);
        }
        if let Some(dir) = self.value("--project") {
            let dir = std::path::PathBuf::from(dir);
            if !dir.join(fd_pipeline::fd_project::META_FILE).exists() {
                return Err(usage_error(format!(
                    "--project {}: no project there (fast-decomp project init FILE creates one)",
                    dir.display()
                )));
            }
            return Ok(Some(dir));
        }
        let dir = fd_pipeline::fd_project::default_dir(Path::new(&self.file));
        Ok(dir.join(fd_pipeline::fd_project::META_FILE).exists().then_some(dir))
    }

    fn func_options(&self) -> Result<FuncOptions, Failure> {
        let verify = if self.has("--verify") || self.command.name == "selfcheck" {
            Some(VerifyOptions { equiv_runs: self.number("--seeds", 4)? as u32, ..VerifyOptions::default() })
        } else {
            None
        };
        Ok(FuncOptions { verify, text: TextOptions { addresses: self.has("--addresses") } })
    }
}

fn parse_number(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

mod agents;
mod libsig;
mod mcp;
mod project;
mod search;
mod serve;

fn general_help() -> String {
    let mut s = String::from(
        "fast-decomp: a fast static decompiler for x86 and x86-64 PE and ELF images\n\nusage: fast-decomp COMMAND FILE [OPTIONS]\n\ncommands:\n",
    );
    for c in COMMANDS {
        s.push_str(&format!("  {}\n", c.usage.replace('\n', "\n      ")));
    }
    s.push_str(
        "\nEvery command that reads FILE also reads its project (docs/reference/PROJECT.md): --project DIR, else\n\
         FILE.fdproj when it exists; --no-project reads none; --force opens a project made for\n\
         another build of FILE.\n\
         \n`fast-decomp COMMAND --help` describes a command; `fast-decomp --version` prints the\n\
         version. Exit codes: 0 success, 1 the command found problems (internal errors,\n\
         verification failures), 2 bad usage or input.\n",
    );
    s
}

/// The version line of `--version`: the crate version, nothing else.
fn version() -> String {
    format!("fast-decomp {}\n", env!("CARGO_PKG_VERSION"))
}

fn command_help(c: &Command) -> String {
    format!("usage: fast-decomp {}\n\n{}\n", c.usage, c.about)
}

enum Parsed {
    Run(Args),
    Help(String),
}

fn parse(argv: &[String]) -> Result<Parsed, Failure> {
    let Some(first) = argv.first() else { return Err(usage_error(general_help())) };
    if matches!(first.as_str(), "help" | "--help" | "-h") {
        return Ok(Parsed::Help(general_help()));
    }
    if matches!(first.as_str(), "--version" | "-V") {
        return Ok(Parsed::Help(version()));
    }
    // `project init`, `project check`...: a command of two words.
    let (name, skip) = match (first.as_str(), argv.get(1)) {
        ("project", Some(sub)) if !sub.starts_with('-') => (format!("project {sub}"), 2),
        ("project", _) => {
            return Err(usage_error(format!(
                "project: give a subcommand: init, check, status or compact\n\n{}",
                general_help()
            )));
        }
        _ => (first.clone(), 1),
    };
    let name = name.as_str();
    let Some(command) = COMMANDS.iter().find(|c| c.name == name) else {
        return Err(usage_error(format!("unknown command `{name}`\n\n{}", general_help())));
    };
    let mut file = None;
    let mut positionals = Vec::new();
    let mut flags = BTreeMap::new();
    let mut rest = argv[skip..].iter();
    while let Some(arg) = rest.next() {
        if arg == "--help" || arg == "-h" {
            return Ok(Parsed::Help(command_help(command)));
        }
        if arg.starts_with("--") {
            let (key, inline) = match arg.split_once('=') {
                Some((key, value)) => (key, Some(value.to_string())),
                None => (arg.as_str(), None),
            };
            let Some(&(flag, takes_value)) = command.flags.iter().find(|(f, _)| *f == key) else {
                return Err(usage_error(format!(
                    "{name}: unknown option `{key}`\n\n{}",
                    command_help(command)
                )));
            };
            let value = if takes_value {
                match inline.or_else(|| rest.next().cloned()) {
                    Some(value) => value,
                    None => return Err(usage_error(format!("{name}: `{flag}` needs a value"))),
                }
            } else if inline.is_some() {
                return Err(usage_error(format!("{name}: `{flag}` takes no value")));
            } else {
                String::new()
            };
            flags.insert(flag, value);
        } else if file.is_none() {
            file = Some(arg.clone());
        } else if positionals.len() < extra_positionals(command) {
            positionals.push(arg.clone());
        } else {
            return Err(usage_error(format!(
                "{name}: unexpected argument `{arg}`\n\n{}",
                command_help(command)
            )));
        }
    }
    let Some(file) = file else {
        return Err(usage_error(format!("{name}: no FILE given\n\n{}", command_help(command))));
    };
    Ok(Parsed::Run(Args { command, file, rest: positionals, flags }))
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().is_some_and(|a| a == "libsig") {
        return match libsig::main(&argv[1..]) {
            Ok(code) => code,
            Err((message, code)) => {
                eprintln!("fast-decomp: {}", message.trim_end());
                ExitCode::from(code)
            }
        };
    }
    match parse(&argv) {
        Ok(Parsed::Help(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(Parsed::Run(args)) => match (args.command.run)(&args) {
            Ok(code) => code,
            Err(failure) => {
                eprintln!("fast-decomp: {}", failure.message.trim_end());
                ExitCode::from(failure.code)
            }
        },
        Err(failure) => {
            eprintln!("fast-decomp: {}", failure.message.trim_end());
            ExitCode::from(failure.code)
        }
    }
}

fn open_session(args: &Args) -> Result<Session, Failure> {
    let session = fd_pipeline::open(&args.file, &args.options()?)
        .map_err(|e| usage_error(format!("{}: {e}", args.file)))?;
    for message in session.debug_messages() {
        eprintln!("fast-decomp: {}: {message}", args.file);
    }
    Ok(session)
}

/// Whether function `f`'s name, in any form (raw, demangled, short, C identifier), contains
/// `lower` (lower case), ignoring ASCII case.
fn name_contains(session: &Session, f: &fd_pipeline::FuncInfo<'_>, lower: &str) -> bool {
    let raw = f.name.to_string().to_lowercase();
    if raw.contains(lower) {
        return true;
    }
    session
        .names()
        .function_name(f.id)
        .forms
        .is_some_and(|n| [n.full, n.short, n.ident].iter().any(|t| t.to_lowercase().contains(lower)))
}

/// `0x… name` for a list of candidates: the address and the demangled name.
fn candidate(session: &Session, id: FuncId) -> String {
    let names = session.names();
    let entry = session.program().function(id).entry();
    match names.function_name(id).forms {
        Some(n) if n.full != n.raw => format!("  {entry} {} ({}, C name {})", n.full, n.raw, n.ident),
        Some(n) if n.ident != n.raw => format!("  {entry} {} (C name {})", n.raw, n.ident),
        _ => format!("  {entry} {}", names.function(id)),
    }
}

/// Writes to standard output; a closed pipe (`| head`) ends the program quietly.
fn out(text: &str) -> Result<(), Failure> {
    let mut stdout = io::stdout().lock();
    match stdout.write_all(text.as_bytes()).and_then(|_| stdout.flush()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => std::process::exit(0),
        Err(e) => Err(Failure { message: format!("cannot write the output: {e}"), code: EXIT_FAILURES }),
    }
}

fn select(session: &Session, args: &Args) -> Result<FuncId, Failure> {
    match (args.value("--function"), args.value("--address")) {
        (Some(name), None) => session.select(Selector::Name(name)).map_err(|e| match e {
            SelectError::NotFound => {
                let lower = name.to_lowercase();
                let similar: Vec<String> = session
                    .functions()
                    .filter(|f| name_contains(session, f, &lower))
                    .take(10)
                    .map(|f| candidate(session, f.id))
                    .collect();
                let hint = if similar.is_empty() {
                    String::new()
                } else {
                    format!("; names containing it:\n{}", similar.join("\n"))
                };
                usage_error(format!("no function is named `{name}`{hint}"))
            }
            SelectError::Ambiguous(ids) => {
                let list: Vec<String> = ids.iter().map(|&id| candidate(session, id)).collect();
                usage_error(format!(
                    "{} functions are named `{name}`; choose one with --address or its C name:\n{}",
                    ids.len(),
                    list.join("\n")
                ))
            }
        }),
        (None, Some(text)) => {
            let va = parse_number(text)
                .ok_or_else(|| usage_error(format!("--address: not an address: {text}")))?;
            session
                .select(Selector::Address(Va(va)))
                .map_err(|_| usage_error(format!("no function starts at or contains {va:#x}")))
        }
        _ => Err(usage_error(format!(
            "{}: give exactly one of --function NAME and --address VA",
            args.command.name
        ))),
    }
}

fn cmd_info(args: &Args) -> Result<ExitCode, Failure> {
    let image =
        fd_pipeline::load_image(&args.file).map_err(|e| usage_error(format!("{}: {e}", args.file)))?;
    let mut text = String::new();
    fd_pipeline::image_info(&image, &mut text);
    if image.arch().x86_bitness().is_some() {
        let dir = Path::new(&args.file).parent();
        let session = Session::open_image(image, &args.options()?, Default::default(), dir)
            .map_err(|e| usage_error(format!("{}: {e}", args.file)))?;
        for message in session.debug_messages() {
            eprintln!("fast-decomp: {}: {message}", args.file);
        }
        let s = session.program().stats();
        text.push_str(&format!(
            "\nfunctions    {} ({} noreturn, {} import thunks), {} blocks, {} instructions\n\
             jump tables  {} ({} with a heuristic bound); unresolved indirect jumps {}\n\
             discovery    {:.1} ms\n",
            s.functions,
            s.noreturn_functions,
            s.import_thunks,
            s.blocks,
            s.instructions,
            s.jump_tables,
            s.jump_tables_unproven,
            s.unresolved_table_like + s.unresolved_other,
            session.discover_time().as_secs_f64() * 1e3
        ));
        match session.debug_info() {
            Some(debug) => {
                let with_params = debug
                    .functions
                    .iter()
                    .filter(|f| f.params.as_ref().is_some_and(|p| !p.is_empty()))
                    .count();
                let from =
                    session.debug_file().map_or_else(String::new, |p| format!(" from {}", p.display()));
                text.push_str(&format!(
                    "debug names  {}{from}: {} functions ({with_params} with parameters), {} data; {:.1} ms\n",
                    debug.source.name(),
                    debug.functions.len(),
                    debug.data.len(),
                    session.debug_time().as_secs_f64() * 1e3
                ));
            }
            None => text.push_str("debug names  none\n"),
        }
    } else {
        text.push_str("\nfunctions    not discovered: only x86 and x86-64 images are decompiled\n");
    }
    out(&text)?;
    Ok(ExitCode::SUCCESS)
}

fn name_filter(args: &Args) -> Option<String> {
    args.value("--name").map(str::to_lowercase)
}

fn cmd_functions(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    let mut text = String::new();
    if args.has("--reporters") {
        fd_pipeline::write_reporters(&session, &mut text);
        out(&text)?;
        return Ok(ExitCode::SUCCESS);
    }
    let filter = name_filter(args);
    let from_source = args.value("--source").map(|p| fd_pipeline::functions_from_source(&session, p));
    let names = session.names();
    let functions = session.functions().filter(|f| {
        filter.as_ref().is_none_or(|sub| name_contains(&session, f, sub.as_str()))
            && from_source.as_ref().is_none_or(|ids| ids.binary_search(&f.id).is_ok())
    });
    if args.has("--json") {
        let mut j = JsonWriter::new();
        j.begin_array();
        for f in functions {
            j.begin_object();
            j.str_field("address", &f.entry.to_string());
            j.u64_field("size", f.size);
            j.u64_field("instructions", u64::from(f.instructions));
            j.str_field("name", &f.name.to_string());
            let name = names.function_name(f.id);
            if let Some(forms) = name.forms {
                j.str_field("c_name", forms.ident);
                j.str_field("demangled", forms.full);
                j.str_field("short", forms.short);
            }
            if let Some(source) = name.source {
                j.str_field("source", source.name());
            }
            if let Some(file) = fd_pipeline::source_of(&session, f.id) {
                j.str_field("source_file", &file);
            }
            j.array_field("flags");
            for flag in session.flags(f.id) {
                j.str_element(flag);
            }
            j.end_array();
            j.end_object();
        }
        j.end_array();
        text = j.finish();
    } else {
        text.push_str("address\tsize\tinstructions\tname\tflags\tc_name\tdemangled\tsource\tsource_file\n");
        for f in functions {
            let flags: Vec<&str> = session.flags(f.id).collect();
            let name = names.function_name(f.id);
            let (ident, full) = name.forms.map_or(("-", "-"), |n| (n.ident, n.full));
            text.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                f.entry,
                f.size,
                f.instructions,
                f.name,
                flags.join(","),
                ident,
                full.replace(['\t', '\n'], " "),
                name.source.map_or("-", |s| s.name()),
                fd_pipeline::source_of(&session, f.id)
                    .map_or_else(|| "-".to_string(), |s| s.replace(['\t', '\n'], " "))
            ));
        }
    }
    out(&text)?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_disasm(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    let id = select(&session, args)?;
    let mut text = String::new();
    session.disassemble(id, &mut text).map_err(|e| Failure { message: e, code: EXIT_FAILURES })?;
    out(&text)?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_ir(args: &Args) -> Result<ExitCode, Failure> {
    let stage = match args.value("--stage").unwrap_or("opt") {
        "lifted" => IrStage::Lifted,
        "ssa" => IrStage::Ssa,
        "opt" => IrStage::Optimized,
        "analyzed" => IrStage::Analyzed,
        other => {
            return Err(usage_error(format!(
                "--stage: expected lifted, ssa, opt or analyzed, found `{other}`"
            )));
        }
    };
    let session = open_session(args)?;
    let id = select(&session, args)?;
    let mut worker = session.new_worker();
    let mut text = String::new();
    let options = TextOptions { addresses: args.has("--addresses") };
    session
        .ir_text(id, stage, options, &mut worker, &mut text)
        .map_err(|e| Failure { message: e, code: EXIT_FAILURES })?;
    out(&text)?;
    Ok(ExitCode::SUCCESS)
}

/// Images of at most this many functions get the exact text by default (`decompile`, `export
/// --name`): the whole program takes about a second there.
const EXACT_BY_DEFAULT: usize = 25_000;

/// The header line of a text that is not the export's.
const LOCAL_NOTE: &str = " * text: local (this function and its callees only): what the whole program decides is missing\n *   (return and kind demand from the callers, the class flow, structures shared across functions,\n *   the project's anchors elsewhere, virtual callers); --exact or `fast-decomp serve` print the export's text\n";

/// Whether a one-shot command prints the export's text (`--exact`, `--local`, else by size).
fn exact(args: &Args, session: &Session) -> Result<bool, Failure> {
    match (args.has("--exact"), args.has("--local")) {
        (true, true) => Err(usage_error("--exact and --local exclude each other")),
        (true, false) => Ok(true),
        (false, true) => Ok(false),
        (false, false) => Ok(session.program().num_functions() <= EXACT_BY_DEFAULT),
    }
}

fn cmd_decompile(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    let id = select(&session, args)?;
    let options = args.func_options()?;
    let (state, text) = if exact(args, &session)? {
        let resident = fd_pipeline::Resident::with_session(session)
            .map_err(|e| Failure { message: format!("{}: {e}", args.file), code: EXIT_FAILURES })?;
        let mut worker = resident.session().new_worker();
        let rendered = resident.render_with(id, &mut worker, &options);
        let text = if args.has("--json") {
            let mut j = JsonWriter::new();
            j.begin_object();
            fd_pipeline::write_decompile_fields(&mut j, resident.session(), &rendered.output, &rendered.text);
            j.bool_field("exact", true);
            j.str_field("text", &rendered.text);
            j.end_object();
            j.finish()
        } else {
            rendered.text
        };
        (rendered.output.state, text)
    } else {
        let mut worker = session.new_worker();
        let output = session.decompile_one(id, &mut worker, &options);
        let local = fd_pipeline::with_header_lines(output.text, LOCAL_NOTE);
        let text = if args.has("--json") {
            let mut j = JsonWriter::new();
            j.begin_object();
            fd_pipeline::write_decompile_fields(&mut j, &session, &output, &local);
            j.bool_field("exact", false);
            j.str_field("text", &local);
            j.end_object();
            j.finish()
        } else {
            local
        };
        (output.state, text)
    };
    out(&text)?;
    Ok(if state == State::Ok || state == State::SizeCutoff {
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "fast-decomp: {}: {}",
            args.value("--function").or(args.value("--address")).unwrap_or(""),
            state.name()
        );
        ExitCode::from(EXIT_FAILURES)
    })
}

/// The functions selected by `--name`, or `None` for all.
fn selection(session: &Session, args: &Args) -> Option<Vec<FuncId>> {
    let filter = name_filter(args)?;
    Some(session.functions().filter(|f| name_contains(session, f, &filter)).map(|f| f.id).collect())
}

/// One line on standard error summing up a run, and the exit code it deserves.
fn run_summary(stats: &RunStats) -> ExitCode {
    eprintln!(
        "fast-decomp: {} functions in {:.2} s ({:.0} functions/s), {} bytes written, peak RSS {}; {} internal errors, {} verify failures, {} size cut-offs, {} with likely facts withdrawn",
        stats.functions,
        stats.total().as_secs_f64(),
        stats.functions_per_second(),
        stats.output_bytes,
        stats.peak_rss.map_or_else(|| "unknown".to_string(), |rss| format!("{:.0} MB", rss as f64 / 1e6)),
        stats.internal_errors(),
        stats.verify_failures(),
        stats.states[State::SizeCutoff as usize],
        stats.states[State::LikelyWithdrawn as usize]
    );
    if stats.internal_errors() + stats.verify_failures() > 0 {
        ExitCode::from(EXIT_FAILURES)
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_export(args: &Args) -> Result<ExitCode, Failure> {
    let Some(target) = args.value("--out") else { return Err(usage_error("export: --out PATH is required")) };
    let target = Path::new(target);
    let single = args.has("--single-file");
    if !single && target.exists() {
        let empty = fs::read_dir(target).map(|mut d| d.next().is_none()).unwrap_or(false);
        if fd_pipeline::looks_like_export(target) {
            // An earlier export: replace its function files so that none is left stale.
            let functions = target.join("functions");
            if functions.exists() {
                fs::remove_dir_all(&functions)
                    .map_err(|e| usage_error(format!("cannot remove {}: {e}", functions.display())))?;
            }
        } else if !empty {
            return Err(usage_error(format!(
                "{} exists and is not an earlier export (no index.tsv): refusing to write into it",
                target.display()
            )));
        }
    }
    let session = open_session(args)?;
    let select = selection(&session, args);
    let inner: Box<dyn Sink> =
        if single { Box::new(FileSink::new(target)) } else { Box::new(DirSink::new(target)) };
    // A selection is printed from a run over every function (the export's texts) or from its
    // callees only (local texts, said in each header).
    let (options, mut sink): (RunOptions, Box<dyn Sink>) = match select {
        Some(ids) if exact(args, &session)? => {
            let mut wanted = vec![false; session.program().num_functions()];
            for id in &ids {
                wanted[id.index()] = true;
            }
            let options = RunOptions {
                func: args.func_options()?,
                no_demand: args.has("--no-demand"),
                ..RunOptions::default()
            };
            (options, Box::new(Selected { inner, wanted, note: None }))
        }
        select => {
            let note = select.is_some().then_some(LOCAL_NOTE);
            let options = RunOptions {
                func: args.func_options()?,
                select,
                no_demand: args.has("--no-demand"),
                ..RunOptions::default()
            };
            let wanted = vec![true; session.program().num_functions()];
            (options, Box::new(Selected { inner, wanted, note }))
        }
    };
    let stats = session.run(&options, sink.as_mut()).map_err(|e| Failure {
        message: format!("cannot write {}: {e}", target.display()),
        code: EXIT_FAILURES,
    })?;
    Ok(run_summary(&stats))
}

fn cmd_bench(args: &Args) -> Result<ExitCode, Failure> {
    let repeat = args.number("--repeat", 1)?.max(1);
    let profile = args.has("--profile");
    fd_pipeline::prof::set_enabled(profile);
    let mut best: Option<(RunStats, Vec<fd_pipeline::prof::PhaseTime>)> = None;
    for _ in 0..repeat {
        fd_pipeline::prof::reset();
        let clock = Instant::now();
        let session = open_session(args)?;
        let stats = session
            .run(
                &RunOptions { no_demand: args.has("--no-demand"), ..RunOptions::default() },
                &mut NullSink::default(),
            )
            .map_err(|e| Failure { message: e.to_string(), code: EXIT_FAILURES })?;
        let total = clock.elapsed();
        if best.as_ref().is_none_or(|(b, _)| total < b.total()) {
            let phases = if profile { fd_pipeline::prof::report() } else { Vec::new() };
            best = Some((stats, phases));
        }
    }
    let Some((stats, phases)) = best else { return Ok(ExitCode::SUCCESS) };
    if args.has("--json") {
        out(&stats.json(&args.file))?;
    } else {
        out(&format!("{}\n{}", args.file, stats.table()))?;
    }
    if profile {
        out(&profile_table(&phases))?;
        out(&memory_table(&stats.memory))?;
        out(&timeline_table(&stats.timeline, stats.threads))?;
    }
    Ok(if stats.internal_errors() > 0 { ExitCode::from(EXIT_FAILURES) } else { ExitCode::SUCCESS })
}

/// The phase timers of `--profile`: discovery's phases (wall time on the driving thread), then
/// every other phase ranked by its own thread time (time not spent in a phase opened inside it).
fn profile_table(phases: &[fd_pipeline::prof::PhaseTime]) -> String {
    use std::fmt::Write as _;
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
    let mut s = String::from("\ndiscovery phase              wall ms   runs\n");
    for p in phases.iter().filter(|p| p.name.starts_with("discover.")) {
        let _ = writeln!(s, "{:<26} {:>10.1} {:>6}", p.name, ms(p.total), p.count);
    }
    let mut rest: Vec<_> = phases.iter().filter(|p| !p.name.starts_with("discover.")).collect();
    rest.sort_by(|a, b| b.own.cmp(&a.own).then(a.name.cmp(b.name)));
    let total: f64 = rest.iter().map(|p| ms(p.own)).sum();
    let _ = writeln!(s, "\nphase                      own thread ms  share  inclusive ms        runs");
    for p in rest {
        let _ = writeln!(
            s,
            "{:<26} {:>14.1} {:>5.1}% {:>13.1} {:>11}",
            p.name,
            ms(p.own),
            100.0 * ms(p.own) / total.max(1e-9),
            ms(p.total),
            p.count
        );
    }
    s
}

/// The resident memory at points of the run (`--profile`).
fn memory_table(points: &[(&str, u64, u64)]) -> String {
    use std::fmt::Write as _;
    let mb = |b: u64| b as f64 / 1e6;
    let mut s = String::from("\nresident memory                        anon MB    file MB\n");
    for &(point, anon, file) in points {
        let _ = writeln!(s, "{point:<36} {:>10.1} {:>10.1}", mb(anon), mb(file));
    }
    s
}

/// The run's wall-clock sections with the cores they kept busy (`--profile`).
fn timeline_table(sections: &[fd_pipeline::Section], threads: usize) -> String {
    use std::fmt::Write as _;
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
    let mut s = format!(
        "\ntimeline (from the start of discovery; {threads} threads)   start ms    wall ms     cpu ms  cores  peak RSS MB\n"
    );
    for section in sections {
        let _ = write!(s, "{:<44} {:>10.1} {:>10.1}", section.name, ms(section.start), ms(section.wall));
        match section.cpu {
            Some(cpu) => {
                let _ = write!(s, " {:>10.1} {:>6.2}", ms(cpu), ms(cpu) / ms(section.wall).max(1e-9));
            }
            None => s.push_str(&" ".repeat(18)),
        }
        match section.rss {
            Some(rss) => {
                let _ = writeln!(s, " {:>12.1}", rss as f64 / 1e6);
            }
            None => s.push('\n'),
        }
    }
    s
}

/// A sink that passes the texts of the wanted functions to another, with a header line added
/// (`LOCAL_NOTE`) when they are not the export's; a selection gets no data files, as before.
struct Selected {
    inner: Box<dyn Sink>,
    wanted: Vec<bool>,
    note: Option<&'static str>,
}

impl Selected {
    fn wants(&self, id: FuncId) -> bool {
        self.wanted.get(id.index()).copied().unwrap_or(false)
    }

    fn text<'t>(&self, text: &'t str) -> std::borrow::Cow<'t, str> {
        match self.note {
            Some(note) => std::borrow::Cow::Owned(fd_pipeline::with_header_lines(text, note)),
            None => std::borrow::Cow::Borrowed(text),
        }
    }

    fn all(&self) -> bool {
        self.wanted.iter().all(|&w| w)
    }
}

impl Sink for Selected {
    fn start(&mut self, session: &Session, functions: &[FuncId], workers: usize) -> io::Result<()> {
        let kept: Vec<FuncId> = functions.iter().copied().filter(|&f| self.wants(f)).collect();
        self.inner.start(session, &kept, workers)
    }

    fn function(&self, worker: usize, entry: &Entry<'_>, text: &str) -> io::Result<()> {
        if !self.wants(entry.id) {
            return Ok(());
        }
        self.inner.function(worker, entry, &self.text(text))
    }

    fn replace(&self, worker: usize, entry: &Entry<'_>, text: &str, old_len: u64) -> io::Result<()> {
        if !self.wants(entry.id) {
            return Ok(());
        }
        self.inner.replace(worker, entry, &self.text(text), old_len)
    }

    fn data(&mut self, session: &Session, index: &fd_pipeline::fd_data::DataIndex) -> io::Result<u64> {
        if self.all() { self.inner.data(session, index) } else { Ok(0) }
    }

    fn inline_declarations(&self) -> bool {
        self.inner.inline_declarations()
    }

    fn takes_types(&self) -> bool {
        self.inner.takes_types()
    }

    fn types(&mut self, session: &Session, declarations: &str) -> io::Result<()> {
        self.inner.types(session, declarations)
    }

    fn annotate(&mut self, session: &Session, entry: &Entry<'_>, lines: &str) -> io::Result<()> {
        if !self.wants(entry.id) {
            return Ok(());
        }
        self.inner.annotate(session, entry, lines)
    }

    fn structures(&mut self, session: &Session, index: &str) -> io::Result<()> {
        if self.all() { self.inner.structures(session, index) } else { Ok(()) }
    }

    fn finish(
        &mut self,
        session: &Session,
        functions: &[Entry<'_>],
        diagnostics: &[(FuncId, Diagnostic)],
    ) -> io::Result<u64> {
        let kept: Vec<Entry<'_>> = functions.iter().filter(|e| self.wants(e.id)).cloned().collect();
        let diagnostics: Vec<(FuncId, Diagnostic)> =
            diagnostics.iter().filter(|(f, _)| self.wants(*f)).cloned().collect();
        self.inner.finish(session, &kept, &diagnostics)
    }
}

/// Keeps the functions that failed, with their diagnostics.
#[derive(Default)]
struct FailureSink {
    failed: Vec<(Va, String, State, Vec<Diagnostic>)>,
}

impl Sink for FailureSink {
    fn start(&mut self, _: &Session, _: &[FuncId], _: usize) -> io::Result<()> {
        Ok(())
    }

    fn function(&self, _: usize, _: &Entry<'_>, _: &str) -> io::Result<()> {
        Ok(())
    }

    fn replace(&self, _: usize, _: &Entry<'_>, _: &str, _: u64) -> io::Result<()> {
        Ok(())
    }

    fn finish(
        &mut self,
        _: &Session,
        functions: &[Entry<'_>],
        diagnostics: &[(FuncId, Diagnostic)],
    ) -> io::Result<u64> {
        for f in functions.iter().filter(|f| f.state != State::Ok) {
            let diags = diagnostics.iter().filter(|(id, _)| *id == f.id).map(|(_, d)| d.clone()).collect();
            self.failed.push((f.entry, f.name.to_string(), f.state, diags));
        }
        Ok(0)
    }
}

/// A deterministic sample of `count` functions: those with the smallest hash of their address.
fn sample(session: &Session, count: usize) -> Vec<FuncId> {
    let mix = |mut x: u64| {
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 33;
        x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        x ^ (x >> 33)
    };
    let mut all: Vec<(u64, FuncId)> = session.functions().map(|f| (mix(f.entry.0), f.id)).collect();
    all.sort_unstable();
    all.truncate(count);
    let mut ids: Vec<FuncId> = all.into_iter().map(|(_, id)| id).collect();
    ids.sort_unstable();
    ids
}

fn cmd_selfcheck(args: &Args) -> Result<ExitCode, Failure> {
    let profile = args.has("--profile");
    fd_pipeline::prof::set_enabled(profile);
    let session = open_session(args)?;
    let select = match args.value("--sample") {
        Some(_) => Some(sample(&session, args.number("--sample", 0)? as usize)),
        None => None,
    };
    let options = RunOptions { func: args.func_options()?, select, ..RunOptions::default() };
    let mut sink = FailureSink::default();
    let stats = session
        .run(&options, &mut sink)
        .map_err(|e| Failure { message: e.to_string(), code: EXIT_FAILURES })?;
    let mut text = String::new();
    for (va, name, state, diags) in &sink.failed {
        // A text printed from the proven facts passed every check: listed, not failed.
        let label = if *state == State::LikelyWithdrawn { "WITHDRAWN" } else { "FAIL" };
        text.push_str(&format!("{label} {va} {name}: {}\n", state.name()));
        for d in diags {
            text.push_str(&format!("    {d}\n"));
        }
    }
    let failures = stats.internal_errors() + stats.verify_failures();
    text.push_str(&format!(
        "selfcheck {}: {} functions checked ({} machine instructions), {} passed ({} with likely facts withdrawn), {} verify failures, {} internal errors, {} size cut-offs; {:.2} s\n",
        args.file,
        stats.functions,
        stats.machine_insts,
        stats.states[State::Ok as usize] + stats.states[State::LikelyWithdrawn as usize],
        stats.states[State::LikelyWithdrawn as usize],
        stats.verify_failures(),
        stats.internal_errors(),
        stats.states[State::SizeCutoff as usize],
        (stats.wall + stats.finish).as_secs_f64(),
    ));
    if stats.project_reruns > 0 {
        text.push_str(&format!(
            "{} functions printed again with the project's structures (checked too)\n",
            stats.project_reruns
        ));
    }
    text.push_str(if failures == 0 { "PASS\n" } else { "FAIL\n" });
    if profile {
        text.push_str(&profile_table(&fd_pipeline::prof::report()));
    }
    out(&text)?;
    Ok(if failures == 0 { ExitCode::SUCCESS } else { ExitCode::from(EXIT_FAILURES) })
}

fn data_index(session: &Session) -> Result<&fd_pipeline::fd_data::DataIndex, Failure> {
    session.data_index().map_err(|e| Failure { message: e.to_string(), code: EXIT_FAILURES })
}

/// Runs `write` into a buffer and prints it.
fn print_with(write: impl FnOnce(&mut Vec<u8>) -> io::Result<()>) -> Result<(), Failure> {
    let mut buffer = Vec::new();
    write(&mut buffer).map_err(|e| Failure { message: e.to_string(), code: EXIT_FAILURES })?;
    out(&String::from_utf8_lossy(&buffer))
}

fn cmd_strings(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    let index = data_index(&session)?;
    let view = session.view();
    print_with(|buffer| fd_pipeline::write_strings(buffer, &session, &view, index, args.value("--grep")))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_xrefs(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    let query = match (
        args.value("--address"),
        args.value("--function"),
        args.value("--string"),
        args.value("--class"),
    ) {
        (Some(text), None, None, None) => fd_pipeline::XrefQuery::Address(
            parse_number(text).ok_or_else(|| usage_error(format!("--address: not an address: {text}")))?,
        ),
        (None, Some(_), None, None) => fd_pipeline::XrefQuery::Function(select(&session, args)?),
        (None, None, Some(text), None) => fd_pipeline::XrefQuery::String(text),
        (None, None, None, Some(name)) => {
            fd_pipeline::XrefQuery::Class(select_class(&session, Some(name), None)?)
        }
        _ => {
            return Err(usage_error(
                "xrefs: give exactly one of --address VA, --function NAME, --string TEXT and --class NAME",
            ));
        }
    };
    let index = data_index(&session)?;
    let view = session.view();
    print_with(|buffer| fd_pipeline::write_xref_report(buffer, &session, &view, index, query))?;
    Ok(ExitCode::SUCCESS)
}

/// The class `--name` (exactly: demangled, identifier or raw) or `--id` names.
fn select_class(
    session: &Session,
    name: Option<&str>,
    id: Option<u64>,
) -> Result<fd_pipeline::fd_classes::ClassId, Failure> {
    let classes = session.class_index();
    if let Some(id) = id {
        let id = fd_pipeline::fd_classes::ClassId(u32::try_from(id).unwrap_or(u32::MAX));
        return match classes.get(id) {
            Some(_) => Ok(id),
            None => Err(usage_error(format!("{}: no class with id {}", "class", id.0))),
        };
    }
    let Some(name) = name else { return Err(usage_error("class: give --name NAME or --id N")) };
    let found = classes.find(name);
    match found.as_slice() {
        [one] => Ok(*one),
        [] => {
            let similar = fd_pipeline::matching_classes(session, Some(name));
            let mut message = format!("no class named `{name}`");
            if !similar.is_empty() {
                message.push_str("; classes whose name contains it:");
                for &c in similar.iter().take(10) {
                    message.push_str(&format!("\n  {} (id {})", classes.class(c).name, c.0));
                }
            }
            Err(Failure { message, code: EXIT_USAGE })
        }
        several => {
            let mut message = format!("{} classes are named `{name}` (use --id):", several.len());
            for &c in several {
                message.push_str(&format!(
                    "\n  id {}: {} ({})",
                    c.0,
                    classes.class(c).name,
                    classes.class(c).ident
                ));
            }
            Err(Failure { message, code: EXIT_USAGE })
        }
    }
}

fn cmd_classes(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    let ids = fd_pipeline::matching_classes(&session, args.value("--name"));
    print_with(|buffer| fd_pipeline::write_class_list(buffer, &session, &ids, args.has("--tree")))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_class(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    let id = match args.value("--id") {
        Some(_) => Some(args.number("--id", 0)?),
        None => None,
    };
    let class = select_class(&session, args.value("--name"), id)?;
    print_with(|buffer| fd_pipeline::write_class_page(buffer, &session, class))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_vtables(args: &Args) -> Result<ExitCode, Failure> {
    let session = open_session(args)?;
    if fd_pipeline::fd_classes::rtti::pe32::applies_to(session.image()) {
        print_with(|buffer| fd_pipeline::write_pe32_vtables(buffer, &session))?;
        return Ok(ExitCode::SUCCESS);
    }
    let index = data_index(&session)?;
    let view = session.view();
    print_with(|buffer| fd_pipeline::write_vtables(buffer, &session, &view, index))?;
    Ok(ExitCode::SUCCESS)
}
