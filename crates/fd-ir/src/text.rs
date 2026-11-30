//! The text form: printer and parser. The grammar is in `docs/internals/IR.md` ("Text form").
//!
//! `parse(print(f))` is structurally equal to `f` ([`Function::structural_eq`]) for every function
//! the verifier accepts. Parse errors carry the line, the column and what was expected there.

use core::fmt;
use std::fmt::Write as _;

use fd_core::Va;

use crate::ops::{
    FToIMode, FloatCC, IntCC, MemEffect, MinMaxKind, Op, RoundMode, Shape, SubKind, TrapKind, UndefReason,
};
use crate::{
    Block, Edge, Form, Function, Inst, InstData, IsaDesc, Lane, RegId, RegSet, SYNTHETIC, SiteData, Sub, Ty,
};
use crate::{UnknownReason, Value};

/// Write sets with more members than this are printed once as a named set.
const INLINE_SET_LIMIT: usize = 4;

// ---------------------------------------------------------------- printer

/// Appends the text form of `func` to `out`. Values and blocks are named by their ids.
pub fn print(func: &Function, out: &mut String) {
    Printer { func, isa: func.isa(), sets: Vec::new(), names: None }.function(out);
}

/// Appends the text form of `func` with values and blocks numbered densely in layout order, as
/// the parser would number them. Structurally equal functions print identically, which makes this
/// the form to compare (and diff) in tests.
pub fn print_canonical(func: &Function, out: &mut String) {
    let mut values = vec![u32::MAX; func.num_insts()];
    let mut blocks = vec![u32::MAX; func.num_blocks()];
    let mut next = 0;
    for (number, block) in func.blocks().enumerate() {
        blocks[block.index()] = number as u32;
        for inst in func.block_insts(block) {
            values[inst.index()] = next;
            next += 1;
        }
    }
    Printer { func, isa: func.isa(), sets: Vec::new(), names: Some((values, blocks)) }.function(out);
}

impl fmt::Display for Function {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = String::new();
        print(self, &mut text);
        f.write_str(&text)
    }
}

struct Printer<'a> {
    func: &'a Function,
    isa: &'static IsaDesc,
    sets: Vec<RegSet>,
    /// Canonical numbers of values and blocks, when not printing ids.
    names: Option<(Vec<u32>, Vec<u32>)>,
}

/// A value or block name: prefix and number, `-` for a reference to nothing.
struct Name(char, u32);

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.1 == u32::MAX { write!(f, "{}-", self.0) } else { write!(f, "{}{}", self.0, self.1) }
    }
}

// Writing to a `String` cannot fail; `w!` keeps the call sites readable.
macro_rules! w {
    ($out:expr, $($arg:tt)*) => {
        let _ = write!($out, $($arg)*);
    };
}

impl Printer<'_> {
    fn v(&self, inst: Inst) -> Name {
        let number = match &self.names {
            Some((values, _)) => values.get(inst.index()).copied().unwrap_or(u32::MAX),
            None => inst.as_u32(),
        };
        Name('v', number)
    }

    fn b(&self, block: Block) -> Name {
        let number = match &self.names {
            Some((_, blocks)) => blocks.get(block.index()).copied().unwrap_or(u32::MAX),
            None => block.as_u32(),
        };
        Name('b', number)
    }

    fn function(&mut self, out: &mut String) {
        let func = self.func;
        let form = if func.form == Form::Ssa { "ssa" } else { "reg" };
        w!(out, "func @{} isa={} form={form}", func.va, self.isa.name);
        let first = func.blocks().next();
        if func.entry().expand() != first
            && let Some(entry) = func.entry().expand()
        {
            w!(out, " entry={}", self.b(entry));
        }
        out.push_str(" {\n");
        for block in func.blocks() {
            for inst in func.block_insts(block) {
                let data = func.inst(inst);
                if !matches!(data.op, Op::Call | Op::Unknown) {
                    continue;
                }
                let site = func.site(data.site());
                for set in [site.writes, site.clobbers] {
                    if set.len() > INLINE_SET_LIMIT && !self.sets.contains(&set) {
                        w!(out, "set s{} = ", self.sets.len());
                        self.reg_set(out, set);
                        out.push('\n');
                        self.sets.push(set);
                    }
                }
            }
        }
        for block in func.blocks() {
            w!(out, "{}", self.b(block));
            if func.num_params(block) != 0 {
                out.push('(');
                for (i, param) in func.block_params(block).enumerate() {
                    w!(out, "{}{}:{}", if i == 0 { "" } else { ", " }, self.v(param), func.ty(param));
                }
                out.push(')');
            }
            out.push_str(":\n");
            for inst in func.block_insts(block).skip(func.num_params(block)) {
                out.push_str("  ");
                self.inst(out, inst);
                let va = func.inst_va(inst);
                if va != SYNTHETIC {
                    w!(out, " ; @{va}");
                }
                out.push('\n');
            }
        }
        out.push_str("}\n");
    }

    fn reg_set(&self, out: &mut String, set: RegSet) {
        out.push('{');
        for (i, reg) in set.iter().enumerate() {
            w!(out, "{}{}", if i == 0 { "" } else { ", " }, self.isa.reg_name(reg));
        }
        out.push('}');
    }

    fn mnemonic(&self, out: &mut String, data: &InstData) {
        let kind = data.sub.kind();
        let kind_name = match data.op.sub_kind() {
            SubKind::None => None,
            SubKind::IntCC => Some(data.int_cc().name()),
            SubKind::FloatCC => Some(data.float_cc().name()),
            SubKind::MinMax => Some(data.min_max_kind().name()),
            SubKind::Round => Some(data.round_mode().name()),
            SubKind::FToI => Some(FToIMode::from_raw(kind).map_or("?", FToIMode::name)),
            SubKind::Trap => Some(data.trap_kind().name()),
            SubKind::Undef => Some(data.undef_reason().name()),
        };
        match (data.op, kind_name) {
            // Integer comparisons are common enough to go by their predicate alone.
            (Op::ICmp, Some(name)) => out.push_str(name),
            (op, Some(name)) => {
                w!(out, "{}.{name}", op.name());
            }
            (op, None) => out.push_str(op.name()),
        }
        if !data.lane().is_scalar() {
            w!(out, ".x{}", data.lane().bits());
        }
    }

    fn inst(&self, out: &mut String, inst: Inst) {
        let func = self.func;
        let data = func.inst(inst);
        let op = data.op;
        if !data.ty.is_void() {
            w!(out, "{}:{} = ", self.v(inst), data.ty);
        } else if matches!(op, Op::Call | Op::Unknown | Op::Intrinsic) {
            w!(out, "{} = ", self.v(inst));
        }
        self.mnemonic(out, data);
        let args = func.args(inst);
        let list = |out: &mut String, values: &[Inst]| {
            for (i, &value) in values.iter().enumerate() {
                w!(out, "{}{}", if i == 0 { "" } else { ", " }, self.v(value));
            }
        };
        match op {
            Op::Const | Op::ConstWide => {
                if let Some(value) = func.const_value(inst) {
                    w!(out, " {value}");
                }
            }
            Op::GetReg | Op::EntryReg => {
                w!(out, " {}", self.isa.reg_name(data.reg()));
            }
            Op::Undef if data.undef_reason() == UndefReason::Clobber => {
                w!(out, " {}", self.isa.reg_name(data.reg()));
            }
            Op::SetReg => {
                w!(out, " {}, {}", self.isa.reg_name(data.reg()), self.v(args[0]));
            }
            Op::CallDef | Op::EffectDef => {
                w!(out, " {}, {}", self.v(args[0]), self.isa.reg_name(data.reg()));
            }
            Op::Extract | Op::Insert | Op::Result => {
                out.push(' ');
                list(out, args);
                w!(out, ", {}", data.aux());
            }
            Op::Shuffle => {
                out.push(' ');
                list(out, args);
                out.push_str(", [");
                for (i, &index) in func.shuffle_table(inst).iter().enumerate() {
                    out.push_str(if i == 0 { "" } else { ", " });
                    if index == 0xff {
                        out.push('z');
                    } else {
                        w!(out, "{index}");
                    }
                }
                out.push(']');
            }
            Op::Intrinsic => {
                let name = self.isa.intrinsics.get(data.aux() as usize).map_or("?", |desc| desc.name);
                w!(out, " {name}(");
                list(out, args);
                out.push(')');
            }
            Op::Call | Op::Unknown | Op::Return | Op::TailCall | Op::IndirectJump => {
                self.site_inst(out, inst)
            }
            Op::Jump | Op::Branch | Op::Switch => {
                if let Some(&first) = args.first() {
                    w!(out, " {},", self.v(first));
                }
                let edges = func.succ_edges(inst);
                let last = edges.len().saturating_sub(1);
                for (i, edge) in edges.enumerate() {
                    out.push_str(if i == 0 { " " } else { ", " });
                    if op == Op::Switch {
                        if i == last {
                            out.push_str("default => ");
                        } else {
                            w!(out, "{} => ", func.edge(edge).case);
                        }
                    }
                    self.edge(out, edge);
                }
            }
            _ => {
                if !args.is_empty() {
                    out.push(' ');
                    list(out, args);
                }
            }
        }
    }

    fn edge(&self, out: &mut String, edge: Edge) {
        w!(out, "{}", self.b(self.func.edge_target(edge)));
        let args = self.func.edge_args(edge);
        if !args.is_empty() {
            out.push('(');
            for (i, &arg) in args.iter().enumerate() {
                w!(out, "{}{}", if i == 0 { "" } else { ", " }, self.v(arg));
            }
            out.push(')');
        }
    }

    fn site_inst(&self, out: &mut String, inst: Inst) {
        let func = self.func;
        let data = func.inst(inst);
        let site_id = data.site();
        let site = func.site(site_id);
        let args = func.args(inst);
        let has_target = matches!(data.op, Op::Call | Op::TailCall | Op::IndirectJump);
        let fixed = usize::from(has_target);
        if has_target && let Some(&target) = args.first() {
            w!(out, " {}", self.v(target));
        }
        if data.op == Op::Unknown {
            w!(out, " {} mem={}", site.reason, site.mem);
        }
        if let Some(direct) = site.target {
            w!(out, " direct={direct}");
        }
        if site.return_pop != 0 {
            w!(out, " pop={}", site.return_pop);
        }
        if site.noreturn {
            out.push_str(" noreturn");
        }
        if data.op == Op::Call && site.mem != MemEffect::ReadWrite {
            w!(out, " mem={}", site.mem);
        }
        out.push_str(" [");
        let reads = func.site_reads(site_id);
        let snapshot = args.get(fixed..).unwrap_or(&[]);
        for (i, &reg) in reads.iter().enumerate() {
            w!(out, "{}{}", if i == 0 { "" } else { ", " }, self.isa.reg_name(reg));
            if let Some(&value) = snapshot.get(i) {
                w!(out, "={}", self.v(value));
            }
        }
        out.push(']');
        if matches!(data.op, Op::Call | Op::Unknown) {
            out.push_str(" -> ");
            self.named_set(out, site.writes);
            if !site.clobbers.is_empty() {
                out.push_str(" clobbers ");
                self.named_set(out, site.clobbers);
            }
        }
    }

    /// A register set by its name when it has one, else written out.
    fn named_set(&self, out: &mut String, set: RegSet) {
        match self.sets.iter().position(|named| *named == set) {
            Some(index) => {
                w!(out, "s{index}");
            }
            None => self.reg_set(out, set),
        }
    }
}

// ---------------------------------------------------------------- parser

/// A parse error: where, and what was expected there.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParseError {
    /// 1-based line.
    pub line: u32,
    /// 1-based column (in bytes).
    pub column: u32,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}, column {}: {}", self.line, self.column, self.message)
    }
}

impl std::error::Error for ParseError {}

/// Parses the text form of one function for instruction set `isa`.
pub fn parse(text: &str, isa: &'static IsaDesc) -> Result<Function, ParseError> {
    let mut func = Function::new(isa);
    parse_into(text, isa, &mut func)?;
    Ok(func)
}

/// Like [`parse`], reusing the allocations of `func`. On error `func` is left in an unspecified
/// (but safe) state.
pub fn parse_into(text: &str, isa: &'static IsaDesc, func: &mut Function) -> Result<(), ParseError> {
    func.reset(isa);
    Parser::new(text, isa, func).function()
}

/// A cursor over one line.
#[derive(Clone, Copy)]
struct Cursor<'t> {
    text: &'t str,
    line: u32,
    pos: usize,
}

type Res<T> = Result<T, ParseError>;

impl<'t> Cursor<'t> {
    /// An error at the next token (or at the end of the line when there is none).
    fn error<T>(&self, message: impl Into<String>) -> Res<T> {
        let rest = self.rest();
        let blanks = rest.len() - rest.trim_start_matches([' ', '\t', '\r']).len();
        Err(ParseError { line: self.line, column: (self.pos + blanks) as u32 + 1, message: message.into() })
    }

    fn rest(&self) -> &'t str {
        &self.text[self.pos..]
    }

    fn skip_ws(&mut self) {
        self.pos += self.rest().len() - self.rest().trim_start_matches([' ', '\t', '\r']).len();
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.rest().bytes().next()
    }

    /// What is at the cursor, for error messages.
    fn found(&mut self) -> String {
        self.skip_ws();
        let rest = self.rest();
        if rest.is_empty() || rest.starts_with(';') {
            return "end of line".to_owned();
        }
        const DELIMITERS: &str = ",()[]{}:=;";
        let first = rest.chars().next().map_or(1, char::len_utf8);
        let end = if rest.starts_with(|c: char| DELIMITERS.contains(c)) {
            first
        } else {
            rest.find(|c: char| c.is_whitespace() || DELIMITERS.contains(c)).unwrap_or(rest.len())
        };
        format!("`{}`", &rest[..end])
    }

    fn expected<T>(&mut self, what: &str) -> Res<T> {
        let found = self.found();
        self.error(format!("expected {what}, found {found}"))
    }

    fn eat(&mut self, token: &str) -> bool {
        self.skip_ws();
        let hit = self.rest().starts_with(token);
        if hit {
            self.pos += token.len();
        }
        hit
    }

    fn expect(&mut self, token: &str) -> Res<()> {
        if self.eat(token) { Ok(()) } else { self.expected(&format!("`{token}`")) }
    }

    /// An identifier: letters, digits, `_` and `.`, not starting with a digit.
    fn ident(&mut self) -> Option<&'t str> {
        self.skip_ws();
        let rest = self.rest();
        let len =
            rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')).unwrap_or(rest.len());
        if len == 0 || rest.as_bytes()[0].is_ascii_digit() {
            return None;
        }
        self.pos += len;
        Some(&rest[..len])
    }

    /// An isa name: an identifier that may also contain `-` (`x86-64`).
    fn isa_name(&mut self) -> Option<&'t str> {
        self.skip_ws();
        let rest = self.rest();
        let len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-'))
            .unwrap_or(rest.len());
        if len == 0 {
            return None;
        }
        self.pos += len;
        Some(&rest[..len])
    }

    /// Consumes `word` when it is the next identifier.
    fn eat_word(&mut self, word: &str) -> bool {
        let saved = self.pos;
        if self.ident() == Some(word) {
            return true;
        }
        self.pos = saved;
        false
    }

    /// A decimal or `0x` hexadecimal number as little-endian limbs (at most 512 bits).
    fn limbs(&mut self) -> Res<[u64; 8]> {
        self.skip_ws();
        let rest = self.rest();
        let mut limbs = [0u64; 8];
        if let Some(hex) = rest.strip_prefix("0x") {
            let len = hex.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(hex.len());
            if len == 0 {
                return self.expected("a number");
            }
            if hex[..len].trim_start_matches('0').len() > 128 {
                return self.error("number wider than 512 bits");
            }
            for (i, digit) in hex[..len].bytes().rev().enumerate().take(128) {
                limbs[i / 16] |= u64::from((digit as char).to_digit(16).unwrap_or(0)) << (i % 16 * 4);
            }
            self.pos += 2 + len;
            return Ok(limbs);
        }
        let len = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        if len == 0 {
            return self.expected("a number");
        }
        match rest[..len].parse::<u64>() {
            Ok(value) => limbs[0] = value,
            Err(_) => {
                return self.error("decimal number does not fit 64 bits (write wide numbers in hexadecimal)");
            }
        }
        self.pos += len;
        Ok(limbs)
    }

    fn number(&mut self, what: &str) -> Res<u64> {
        self.skip_ws();
        if !self.rest().starts_with(|c: char| c.is_ascii_digit()) {
            return self.expected(what);
        }
        let start = *self;
        let limbs = self.limbs()?;
        if limbs[1..].iter().any(|&limb| limb != 0) {
            return start.error(format!("{what} does not fit 64 bits"));
        }
        Ok(limbs[0])
    }

    fn u32(&mut self, what: &str) -> Res<u32> {
        let start = *self;
        let value = self.number(what)?;
        u32::try_from(value).or_else(|_| start.error(format!("{what} is out of range")))
    }

    /// `<prefix><digits>`, e.g. `v12` or `b3`: the number.
    fn numbered(&mut self, prefix: char, what: &str) -> Res<u32> {
        self.skip_ws();
        let rest = self.rest();
        let digits = rest.strip_prefix(prefix).unwrap_or("");
        let len = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
        let boundary = digits[len..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
        match digits[..len].parse::<u32>() {
            Ok(number) if !boundary => {
                self.pos += 1 + len;
                Ok(number)
            }
            _ => self.expected(what),
        }
    }

    fn ty(&mut self) -> Res<Ty> {
        let start = *self;
        let bits = self.u32("a type (a bit width)")?;
        Ty::new(bits).map_or_else(|| start.error("type width must be between 1 and 512"), Ok)
    }

    /// The end of the meaningful part of the line: an optional `; @0x..` provenance comment.
    fn finish(&mut self) -> Res<Va> {
        self.skip_ws();
        if self.rest().is_empty() {
            return Ok(SYNTHETIC);
        }
        if !self.eat(";") {
            return self.expected("end of line");
        }
        if self.eat("@") {
            let start = *self;
            return match self.number("an address") {
                Ok(va) => Ok(Va(va)),
                Err(_) => start.error("expected an address after `@`"),
            };
        }
        Ok(SYNTHETIC)
    }

    fn is_blank(&mut self) -> bool {
        self.skip_ws();
        self.rest().is_empty() || self.rest().starts_with(';')
    }
}

struct EdgeSpec {
    target: Block,
    case: u64,
    args_start: usize,
    args_len: usize,
}

struct Parser<'t, 'f> {
    lines: Vec<Cursor<'t>>,
    isa: &'static IsaDesc,
    func: &'f mut Function,
    /// Text value number -> instruction id, from the pre-pass.
    values: Vec<Inst>,
    /// Text block number -> block id.
    blocks: Vec<Block>,
    sets: Vec<(u32, RegSet)>,
    args: Vec<Inst>,
    regs: Vec<RegId>,
    edge_args: Vec<Inst>,
}

impl<'t, 'f> Parser<'t, 'f> {
    fn new(text: &'t str, isa: &'static IsaDesc, func: &'f mut Function) -> Self {
        let lines =
            text.lines().enumerate().map(|(i, line)| Cursor { text: line, line: i as u32 + 1, pos: 0 });
        Parser {
            lines: lines.collect(),
            isa,
            func,
            values: Vec::new(),
            blocks: Vec::new(),
            sets: Vec::new(),
            args: Vec::new(),
            regs: Vec::new(),
            edge_args: Vec::new(),
        }
    }

    fn function(&mut self) -> Res<()> {
        let mut index = 0;
        let end_of_input = Cursor { text: "", line: self.lines.len() as u32 + 1, pos: 0 };
        // Header.
        let mut entry_name = None;
        loop {
            let Some(&line) = self.lines.get(index) else {
                return end_of_input.error("expected `func`, found end of input");
            };
            index += 1;
            let mut cur = line;
            if cur.is_blank() {
                continue;
            }
            if !cur.eat_word("func") {
                return cur.expected("`func`");
            }
            cur.expect("@")?;
            self.func.va = Va(cur.number("the function address")?);
            if !cur.eat_word("isa") {
                return cur.expected("`isa=<name>`");
            }
            cur.expect("=")?;
            let at = cur;
            match cur.isa_name() {
                Some(name) if name == self.isa.name => {}
                Some(name) => {
                    return at.error(format!(
                        "the function is for isa `{name}`, the parser was given `{}`",
                        self.isa.name
                    ));
                }
                None => return cur.expected("an isa name"),
            }
            if !cur.eat_word("form") {
                return cur.expected("`form=reg` or `form=ssa`");
            }
            cur.expect("=")?;
            let mut at = cur;
            self.func.form = match cur.ident() {
                Some("reg") => Form::Register,
                Some("ssa") => Form::Ssa,
                _ => return at.expected("`reg` or `ssa`"),
            };
            if cur.eat_word("entry") {
                cur.expect("=")?;
                entry_name = Some((cur, cur.numbered('b', "a block (`b<number>`)")?));
            }
            cur.expect("{")?;
            cur.finish()?;
            break;
        }
        let body_start = index;
        self.pre_pass(body_start)?;

        let mut current: Option<Block> = None;
        let mut next_block = 0;
        let mut closed = false;
        for index in body_start..self.lines.len() {
            let mut cur = self.lines[index];
            if cur.is_blank() {
                continue;
            }
            if closed {
                return cur.expected("end of input after `}`");
            }
            if cur.eat("}") {
                cur.finish()?;
                closed = true;
            } else if cur.eat_word("set") {
                self.set_line(cur)?;
            } else if is_block_header(cur) {
                let block = Block::from_u32(next_block);
                next_block += 1;
                current = Some(block);
                self.block_header(cur, block)?;
            } else {
                let Some(block) = current else { return cur.expected("a block header (`b<number>:`)") };
                self.inst_line(cur, block)?;
            }
        }
        if !closed {
            return end_of_input.error("expected `}`, found end of input");
        }
        if let Some((at, name)) = entry_name {
            match self.blocks.get(name as usize).copied().filter(|block| block.is_some()) {
                Some(block) => self.func.set_entry(block),
                None => return at.error(format!("entry block `b{name}` is not defined")),
            }
        }
        Ok(())
    }

    /// Assigns ids to every block and instruction in text order, so that the main pass can
    /// resolve references to values and blocks defined further down.
    fn pre_pass(&mut self, body_start: usize) -> Res<()> {
        let mut next_inst = 0u32;
        let define = |values: &mut Vec<Inst>, at: Cursor<'t>, number: u32, next_inst: u32| -> Res<()> {
            let slot = number as usize;
            if slot >= values.len() {
                if slot > 16 * 1024 * 1024 {
                    return at.error("value number too large");
                }
                values.resize(slot + 1, Inst::NONE);
            }
            if values[slot].is_some() {
                return at.error(format!("value `v{number}` is defined twice"));
            }
            values[slot] = Inst::from_u32(next_inst);
            Ok(())
        };
        for index in body_start..self.lines.len() {
            let mut cur = self.lines[index];
            if cur.is_blank() || cur.peek() == Some(b'}') || cur.clone().eat_word("set") {
                continue;
            }
            if is_block_header(cur) {
                let at = cur;
                let number = cur.numbered('b', "a block")? as usize;
                if number >= self.blocks.len() {
                    if number > 16 * 1024 * 1024 {
                        return at.error("block number too large");
                    }
                    self.blocks.resize(number + 1, Block::NONE);
                }
                if self.blocks[number].is_some() {
                    return at.error(format!("block `b{number}` is defined twice"));
                }
                self.blocks[number] = self.func.add_block();
                if cur.eat("(") {
                    while !cur.eat(")") {
                        let at = cur;
                        let number = cur.numbered('v', "a parameter (`v<number>:<type>`)")?;
                        define(&mut self.values, at, number, next_inst)?;
                        next_inst += 1;
                        cur.expect(":")?;
                        cur.ty()?;
                        if !cur.eat(",") && cur.peek() != Some(b')') {
                            return cur.expected("`,` or `)`");
                        }
                    }
                }
                continue;
            }
            // An instruction line: `v<n>[:<ty>] = ...` defines a name, anything else does not.
            let at = cur;
            let mut probe = cur;
            if let Ok(number) = probe.numbered('v', "")
                && (probe.eat(":") || probe.eat("="))
            {
                define(&mut self.values, at, number, next_inst)?;
            }
            next_inst += 1;
        }
        Ok(())
    }

    fn set_line(&mut self, mut cur: Cursor<'t>) -> Res<()> {
        let at = cur;
        let number = cur.numbered('s', "a set name (`s<number>`)")?;
        if self.sets.iter().any(|&(n, _)| n == number) {
            return at.error(format!("set `s{number}` is defined twice"));
        }
        cur.expect("=")?;
        let set = self.reg_set(&mut cur)?;
        cur.finish()?;
        self.sets.push((number, set));
        Ok(())
    }

    fn reg(&self, cur: &mut Cursor<'t>) -> Res<RegId> {
        let at = *cur;
        let Some(name) = cur.ident() else { return cur.expected("a register name") };
        self.isa.reg_by_name(name).map_or_else(|| at.error(format!("unknown register `{name}`")), Ok)
    }

    fn reg_set(&self, cur: &mut Cursor<'t>) -> Res<RegSet> {
        cur.expect("{")?;
        let mut set = RegSet::EMPTY;
        while !cur.eat("}") {
            set.insert(self.reg(cur)?);
            if !cur.eat(",") && cur.peek() != Some(b'}') {
                return cur.expected("`,` or `}`");
            }
        }
        Ok(set)
    }

    /// `{...}` or the name of a set defined by a `set` line.
    fn named_set(&self, cur: &mut Cursor<'t>) -> Res<RegSet> {
        if cur.peek() == Some(b'{') {
            return self.reg_set(cur);
        }
        let at = *cur;
        let number = cur.numbered('s', "a register set (`{...}` or `s<number>`)")?;
        match self.sets.iter().find(|&&(n, _)| n == number) {
            Some(&(_, set)) => Ok(set),
            None => at.error(format!("set `s{number}` is not defined")),
        }
    }

    fn value(&self, cur: &mut Cursor<'t>) -> Res<Inst> {
        let at = *cur;
        let number = cur.numbered('v', "a value (`v<number>`)")?;
        match self.values.get(number as usize).copied().filter(|inst| inst.is_some()) {
            Some(inst) => Ok(inst),
            None => at.error(format!("value `v{number}` is not defined")),
        }
    }

    fn block(&self, cur: &mut Cursor<'t>) -> Res<Block> {
        let at = *cur;
        let number = cur.numbered('b', "a block (`b<number>`)")?;
        match self.blocks.get(number as usize).copied().filter(|block| block.is_some()) {
            Some(block) => Ok(block),
            None => at.error(format!("block `b{number}` is not defined")),
        }
    }

    fn block_header(&mut self, mut cur: Cursor<'t>, block: Block) -> Res<()> {
        cur.numbered('b', "a block")?;
        if cur.eat("(") {
            while !cur.eat(")") {
                cur.numbered('v', "a parameter")?;
                cur.expect(":")?;
                let ty = cur.ty()?;
                self.func.add_param(block, ty);
                cur.eat(",");
            }
        }
        cur.expect(":")?;
        cur.finish()?;
        Ok(())
    }

    /// `[b<n>[(args)]]`, appended to `edge_args`/`specs`.
    fn edge(&mut self, cur: &mut Cursor<'t>, case: u64, specs: &mut Vec<EdgeSpec>) -> Res<()> {
        let target = self.block(cur)?;
        let args_start = self.edge_args.len();
        if cur.eat("(") {
            while !cur.eat(")") {
                let value = self.value(cur)?;
                self.edge_args.push(value);
                if !cur.eat(",") && cur.peek() != Some(b')') {
                    return cur.expected("`,` or `)`");
                }
            }
        }
        specs.push(EdgeSpec { target, case, args_start, args_len: self.edge_args.len() - args_start });
        Ok(())
    }

    fn make_edges(&mut self, specs: &[EdgeSpec]) -> Edge {
        let first = self.func.new_edge(
            specs[0].target,
            specs[0].case,
            &self.edge_args[specs[0].args_start..][..specs[0].args_len],
        );
        for spec in &specs[1..] {
            self.func.new_edge(spec.target, spec.case, &self.edge_args[spec.args_start..][..spec.args_len]);
        }
        first
    }

    fn inst_line(&mut self, mut cur: Cursor<'t>, block: Block) -> Res<()> {
        // Optional `v<n>[:<ty>] =`.
        let mut ty = Ty::VOID;
        let mut named = false;
        let mut probe = cur;
        if probe.numbered('v', "").is_ok() {
            let mut typed = false;
            let mut probe_ty = Ty::VOID;
            let after_name = probe;
            if probe.eat(":") {
                probe_ty = probe.ty()?;
                typed = true;
            }
            if probe.eat("=") {
                (cur, ty, named) = (probe, probe_ty, true);
            } else if typed {
                return probe.expected("`=`");
            } else {
                let mut at = after_name;
                return at.expected("`:<type> =` or `=` after the value name");
            }
        }
        let at = cur;
        let Some(mnemonic) = cur.ident() else { return cur.expected("an instruction") };
        let (op, sub) = match parse_mnemonic(mnemonic) {
            Ok(parsed) => parsed,
            Err(message) => return at.error(message),
        };
        if op.is_void() && !ty.is_void() {
            return at.error(format!("`{}` produces no value but the line gives it a type", op.name()));
        }
        if !op.is_void() && ty.is_void() {
            let hint = if named {
                "the value name needs `:<type>`"
            } else {
                "the line must start with `v<number>:<type> =`"
            };
            return at.error(format!("`{}` produces a value: {hint}", op.name()));
        }
        let data = self.operands(&mut cur, op, sub, ty)?;
        let va = cur.finish()?;
        self.func.push_inst(block, data, va);
        Ok(())
    }

    /// Comma-separated values into `self.args`, exactly `count` of them.
    fn values(&mut self, cur: &mut Cursor<'t>, count: usize) -> Res<()> {
        self.args.clear();
        for i in 0..count {
            if i != 0 {
                cur.expect(",")?;
            }
            let value = self.value(cur)?;
            self.args.push(value);
        }
        Ok(())
    }

    fn operands(&mut self, cur: &mut Cursor<'t>, op: Op, sub: Sub, ty: Ty) -> Res<InstData> {
        let fixed = |args: &[Inst], aux: u32| match *args {
            [a] => InstData::unary(op, sub, ty, a, aux),
            [a, b] => InstData::binary(op, sub, ty, a, b, aux),
            [a, b, c] => InstData::ternary(op, sub, ty, a, b, c),
            _ => InstData::nullary(op, sub, ty, aux),
        };
        Ok(match op {
            Op::Const => {
                let at = *cur;
                let value = Value::from_limbs(Ty::I512, &cur.limbs()?);
                if value.zext(ty).zext(Ty::I512) != value {
                    return at.error(format!("constant does not fit {} bits", ty.bits()));
                }
                self.func.const_data(&value.zext(ty))
            }
            Op::GetReg | Op::EntryReg => InstData::nullary(op, sub, ty, u32::from(self.reg(cur)?.0)),
            Op::Undef if sub.kind() == UndefReason::Clobber as u8 => {
                InstData::nullary(op, sub, ty, u32::from(self.reg(cur)?.0))
            }
            Op::SetReg => {
                let reg = self.reg(cur)?;
                cur.expect(",")?;
                InstData::unary(op, sub, ty, self.value(cur)?, u32::from(reg.0))
            }
            Op::CallDef | Op::EffectDef => {
                let parent = self.value(cur)?;
                cur.expect(",")?;
                InstData::unary(op, sub, ty, parent, u32::from(self.reg(cur)?.0))
            }
            Op::Extract | Op::Insert | Op::Result => {
                self.values(cur, if op == Op::Insert { 2 } else { 1 })?;
                cur.expect(",")?;
                let aux = cur.u32(if op == Op::Result { "a result index" } else { "a bit offset" })?;
                fixed(&self.args, aux)
            }
            Op::Shuffle => {
                self.values(cur, 2)?;
                cur.expect(",")?;
                let table_start = *cur;
                cur.expect("[")?;
                let mut table = Vec::new();
                while !cur.eat("]") {
                    if cur.eat_word("z") {
                        table.push(0xff);
                    } else {
                        let at = *cur;
                        let index = cur.u32("a lane index or `z`")?;
                        if index >= 0xff {
                            return at.error("lane index out of range");
                        }
                        table.push(index as u8);
                    }
                    if !cur.eat(",") && cur.peek() != Some(b']') {
                        return cur.expected("`,` or `]`");
                    }
                }
                let lanes = if sub.lane().is_scalar() { 0 } else { ty.bits() / sub.lane().bits() };
                if table.len() != lanes as usize {
                    let entries = table.len();
                    return table_start.error(format!(
                        "the shuffle table has {entries} entries, the result has {lanes} lanes"
                    ));
                }
                let index = self.func.new_shuffle_table(&table);
                fixed(&self.args, index)
            }
            Op::Intrinsic => {
                let at = *cur;
                let Some(name) = cur.ident() else { return cur.expected("an intrinsic name") };
                let Some(id) = self.isa.intrinsic_by_name(name) else {
                    return at.error(format!("unknown intrinsic `{name}`"));
                };
                cur.expect("(")?;
                self.args.clear();
                while !cur.eat(")") {
                    let value = self.value(cur)?;
                    self.args.push(value);
                    if !cur.eat(",") && cur.peek() != Some(b')') {
                        return cur.expected("`,` or `)`");
                    }
                }
                self.func.variadic(op, sub, ty, &self.args, &[], id)
            }
            Op::Call | Op::Unknown | Op::Return | Op::TailCall | Op::IndirectJump => {
                self.site_operands(cur, op, sub)?
            }
            Op::Jump => {
                self.edge_args.clear();
                let mut specs = Vec::new();
                self.edge(cur, 0, &mut specs)?;
                Function::jump_data(self.make_edges(&specs))
            }
            Op::Branch => {
                let cond = self.value(cur)?;
                self.edge_args.clear();
                let mut specs = Vec::new();
                cur.expect(",")?;
                self.edge(cur, 0, &mut specs)?;
                cur.expect(",")?;
                self.edge(cur, 0, &mut specs)?;
                Function::branch_data(cond, self.make_edges(&specs))
            }
            Op::Switch => {
                let selector = self.value(cur)?;
                self.edge_args.clear();
                let mut specs = Vec::new();
                loop {
                    cur.expect(",")?;
                    if cur.eat_word("default") {
                        cur.expect("=>")?;
                        self.edge(cur, 0, &mut specs)?;
                        break;
                    }
                    let case = cur.number("a case value or `default`")?;
                    cur.expect("=>")?;
                    self.edge(cur, case, &mut specs)?;
                }
                Function::switch_data(selector, self.make_edges(&specs), specs.len() as u32)
            }
            Op::Nop | Op::ConstWide | Op::Param => {
                return cur.error(format!("`{}` cannot be written as an instruction", op.name()));
            }
            _ => match op.shape() {
                Shape::Fixed(count) => {
                    self.values(cur, count as usize)?;
                    fixed(&self.args, 0)
                }
                _ => InstData::nullary(op, sub, ty, 0),
            },
        })
    }

    fn site_operands(&mut self, cur: &mut Cursor<'t>, op: Op, sub: Sub) -> Res<InstData> {
        let has_target = matches!(op, Op::Call | Op::TailCall | Op::IndirectJump);
        let target = if has_target { Some(self.value(cur)?) } else { None };
        let mut site = match op {
            Op::Call => SiteData::call(None, false, RegSet::EMPTY),
            Op::Unknown => {
                let at = *cur;
                let reason = cur.ident().and_then(UnknownReason::from_name);
                let Some(reason) = reason else {
                    return at.error("expected the reason of the unknown effect (unlifted, syscall, privileged, io, other)");
                };
                SiteData::unknown(reason, MemEffect::ReadWrite, RegSet::EMPTY)
            }
            _ => SiteData::exit(None),
        };
        loop {
            if cur.eat_word("direct") {
                cur.expect("=")?;
                site.target = Some(Va(cur.number("an address")?));
            } else if op == Op::Return && cur.eat_word("pop") {
                cur.expect("=")?;
                let at = *cur;
                let Ok(pop) = u16::try_from(cur.number("return cleanup bytes")?) else {
                    return at.error("return cleanup exceeds 16 bits");
                };
                site.return_pop = pop;
            } else if cur.eat_word("noreturn") {
                site.noreturn = true;
            } else if cur.eat_word("mem") {
                cur.expect("=")?;
                let at = *cur;
                let mem = cur.ident().and_then(MemEffect::from_name);
                let Some(mem) = mem else { return at.error("expected `none`, `read` or `rw`") };
                site.mem = mem;
            } else {
                break;
            }
        }
        if !cur.eat("[") {
            return cur.expected("`[` (the register read list)");
        }
        self.regs.clear();
        self.args.clear();
        while !cur.eat("]") {
            let at = *cur;
            let reg = self.reg(cur)?;
            if cur.eat("=") {
                let value = self.value(cur)?;
                self.args.push(value);
            }
            self.regs.push(reg);
            if !self.args.is_empty() && self.args.len() != self.regs.len() {
                return at.error("either every register of the list has a value (`reg=v<n>`) or none has");
            }
            if !cur.eat(",") && cur.peek() != Some(b']') {
                return cur.expected("`,` or `]`");
            }
        }
        if matches!(op, Op::Call | Op::Unknown) {
            cur.expect("->")?;
            site.writes = self.named_set(cur)?;
            if cur.eat_word("clobbers") {
                site.clobbers = self.named_set(cur)?;
            }
        }
        let site = self.func.new_site(site, &self.regs);
        let head: &[Inst] = target.as_slice();
        Ok(self.func.variadic(op, sub, Ty::VOID, head, &self.args, site.as_u32()))
    }
}

/// `b<digits>` followed by `(` or `:`.
fn is_block_header(mut cur: Cursor<'_>) -> bool {
    cur.numbered('b', "").is_ok() && matches!(cur.peek(), Some(b'(' | b':'))
}

/// Splits `name[.kind][.x<lane>]` into the op and its sub byte.
fn parse_mnemonic(mnemonic: &str) -> Result<(Op, Sub), String> {
    let mut parts: Vec<&str> = mnemonic.split('.').collect();
    let mut lane = Lane::SCALAR;
    // `x86` (a min/max kind) is not a lane: only the six lane widths are.
    if let Some(last) = parts.last().copied().filter(|_| parts.len() > 1)
        && let Some(bits) = last.strip_prefix('x').and_then(|digits| digits.parse::<u32>().ok())
        && let Some(width) = Lane::from_bits(bits)
    {
        lane = width;
        parts.pop();
    }
    let head = parts[0];
    let kind_name = parts[1..].join(".");
    let named = Op::ALL
        .iter()
        .copied()
        .find(|op| op.name() == head && !matches!(op, Op::Nop | Op::ConstWide | Op::Param));
    let (op, kind_name) = match named {
        Some(op) => (op, kind_name),
        // A bare integer predicate is an `icmp`.
        None if IntCC::from_name(head).is_some() && kind_name.is_empty() => (Op::ICmp, head.to_owned()),
        None => return Err(format!("unknown instruction `{head}`")),
    };
    let kind = match op.sub_kind() {
        SubKind::None => kind_name.is_empty().then_some(0),
        SubKind::IntCC => IntCC::from_name(&kind_name).map(|k| k as u8),
        SubKind::FloatCC => FloatCC::from_name(&kind_name).map(|k| k as u8),
        SubKind::MinMax => MinMaxKind::from_name(&kind_name).map(|k| k as u8),
        SubKind::Round => RoundMode::from_name(&kind_name).map(|k| k as u8),
        SubKind::FToI => FToIMode::from_name(&kind_name).map(FToIMode::raw),
        SubKind::Trap => TrapKind::from_name(&kind_name).map(|k| k as u8),
        SubKind::Undef => UndefReason::from_name(&kind_name).map(|k| k as u8),
    };
    let Some(kind) = kind else {
        return Err(if op.sub_kind() == SubKind::None {
            format!("`{}` takes no `.{kind_name}` suffix", op.name())
        } else if kind_name.is_empty() {
            format!("`{}` needs a kind suffix (`{}.<kind>`)", op.name(), op.name())
        } else {
            format!("`{kind_name}` is not a kind of `{}`", op.name())
        });
    };
    if !lane.is_scalar() && !op.is_lane_capable() {
        return Err(format!("`{}` cannot be lane-wise", op.name()));
    }
    Ok((op, Sub::new(kind, lane)))
}
