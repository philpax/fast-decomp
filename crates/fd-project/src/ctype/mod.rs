//! The C type model of a project: the types `types.h` declares (structures, unions, enums,
//! typedefs, function-pointer types), the built-in names (`int32_t`, `DWORD`...), and layouts
//! on the image's ABI. `parse.rs` reads the dialect into a [`TypeStore`], `layout.rs` computes
//! sizes and offsets and the *leaves* a record's bytes are named by, `render.rs` writes the
//! byte-exact declarations the decompiled text relies on.

pub mod layout;
pub mod lex;
pub mod parse;
pub mod render;

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// A fast hash for the store's maps (type nodes, names): FxHash's multiply-rotate, fixed for
/// every run. The keys are the project's own text; the maps are never iterated.
#[derive(Default, Clone, Copy)]
pub struct FastHasher(u64);

impl Hasher for FastHasher {
    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_le_bytes(word));
        }
    }

    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0.rotate_left(5) ^ v).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }

    fn write_u8(&mut self, v: u8) {
        self.write_u64(u64::from(v));
    }

    fn write_u32(&mut self, v: u32) {
        self.write_u64(u64::from(v));
    }

    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

type Map<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;

pub use lex::Loc;

/// The C ABI that fixes the sizes of `long`, `wchar_t` and `long double`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abi {
    /// System V x86-64 (ELF): `long` 64 bits, `wchar_t` signed 32, `long double` x87 in 16 bytes.
    SysV,
    /// Windows x64 (PE): `long` 32 bits, `wchar_t` unsigned 16, `long double` is a `double`.
    Win64,
    /// System V i386 (ELF): ILP32, 4-byte scalar alignment, x87 in 12 bytes.
    SysV32,
    /// Microsoft x86 (PE): ILP32, 8-byte alignment for `double` and `long long`.
    Win32,
}

impl Abi {
    pub const fn long_bits(self) -> u16 {
        match self {
            Self::SysV => 64,
            Self::SysV32 | Self::Win32 | Self::Win64 => 32,
        }
    }

    pub const fn pointer_size(self) -> u32 {
        match self {
            Self::SysV32 | Self::Win32 => 4,
            Self::SysV | Self::Win64 => 8,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct TypeId(pub u32);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct RecordId(pub u32);
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct EnumId(pub u32);

/// One type node. Interned: equal nodes have equal ids.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Type {
    Void,
    Bool,
    Int {
        bits: u16,
        signed: bool,
    },
    /// 32, 64, or 80 (x87 extended, `long double` on System V).
    Float {
        bits: u16,
    },
    /// `is_const`: the pointee is `const` (kept for the spelling only).
    Pointer {
        to: TypeId,
        is_const: bool,
    },
    /// `count` `None`: an array of unknown length (`T x[]`).
    Array {
        of: TypeId,
        count: Option<u64>,
    },
    Record(RecordId),
    Enum(EnumId),
    /// A typedef or a built-in name over a type: keeps the name it is spelled with.
    Named {
        name: String,
        to: TypeId,
    },
    Function {
        ret: TypeId,
        params: Vec<TypeId>,
        variadic: bool,
    },
}

/// What the bytes of a value are, for the text and the layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scalar {
    Int { bits: u16, signed: bool },
    Float { bits: u16 },
    Bool,
    Pointer,
    Enum(EnumId),
}

/// Where a member or a declaration was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// `types.h`, at this place.
    Header(Loc),
    /// A `field` record of `annotations.jsonl`, at this line.
    Field(u32),
}

impl Origin {
    pub fn describe(self) -> String {
        match self {
            Origin::Header(loc) => format!("types.h:{}:{}", loc.line, loc.column),
            Origin::Field(line) => format!("annotations.jsonl:{line}"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Member {
    /// `None`: an anonymous structure or union whose members belong to the enclosing record.
    pub name: Option<String>,
    pub ty: TypeId,
    /// Byte offset in the record (set by the layout).
    pub offset: u64,
    /// Written with `@ offset` (or by a field record).
    pub explicit: Option<u64>,
    pub origin: Origin,
    /// A field record's comment.
    pub comment: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Record {
    /// The tag as written (`Player`, `Godot::Node`); empty for an anonymous record.
    pub name: String,
    pub is_union: bool,
    pub members: Vec<Member>,
    /// Where its body was written; `None`: only declared, or known from field records only.
    pub defined: Option<Loc>,
    /// Known from field records alone (no body in `types.h`): its size is unknown.
    pub from_fields: bool,
    /// `@size(N)`.
    pub declared_size: Option<u64>,
    pub packed: bool,
    pub aligned: Option<u32>,
    /// Win32 `#pragma pack` setting at the definition (including the default).
    pub(crate) pack: Option<u32>,
    /// Alignment that a containing Win32 record may not reduce with `#pragma pack`.
    pub(crate) required_align: u32,
    /// Set by the layout: `None` when the size is unknown (declared only, or field records only).
    pub size: Option<u64>,
    pub align: u32,
    /// Where it was first named.
    pub first_seen: Loc,
}

#[derive(Clone, Debug)]
pub struct Enum {
    pub name: String,
    /// `@flags` (or `__attribute__((flag_enum))`): values print as `A | B`.
    pub flags: bool,
    /// The integer type the enum is stored as (`int` unless `: type` says otherwise).
    pub underlying: TypeId,
    pub values: Vec<(String, i128)>,
    pub defined: Option<Loc>,
}

/// An explicit Win32 calling convention on a project's function signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallingConvention {
    Cdecl,
    Stdcall,
    /// The signature lists the receiver pointer first; there is no implicit parameter.
    Thiscall,
    Fastcall,
}

impl CallingConvention {
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Cdecl => "__cdecl",
            Self::Stdcall => "__stdcall",
            Self::Thiscall => "__thiscall",
            Self::Fastcall => "__fastcall",
        }
    }
}

/// A parsed function prototype (a `sig` record).
#[derive(Clone, Debug)]
pub struct Signature {
    /// The function's name as written (`take_damage`, `Player::take_damage`).
    pub name: String,
    pub ret: TypeId,
    pub params: Vec<(Option<String>, TypeId)>,
    pub variadic: bool,
    pub convention: Option<CallingConvention>,
}

/// Every type of one project, on one ABI.
#[derive(Clone, Debug)]
pub struct TypeStore {
    pub abi: Abi,
    types: Vec<Type>,
    intern: Map<Type, TypeId>,
    pub records: Vec<Record>,
    record_names: Map<String, RecordId>,
    pub enums: Vec<Enum>,
    enum_names: Map<String, EnumId>,
    /// Typedef and built-in names → their `Named` type.
    names: Map<String, TypeId>,
    /// User typedefs, in the order they were declared (the built-ins are not listed).
    pub typedefs: Vec<(String, TypeId, Loc)>,
    /// Enumerator → (enum, value).
    constants: Map<String, (EnumId, i128)>,
    /// Leaves of each record, computed on first use (`layout::leaves`).
    pub(crate) leaf_cache: std::sync::OnceLock<Vec<Vec<layout::Leaf>>>,
}

/// The built-in type names: C's words, `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, and the
/// Windows names games use most. `long` and `wchar_t` depend on the ABI.
fn builtins(abi: Abi) -> Vec<(&'static str, Type)> {
    use Type::*;
    let int = |bits, signed| Int { bits, signed };
    let long = abi.long_bits();
    let win = matches!(abi, Abi::Win32 | Abi::Win64);
    let pointer_bits = (abi.pointer_size() * 8) as u16;
    let wchar = if win { int(16, false) } else { int(32, true) };
    let long_double = if win { Float { bits: 64 } } else { Float { bits: 80 } };
    vec![
        ("void", Void),
        ("_Bool", Bool),
        ("bool", Bool),
        ("char", int(8, true)),
        ("signed char", int(8, true)),
        ("unsigned char", int(8, false)),
        ("short", int(16, true)),
        ("unsigned short", int(16, false)),
        ("int", int(32, true)),
        ("unsigned int", int(32, false)),
        ("long", int(long, true)),
        ("unsigned long", int(long, false)),
        ("long long", int(64, true)),
        ("unsigned long long", int(64, false)),
        ("__int128", int(128, true)),
        ("unsigned __int128", int(128, false)),
        ("float", Float { bits: 32 }),
        ("double", Float { bits: 64 }),
        ("long double", long_double),
        ("int8_t", int(8, true)),
        ("int16_t", int(16, true)),
        ("int32_t", int(32, true)),
        ("int64_t", int(64, true)),
        ("uint8_t", int(8, false)),
        ("uint16_t", int(16, false)),
        ("uint32_t", int(32, false)),
        ("uint64_t", int(64, false)),
        ("int128_t", int(128, true)),
        ("uint128_t", int(128, false)),
        ("size_t", int(pointer_bits, false)),
        ("ssize_t", int(pointer_bits, true)),
        ("ptrdiff_t", int(pointer_bits, true)),
        ("intptr_t", int(pointer_bits, true)),
        ("uintptr_t", int(pointer_bits, false)),
        ("wchar_t", wchar),
        ("char16_t", int(16, false)),
        ("char32_t", int(32, false)),
        ("BYTE", int(8, false)),
        ("WORD", int(16, false)),
        ("DWORD", int(32, false)),
        ("QWORD", int(64, false)),
        ("DWORD64", int(64, false)),
        ("INT", int(32, true)),
        ("UINT", int(32, false)),
        ("LONG", int(32, true)),
        ("ULONG", int(32, false)),
        ("LONGLONG", int(64, true)),
        ("ULONGLONG", int(64, false)),
        ("BOOL", int(32, true)),
        ("BOOLEAN", int(8, false)),
        ("SIZE_T", int(pointer_bits, false)),
        ("WCHAR", int(16, false)),
    ]
}

/// Names a `types.h` may not define: what the decompiled text declares itself.
pub fn reserved_type_name(name: &str) -> bool {
    let generated = |prefix: &str| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit() || c == '_'))
    };
    generated("s_")
        || generated("class_")
        || name.starts_with("fd_")
        || name.starts_with("FD_")
        || name.starts_with("fdp_")
        || name.ends_with("_vtbl")
        || matches!(name, "fn_t" | "v128_t" | "v256_t" | "v512_t" | "__regs_t")
        || name.strip_suffix("_u").is_some_and(|base| {
            matches!(
                base,
                "uint16" | "uint32" | "uint64" | "uint128" | "int16" | "int32" | "int64" | "float" | "double"
            ) || base.starts_with("uint") && base.ends_with("_t")
                || base.starts_with("int") && base.ends_with("_t")
        })
}

impl TypeStore {
    pub fn new(abi: Abi) -> TypeStore {
        let mut store = TypeStore {
            abi,
            types: Vec::new(),
            intern: Map::default(),
            records: Vec::new(),
            record_names: Map::default(),
            enums: Vec::new(),
            enum_names: Map::default(),
            names: Map::default(),
            typedefs: Vec::new(),
            constants: Map::default(),
            leaf_cache: std::sync::OnceLock::new(),
        };
        for (name, ty) in builtins(abi) {
            let to = store.intern(ty);
            let named = store.intern(Type::Named { name: name.to_string(), to });
            store.names.insert(name.to_string(), named);
        }
        store
    }

    pub fn intern(&mut self, ty: Type) -> TypeId {
        if let Some(&id) = self.intern.get(&ty) {
            return id;
        }
        let id = TypeId(self.types.len() as u32);
        self.types.push(ty.clone());
        self.intern.insert(ty, id);
        id
    }

    pub fn get(&self, id: TypeId) -> &Type {
        self.types.get(id.0 as usize).unwrap_or(&Type::Void)
    }

    /// The type a typedef or built-in name stands for (its `Named` node).
    pub fn named(&self, name: &str) -> Option<TypeId> {
        self.names.get(name).copied()
    }

    pub fn is_builtin(&self, name: &str) -> bool {
        self.names.contains_key(name) && !self.typedefs.iter().any(|t| t.0 == name)
    }

    pub(crate) fn add_typedef(&mut self, name: &str, to: TypeId, loc: Loc) -> Result<TypeId, String> {
        if let Some(&old) = self.names.get(name) {
            if let Type::Named { to: old_to, .. } = self.get(old)
                && self.strip(*old_to) == self.strip(to)
            {
                return Ok(old);
            }
            return Err(if self.is_builtin(name) {
                format!("`{name}` is a built-in type name")
            } else {
                format!("`{name}` is already a typedef of another type")
            });
        }
        let id = self.intern(Type::Named { name: name.to_string(), to });
        self.names.insert(name.to_string(), id);
        self.typedefs.push((name.to_string(), id, loc));
        Ok(id)
    }

    pub fn record_by_name(&self, name: &str) -> Option<RecordId> {
        self.record_names.get(name).copied()
    }

    pub fn record(&self, id: RecordId) -> &Record {
        &self.records[id.0 as usize]
    }

    pub(crate) fn record_mut(&mut self, id: RecordId) -> &mut Record {
        &mut self.records[id.0 as usize]
    }

    /// The record named `name`, created (declared, without a body) when there is none.
    pub(crate) fn record_named(&mut self, name: &str, is_union: bool, loc: Loc) -> RecordId {
        if let Some(id) = self.record_by_name(name) {
            return id;
        }
        let id = self.new_record(name, is_union, loc);
        self.record_names.insert(name.to_string(), id);
        id
    }

    pub(crate) fn register_record_name(&mut self, name: &str, id: RecordId) {
        self.record_names.insert(name.to_string(), id);
    }

    pub(crate) fn register_enum_name(&mut self, name: &str, id: EnumId) {
        self.enum_names.insert(name.to_string(), id);
    }

    pub(crate) fn new_record(&mut self, name: &str, is_union: bool, loc: Loc) -> RecordId {
        let id = RecordId(self.records.len() as u32);
        self.records.push(Record {
            name: name.to_string(),
            is_union,
            members: Vec::new(),
            defined: None,
            from_fields: false,
            declared_size: None,
            packed: false,
            aligned: None,
            pack: None,
            required_align: 1,
            size: None,
            align: 1,
            first_seen: loc,
        });
        id
    }

    pub fn enum_by_name(&self, name: &str) -> Option<EnumId> {
        self.enum_names.get(name).copied()
    }

    pub fn enumeration(&self, id: EnumId) -> &Enum {
        &self.enums[id.0 as usize]
    }

    pub(crate) fn enum_named(&mut self, name: &str) -> EnumId {
        if let Some(id) = self.enum_by_name(name) {
            return id;
        }
        let id = self.new_enum(name);
        self.enum_names.insert(name.to_string(), id);
        id
    }

    pub(crate) fn new_enum(&mut self, name: &str) -> EnumId {
        let int = self.named("int").unwrap_or(TypeId(0));
        let id = EnumId(self.enums.len() as u32);
        self.enums.push(Enum {
            name: name.to_string(),
            flags: false,
            underlying: int,
            values: Vec::new(),
            defined: None,
        });
        id
    }

    pub(crate) fn enum_mut(&mut self, id: EnumId) -> &mut Enum {
        &mut self.enums[id.0 as usize]
    }

    pub fn constant(&self, name: &str) -> Option<(EnumId, i128)> {
        self.constants.get(name).copied()
    }

    pub(crate) fn add_constant(&mut self, name: &str, e: EnumId, value: i128) -> Result<(), String> {
        if let Some(&(other, _)) = self.constants.get(name) {
            return Err(format!(
                "the enumerator `{name}` is already defined in enum {}",
                self.enumeration(other).name
            ));
        }
        self.constants.insert(name.to_string(), (e, value));
        Ok(())
    }

    /// `id` without typedef names.
    pub fn strip(&self, mut id: TypeId) -> TypeId {
        for _ in 0..64 {
            match self.get(id) {
                Type::Named { to, .. } => id = *to,
                _ => break,
            }
        }
        id
    }

    /// What the bytes of a value of type `id` are; `None` for records, arrays, functions,
    /// `void` and `long double`.
    pub fn scalar(&self, id: TypeId) -> Option<Scalar> {
        match self.get(self.strip(id)) {
            Type::Bool => Some(Scalar::Bool),
            Type::Int { bits, signed } => Some(Scalar::Int { bits: *bits, signed: *signed }),
            Type::Float { bits } if *bits <= 64 => Some(Scalar::Float { bits: *bits }),
            Type::Pointer { .. } => Some(Scalar::Pointer),
            Type::Enum(e) => Some(Scalar::Enum(*e)),
            _ => None,
        }
    }

    /// The record a pointer type points to (through typedefs).
    pub fn pointee_record(&self, id: TypeId) -> Option<RecordId> {
        match self.get(self.strip(id)) {
            Type::Pointer { to, .. } => match self.get(self.strip(*to)) {
                Type::Record(r) => Some(*r),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_record(&self, id: TypeId) -> Option<RecordId> {
        match self.get(self.strip(id)) {
            Type::Record(r) => Some(*r),
            _ => None,
        }
    }

    pub fn as_enum(&self, id: TypeId) -> Option<EnumId> {
        match self.get(self.strip(id)) {
            Type::Enum(e) => Some(*e),
            _ => None,
        }
    }

    /// Size and alignment in bytes; `None` for an incomplete type (a declared-only record, an
    /// array of unknown length, `void`, a function).
    pub fn size_align(&self, id: TypeId) -> Option<(u64, u32)> {
        self.size_align_depth(id, 0)
    }

    fn size_align_depth(&self, id: TypeId, depth: u32) -> Option<(u64, u32)> {
        if depth > 64 {
            return None;
        }
        let max_scalar_align = if self.abi == Abi::SysV32 { 4 } else { 16 };
        match self.get(id) {
            Type::Void | Type::Function { .. } => None,
            Type::Bool => Some((1, 1)),
            Type::Int { bits, .. } => {
                let bytes = u64::from(*bits / 8);
                Some((bytes, bytes.min(max_scalar_align) as u32))
            }
            Type::Float { bits: 80 } if self.abi == Abi::SysV32 => Some((12, 4)),
            Type::Float { bits: 80 } => Some((16, 16)),
            Type::Float { bits } => {
                let bytes = u64::from(*bits / 8);
                Some((bytes, bytes.min(max_scalar_align) as u32))
            }
            Type::Pointer { .. } => {
                let bytes = self.abi.pointer_size();
                Some((u64::from(bytes), bytes))
            }
            Type::Array { of, count } => {
                let (size, align) = self.size_align_depth(*of, depth + 1)?;
                Some((size.checked_mul((*count)?)?, align))
            }
            Type::Record(r) => {
                let record = self.records.get(r.0 as usize)?;
                Some((record.size?, record.align))
            }
            Type::Enum(e) => self.size_align_depth(self.enums.get(e.0 as usize)?.underlying, depth + 1),
            Type::Named { to, .. } => self.size_align_depth(*to, depth + 1),
        }
    }

    /// The C spelling of `id` with `name` declared (`int32_t health`, `char name[16]`,
    /// `void (*cb)(int32_t)`); an empty `name` gives the type name (`struct Player *`).
    pub fn declare(&self, id: TypeId, name: &str) -> String {
        let mut inner = name.to_string();
        let base = self.declarator(id, &mut inner, 0);
        if inner.is_empty() {
            base
        } else if inner.starts_with('[') {
            format!("{base}{inner}")
        } else {
            format!("{base} {inner}")
        }
    }

    /// The type name of `id` (`struct Player *`, `const char *`, `int32_t`).
    pub fn spell(&self, id: TypeId) -> String {
        self.declare(id, "")
    }

    /// The base spelling of `id`; wraps `inner` (the declarator so far) in what `id` derives.
    fn declarator(&self, id: TypeId, inner: &mut String, depth: u32) -> String {
        if depth > 32 {
            return "void".to_string();
        }
        match self.get(id) {
            Type::Void => "void".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Int { bits, signed } => format!("{}int{bits}_t", if *signed { "" } else { "u" }),
            Type::Float { bits: 32 } => "float".to_string(),
            Type::Float { bits: 64 } => "double".to_string(),
            Type::Float { .. } => "long double".to_string(),
            Type::Named { name, .. } => name.clone(),
            Type::Record(r) => {
                let record = self.record(*r);
                let kind = if record.is_union { "union" } else { "struct" };
                if record.name.is_empty() {
                    format!("{kind} /* anonymous */")
                } else {
                    format!("{kind} {}", ident_of(&record.name))
                }
            }
            Type::Enum(e) => format!("enum {}", ident_of(&self.enumeration(*e).name)),
            Type::Pointer { to, is_const } => {
                *inner = format!("*{inner}");
                let pointee = self.get(*to);
                if matches!(pointee, Type::Array { .. } | Type::Function { .. }) {
                    *inner = format!("({inner})");
                }
                let base = self.declarator(*to, inner, depth + 1);
                if *is_const { format!("const {base}") } else { base }
            }
            Type::Array { of, count } => {
                match count {
                    Some(n) => inner.push_str(&format!("[{n}]")),
                    None => inner.push_str("[]"),
                }
                self.declarator(*of, inner, depth + 1)
            }
            Type::Function { ret, params, variadic } => {
                let mut list: Vec<String> = params.iter().map(|&p| self.spell(p)).collect();
                if *variadic {
                    list.push("...".to_string());
                }
                if list.is_empty() {
                    list.push("void".to_string());
                }
                inner.push_str(&format!("({})", list.join(", ")));
                self.declarator(*ret, inner, depth + 1)
            }
        }
    }

    /// Every user-declared name (records, enums, typedefs) and where: for listings.
    pub fn user_types(&self) -> impl Iterator<Item = (&str, &'static str)> {
        let records = self
            .records
            .iter()
            .filter(|r| !r.name.is_empty())
            .map(|r| (r.name.as_str(), if r.is_union { "union" } else { "struct" }));
        let enums = self.enums.iter().filter(|e| !e.name.is_empty()).map(|e| (e.name.as_str(), "enum"));
        let typedefs = self.typedefs.iter().map(|t| (t.0.as_str(), "typedef"));
        records.chain(enums).chain(typedefs)
    }

    /// Number of type nodes (a bound for fuzzing).
    pub fn type_count(&self) -> usize {
        self.types.len()
    }
}

/// The C identifier of a (possibly C++-qualified) type or function name: `Godot::Node` →
/// `Godot__Node`.
pub fn ident_of(name: &str) -> String {
    name.replace("::", "__").replace('~', "dtor_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spelling() {
        let mut s = TypeStore::new(Abi::SysV);
        let char_ = s.named("char").unwrap();
        let ptr = s.intern(Type::Pointer { to: char_, is_const: true });
        assert_eq!(s.spell(ptr), "const char *");
        assert_eq!(s.declare(ptr, "name"), "const char *name");
        let arr = s.intern(Type::Array { of: char_, count: Some(16) });
        assert_eq!(s.declare(arr, "buf"), "char buf[16]");
        let int = s.named("int").unwrap();
        let f = s.intern(Type::Function { ret: int, params: vec![ptr], variadic: true });
        let fp = s.intern(Type::Pointer { to: f, is_const: false });
        assert_eq!(s.declare(fp, "cb"), "int (*cb)(const char *, ...)");
        assert_eq!(s.spell(fp), "int (*)(const char *, ...)");
        let parr = s.intern(Type::Pointer { to: arr, is_const: false });
        assert_eq!(s.declare(parr, "p"), "char (*p)[16]");
        let pp = s.intern(Type::Pointer { to: ptr, is_const: false });
        assert_eq!(s.declare(pp, "argv"), "const char **argv");
    }

    #[test]
    fn abi_sizes() {
        let sysv = TypeStore::new(Abi::SysV);
        let win = TypeStore::new(Abi::Win64);
        let size = |s: &TypeStore, n: &str| s.size_align(s.named(n).unwrap()).unwrap().0;
        assert_eq!((size(&sysv, "long"), size(&win, "long")), (8, 4));
        assert_eq!((size(&sysv, "wchar_t"), size(&win, "wchar_t")), (4, 2));
        assert_eq!((size(&sysv, "long double"), size(&win, "long double")), (16, 8));
        assert_eq!(size(&sysv, "DWORD"), 4);
    }

    #[test]
    fn reserved_names() {
        for name in ["s_14d0_0", "class_12", "fd_x", "Rect_vtbl", "uint32_u", "fn_t"] {
            assert!(reserved_type_name(name), "{name}");
        }
        for name in ["Player", "s_player", "class_Foo", "node"] {
            assert!(!reserved_type_name(name), "{name}");
        }
    }
}
