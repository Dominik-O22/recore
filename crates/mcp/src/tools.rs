//! The tools: what each takes, and the text it answers with.

use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use recore::image::{Format, Machine};
use recore::program::{Pattern, Program, matches, parse_addr};
use recore::FxHashMap;
use recore::arch::{Arch, FieldUse};
use recore::arm64::Arm64;
use recore::x86::X86;
use recore::diff::{Change, Evidence, Pair, Switch};
use recore::report::{CallSite, CallTarget, DataRef, JumpTable};
use recore::structs::Refusal;
use recore_decomp::ObjectReport;
use recore_decomp::isolate::Status;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::binary::{Binary, Cache, QUICK, REQUEST};
use crate::{code, edit, emulate};

/// Rows a listing shows unless the caller sets `limit`.
pub(crate) const DEFAULT_LIMIT: usize = 100;
/// Characters an answer runs to unless the call asks for more, with `limit` or another option.
/// Agents' shells and clients cut or refuse one of about 30,000.
pub(crate) const ANSWER: usize = 24_000;
/// Functions named on one line before the rest are counted.
const USERS_SHOWN: usize = 12;
/// Characters of a string shown in a listing.
const TEXT_SHOWN: usize = 200;
const MAX_BYTES: usize = 4096;

/// Declares the options a tool takes besides `path`: the struct they are read into, and the
/// schema `tools/list` gives each, from one list in which every field is followed by its schema.
/// Whether the tool needs an option follows from its type: see `Required`.
macro_rules! options {
    ($(#[$meta:meta])* $vis:vis struct $name:ident { $($(#[$field_meta:meta])* $field:ident: $type:ty = $schema:expr),* $(,)? }) => {
        $(#[$meta])*
        #[derive(serde::Deserialize)]
        $vis struct $name { $($(#[$field_meta])* $field: $type),* }

        impl $crate::tools::Options for $name {
            const FIELDS: &[&str] = &[$(stringify!($field)),*];

            fn properties() -> Vec<(&'static str, serde_json::Value, bool)> {
                vec![$((stringify!($field).trim_start_matches("r#"), $schema, <$type as $crate::tools::Required>::REQUIRED)),*]
            }
        }
    };
}
pub(crate) use options;

/// What a tool takes besides `path`, as `options!` declares it.
pub(crate) trait Options: DeserializeOwned + 'static {
    /// The options as the struct spells its fields, `r#type` for `type`. Unlike `properties`
    /// this costs nothing, so each call checks its arguments against it.
    const FIELDS: &[&str];
    /// Each option's name, its schema, and whether the tool needs it.
    fn properties() -> Vec<(&'static str, Value, bool)>;
}

/// Whether an option of this type must be given. Serde leaves out an `Option`, and a list, a
/// flag or a `Sort` that has `#[serde(default)]`.
pub(crate) trait Required {
    const REQUIRED: bool;
}
impl Required for String {
    const REQUIRED: bool = true;
}
impl Required for PathBuf {
    const REQUIRED: bool = true;
}
impl<T> Required for Option<T> {
    const REQUIRED: bool = false;
}
impl<T> Required for Vec<T> {
    const REQUIRED: bool = false;
}
impl Required for bool {
    const REQUIRED: bool = false;
}
impl Required for Sort {
    const REQUIRED: bool = false;
}

/// Schemas several tools' options share.
pub(crate) mod schema {
    use serde_json::{Value, json};

    pub fn pattern(of: &str) -> Value {
        json!({ "type": "string", "description": format!("Regular expression matched anywhere in the {of}, ignoring case. Plain text works as a substring.") })
    }
    pub fn function() -> Value {
        json!({ "type": "string", "description": "The function: its name, or a hex address anywhere inside it." })
    }
    pub fn timeout() -> Value {
        json!({ "type": "number", "exclusiveMinimum": 0, "description": "Seconds each decompilation may take (default 30)." })
    }
    pub fn from() -> Value {
        json!({ "type": "integer", "minimum": 1, "description": "The row to start at, where an earlier answer stopped (default 1)." })
    }
    pub fn limit() -> Value {
        json!({ "type": "integer", "minimum": 1, "description": format!("Most rows to return (default {}).", super::DEFAULT_LIMIT) })
    }
    pub fn addr(what: &str) -> Value {
        json!({ "type": "string", "description": format!("{what}, in hex with or without 0x.") })
    }
}

/// One tool: what `tools/list` says of it, and how it runs on the arguments of a call. The
/// schema is built only when asked for: a call needs none of it.
struct Tool {
    name: &'static str,
    description: &'static str,
    properties: fn() -> Vec<(&'static str, Value, bool)>,
    run: Box<Run>,
}

type Run = dyn Fn(&mut Cache, Value) -> Result<String> + Send + Sync;

impl Tool {
    fn schema(&self) -> Value {
        let mut properties = Map::from_iter([("path".to_string(), json!({ "type": "string", "description": "Path of the binary to analyze (ELF or Windows PE)." }))]);
        let mut required = vec!["path"];
        for (option, schema, needed) in (self.properties)() {
            properties.insert(option.to_string(), schema);
            if needed {
                required.push(option);
            }
        }
        json!({ "name": self.name, "description": self.description, "inputSchema": { "type": "object", "properties": properties, "required": required } })
    }
}

/// A tool given `path` and the options `T`. Any other argument is refused, naming the ones it takes.
fn tool<T: Options>(name: &'static str, description: &'static str, run: impl Fn(&mut Cache, PathBuf, T) -> Result<String> + Send + Sync + 'static) -> Tool {
    let run = move |cache: &mut Cache, arguments: Value| {
        let Value::Object(mut arguments) = arguments else { bail!("the arguments of `{name}` must be an object") };
        let known = || ["path"].into_iter().chain(T::FIELDS.iter().map(|field| field.trim_start_matches("r#")));
        let unknown: Vec<&str> = arguments.keys().map(String::as_str).filter(|given| !known().any(|option| option == *given)).collect();
        if !unknown.is_empty() {
            return Err(unknown_options(name, &unknown, known(), ""));
        }
        let path: PathBuf = arguments.remove("path").as_ref().and_then(Value::as_str).with_context(|| format!("`{name}` needs `path`, the binary to analyze"))?.into();
        let options = serde_json::from_value(Value::Object(arguments)).map_err(|error| anyhow!("invalid arguments for `{name}`: {error}"))?;
        run(cache, path, options)
    };
    Tool { name, description, properties: T::properties, run: Box::new(run) }
}

/// A tool that answers about the one binary at `path`.
fn on_binary<T: Options>(name: &'static str, description: &'static str, run: fn(&mut Binary, T) -> Result<String>) -> Tool {
    tool(name, description, move |cache, path, options| run(cache.get(&path)?, options))
}

/// The error for options `tool` does not take, each with the nearest one it does, and all of
/// those, spelled with `prefix` as the caller writes them: `--` from a shell.
pub(crate) fn unknown_options<'a>(tool: &str, given: &[&str], known: impl Iterator<Item = &'a str>, prefix: &str) -> anyhow::Error {
    let mut known: Vec<&str> = known.collect();
    known.sort_unstable();
    let unknown: Vec<String> = given
        .iter()
        .map(|given| {
            let nearest = known.iter().map(|name| (edits(given, name), name)).min().filter(|&(edits, _)| edits <= 2 && edits < given.len());
            nearest.map_or_else(|| format!("`{prefix}{given}`"), |(_, name)| format!("`{prefix}{given}` (did you mean `{prefix}{name}`?)"))
        })
        .collect();
    let takes: Vec<String> = known.iter().map(|name| format!("`{prefix}{name}`")).collect();
    let takes = if takes.is_empty() { "none".to_string() } else { takes.join(", ") };
    anyhow!("`{tool}` has no option {}. Its options: {takes}.", unknown.join(", "))
}

/// Characters inserted, removed or replaced to turn `a` into `b`.
fn edits(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, from) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, &to) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (above + 1).min(row[j] + 1).min(diagonal + usize::from(from != to));
            diagonal = above;
        }
    }
    row[b.len()]
}

/// Every tool, in the order `tools/list` gives them. Built once: a session makes many calls.
static TOOLS: LazyLock<[Tool; 22]> = LazyLock::new(|| {
    [
        on_binary("summary", "What the binary is: format, machine, sections, and how many functions, imports, strings and jump tables were recovered. Analysis is cached, so call this first.", summary),
        on_binary(
            "strings",
            "Strings the code or relocated pointers refer to, each with its address and the functions that use it. `used by: none` means only a pointer in data refers to it; `xrefs` finds that pointer. C++ class names appear here mangled; `classes` lists them with their vtables.",
            strings,
        ),
        on_binary("imports", "Imported functions the code calls, each with the functions that call it.", imports),
        on_binary("functions", "Lists functions: address, size in bytes, number of calling functions, and name if the binary carries one.", functions),
        on_binary("function", "One function: its extent, callers, the calls it makes (imports by name), and the strings and globals it refers to.", function),
        on_binary(
            "xrefs",
            "What refers to an address, or with `offset` what uses a field of a structure. For an address: call sites if it is a function or an import slot, and the instructions that read or write it or take its address, with the function each is in. If the address holds pointers, such as a vtable, a table of strings or a struct of functions, lists each slot to the end of the table with its offset and what it points to, empty slots in a row as one line. In a Linux kernel with BTF, a table of functions whose prototypes say which struct it is, such as a `file_operations`, lists each by its member: `.unlocked_ioctl -> binder_ioctl`. A slot that points to a stub, as those of Clang's CFI are, names the function behind it.",
            xrefs,
        ),
        on_binary("decompile", "Decompiles functions to C with Ghidra's decompiler. Where a call passes a constant to a function that takes several numbers, each number has its parameter's name in front, as in `kmalloc_trace(cache,/*gfpflags*/0xdc0,/*size*/0x168)`. A function that crashes the decompiler or runs out of time is reported and the others still come back.", decompile),
        on_binary(
            "unnamed",
            "The data addresses the code reads or writes that have no name, the most accessed first, with how many instructions read and write each and the functions they are in. In firmware these are the chip's registers and the program's variables: name the first few with `rename`, or in the names file of the layout, and the code that uses them reads by name.",
            unnamed,
        ),
        on_binary("bytes", "Hex dump of bytes as mapped in the image, for reading tables, keys and other data out of its sections.", bytes),
        on_binary(
            "classes",
            "C++ classes recovered from the type information that MSVC, GCC and Clang emit: each with its base classes, its vtable address and its virtual functions in vtable order. A virtual call through slot N of an object goes to entry N here. A class with several vtables is listed once per vtable. Also the Objective-C classes and categories of a Mach-O binary with their methods, and its Swift classes, structs and enums with their fields, the protocols they conform to, and a class's methods in vtable order followed by its overrides.",
            classes,
        ),
        on_binary(
            "addr",
            "What is at an address: a string, a function, a name, or data told by what it holds, with each pointer in it followed to what it reaches. For a table of pointers, also how many slots it has and how many hold a function. Also converts between the address and its offset in the file. Give `addr` or `offset`.",
            addr,
        ),
        on_binary(
            "disassemble",
            "Instructions as Ghidra's listing prints them, grouped into basic blocks with where each block goes next. Each line carries the instruction's bytes and what the analysis knows about it: the function it calls, the string or data it refers to, a switch's targets, a comment. A switch's targets come by the index into its table, which is the case less what the code subtracts from it before. Where the line names a byte table, as in MSVC's code, the case less that is the place in the byte table, and the byte there is the index. Give `function` for a whole function, or `addr` to start anywhere in code.",
            code::disassemble,
        ),
        on_binary(
            "pcode",
            "A function's data flow after the decompiler has simplified it: basic blocks, and operations over values that are each assigned once (SSA). Shows exactly what feeds every call, store, branch and return, where the C leaves it implicit.",
            code::pcode,
        ),
        on_binary(
            "trace",
            "Follows one value through the code, across calls. `param` follows a parameter forward to everything computed from it, into the functions it is passed to. `returns`, or `call` with `arg`, follows a returned value or a call's argument back to the constants, parameters, memory and call results it comes from, out into callers. Values that pass through memory are not followed.",
            code::trace,
        ),
        on_binary(
            "structs",
            "The structs a function's pointers got: each parameter that points to one, and each struct field that points to another, with the struct's name, the name the C prints it as where that differs, and how much the code reads and writes through it. With `refused`, also each pointer the code reads fields through that got no struct, and why: so `*(int8 *)(param_1 + 0x28)` can be told from a struct that was never tried. Costs one decompilation.",
            structs,
        ),
        on_binary(
            "run",
            "Runs a function of the binary as its processor would and answers what it did: the value it returned, the buffers it was given as it left them, and the memory it wrote. This is what the original does on inputs you choose, to check a rewrite against or to show a finding. It runs the function and everything it calls, not the program: imports such as memcpy and malloc run as stand-ins, as do the Windows functions the MSVC C runtime calls (the last error, TLS slots, the heap, critical sections, the version resource, and with `ticks` the clock), a call to any other import stops the run, and memory that nothing wrote and the file does not hold reads as zero, which the answer counts because on a chip that memory is the peripherals. With `snapshot`, memory starts as a live process had it.",
            emulate::run,
        ),
        on_binary("symbols", "Every address that has a name: functions, import slots, vtables, data, labels in the code, and the names given with `rename`.", edit::symbols),
        // Two binaries at once, so it takes the cache rather than one binary.
        tool(
            "diff",
            "Compares two builds of one program, such as before and after a patch: which functions changed, which are new and which are gone. Functions are paired by name, by code and by their place among callers and callees, so it works on stripped binaries. With `function`, compares the decompiled C of that one function in the two builds, line by line. `path` is the earlier build.",
            diff,
        ),
        on_binary(
            "rename",
            "Names a function (at its entry address), a data address, with `var` a variable inside a function, or a struct or one of its fields. The name is saved for this binary and used everywhere from then on, the decompiler's C included. An empty name removes it. Give `addr` and `name`, or several in `names`. A struct the decompiler recovered, such as `S_401a20_RDI`, is kept under the name given, with the structs it points to, and callers that pass the pointer on show it too. Giving a second struct a name already taken says the two are one type: their fields merge, or the rename is refused with the offsets that clash. `S_401a20_RDI.field_0x10` names a field. A field also goes by the name the C prints its struct as, such as `usb_interface.field_0xe8` where a kernel prototype says `usb_interface *`, while one recovered struct prints as that.",
            edit::rename,
        ),
        on_binary("comment", "Attaches a note to an address, saved for this binary and shown by `function`, `disassemble` and `decompile`. Empty text removes it.", edit::comment),
        on_binary(
            "declare",
            "Tells the decompiler about data types, saved for this binary. `code` takes C: `struct`, `union`, `enum` and `typedef` declarations, and `extern` prototypes that set the parameters and return type of a named function, such as `extern int parse(Request *req, char *text);`. A calling convention goes before the return type: `extern __stdcall int f(void);`. `addr` with `type` says what the data at an address is, such as `Config` or `char *`. Sizes are spelled int1, int2, int4, int8, uint1 to uint8, float4, float8; char and void also work.",
            edit::declare,
        ),
        on_binary(
            "type",
            "The layout of a data type: size, alignment, and each field of a struct or union with its offset, or the values of an enum. The fields of an unnamed struct or union inside it follow that one, further in; the C names them as fields of the whole. A struct kept with `rename` also lists the functions passed a pointer to it. A struct with no layout, such as one a kernel prototype names, lists the recovered structs the C prints under its name. Without `name`, lists what `declare` and `rename` have recorded.",
            edit::type_,
        ),
    ]
});

pub fn list() -> Value {
    TOOLS.iter().map(Tool::schema).collect()
}

/// The schema of the tool `name`, as `list` gives it.
pub fn described(name: &str) -> Option<Value> {
    TOOLS.iter().find(|tool| tool.name == name).map(Tool::schema)
}

/// Runs the tool `name`, or says `None` if there is no such tool. An `Err` is a message for the
/// caller of the tool.
pub fn call(cache: &mut Cache, name: &str, arguments: Value) -> Option<Result<String>> {
    let tool = TOOLS.iter().find(|tool| tool.name == name)?;
    Some((tool.run)(cache, arguments))
}

options! {
    struct Diff {
        to: PathBuf = json!({ "type": "string", "description": "Path of the later build." }),
        function: Option<String> = json!({ "type": "string", "description": "A function, by its name or address in either build. Shows the lines of its C that the later build dropped and added." }),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = schema::limit(),
        timeout: Option<f64> = schema::timeout(),
    }
}

/// The lines of a function's C with what differs between two builds for no reason of the
/// function's own taken out, so that equal lines compare equal: the numbers the decompiler
/// gives its variables, and addresses. An address of a function becomes the function's entry in
/// the later build, which `in_new` gives, and any other address in the image only says it is one.
/// So does the function a recovered struct is named after, as in `S_88f0_RDI`. The address after
/// a variable's name, as in `calls_00403048`, goes: it is there where the build has another `calls`.
fn comparable(c_text: &str, program: &Program, in_new: &dyn Fn(u64) -> Option<u64>) -> Vec<String> {
    let numbered = regex::Regex::new(r"\b(?:[a-z]{1,3}Var\d+|local_[0-9a-f]+|[a-z]+Stack_[0-9a-f]+|extraout_\w+|in_\w+|unaff_\w+)\b").expect("a valid expression");
    let address = regex::Regex::new(r"(0x|_)(?:r0x)?([0-9a-f]{4,16})\b").expect("a valid expression");
    // The form of `recore::structs::auto_name`.
    let recovered = regex::Regex::new(r"\bS_([0-9a-f]+)_").expect("a valid expression");
    // A bare number is an address only if the code refers to what is there: in an image
    // loaded at zero, a line number or a size is inside some section too.
    let referred_to = |addr: u64| program.refs_to(addr).next().is_some() || program.string_at(addr).is_some();
    let line_key = |line: &str| {
        // `iVar3` and `iVar5` are both an `iVar`: which number a variable got says nothing.
        let line = numbered.replace_all(line.trim(), |found: &regex::Captures| found[0].trim_end_matches(|c: char| c.is_ascii_hexdigit() || c == '_').to_string());
        let line = recovered.replace_all(&line, |found: &regex::Captures| match u64::from_str_radix(&found[1], 16) {
            Ok(addr) if program.function(addr).is_some() => in_new(addr).map_or_else(|| "S_<function>_".to_string(), |entry| format!("S_{entry:x}_")),
            _ => found[0].to_string(),
        });
        address
            .replace_all(&line, |found: &regex::Captures| match u64::from_str_radix(&found[2], 16) {
                Ok(addr) if program.function(addr).is_some() => in_new(addr).map_or_else(|| "<function>".to_string(), |entry| format!("<function {entry:#x}>")),
                Ok(addr) if found[0].len() > 8 && found[0].starts_with('_') && program.image.symbol_names.contains_key(&addr) && !program.image.is_code(addr) => String::new(),
                Ok(addr) if (&found[1] == "_" || referred_to(addr)) && (program.image.section_at(addr).is_some() || program.image.is_zero_filled(addr)) => "<address>".to_string(),
                _ => found[0].to_string(),
            })
            .into_owned()
    };
    // The first line is the tool's own, with the address and the time taken.
    c_text.lines().skip(1).map(line_key).collect()
}

/// For each line of `before` and of `after`, whether the other has it too, in a longest run of
/// lines the two have in common and in the same order.
fn common_lines(before: &[String], after: &[String]) -> (Vec<bool>, Vec<bool>) {
    let (rows, columns) = (before.len(), after.len());
    // lengths[i][j] is the longest common run of before[i..] and after[j..].
    let mut lengths = vec![0u32; (rows + 1) * (columns + 1)];
    let at = |i: usize, j: usize| i * (columns + 1) + j;
    for i in (0..rows).rev() {
        for j in (0..columns).rev() {
            lengths[at(i, j)] = if before[i] == after[j] { lengths[at(i + 1, j + 1)] + 1 } else { lengths[at(i + 1, j)].max(lengths[at(i, j + 1)]) };
        }
    }
    let (mut kept_before, mut kept_after) = (vec![false; rows], vec![false; columns]);
    let (mut i, mut j) = (0, 0);
    while i < rows && j < columns {
        if before[i] == after[j] {
            (kept_before[i], kept_after[j]) = (true, true);
            (i, j) = (i + 1, j + 1);
        } else if lengths[at(i + 1, j)] >= lengths[at(i, j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    (kept_before, kept_after)
}

/// The C of the two builds of a paired function as one sequence of lines: `' '` for a line
/// both have, `'-'` for one only the earlier build has, `'+'` for one only the later has.
fn changed_lines(old: &mut Binary, new: &mut Binary, pair: &Pair, paired: &FxHashMap<u64, u64>, timeout: Duration, later: bool) -> Result<Vec<(char, String)>> {
    let c_text = |binary: &mut Binary, entry: u64| match binary.decompile_unnamed(entry, timeout, later) {
        (_, Some(text)) => Ok(text),
        (record, None) => bail!("{} was not decompiled: {}", binary.program.label(entry), record.message.unwrap_or_default()),
    };
    let (before, after) = (c_text(old, pair.old)?, c_text(new, pair.new)?);
    let before_keys = comparable(&before, &old.program, &|entry| paired.get(&entry).copied());
    let after_keys = comparable(&after, &new.program, &|entry| Some(entry));
    ensure!(before_keys.len() * after_keys.len() <= 16_000_000, "the function is too long to compare line by line; `decompile` shows each build's");
    let (kept_before, kept_after) = common_lines(&before_keys, &after_keys);
    let (before_lines, after_lines): (Vec<&str>, Vec<&str>) = (before.lines().skip(1).collect(), after.lines().skip(1).collect());
    let mut merged = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < before_lines.len() || j < after_lines.len() {
        if i < before_lines.len() && !kept_before[i] {
            merged.push(('-', before_lines[i].to_string()));
            i += 1;
        } else if j < after_lines.len() && !kept_after[j] {
            merged.push(('+', after_lines[j].to_string()));
            j += 1;
        } else {
            merged.push((' ', after_lines[j].to_string()));
            (i, j) = (i + 1, j + 1);
        }
    }
    Ok(merged)
}

/// Lists, after `indent`, what the function at `entry` of the earlier build uses in place of other
/// variables of the same name, which its C shows alike: `most` of it.
fn write_switched(out: &mut String, found: &recore::diff::Diff, entry: u64, indent: &str, most: usize) -> Result<()> {
    let switches = found.switched.get(&entry).map_or(&[][..], Vec::as_slice);
    for Switch { name, before, moved, after } in switches.iter().take(most) {
        let now = moved.map_or_else(String::new, |moved| format!(" (after: {moved:#x})"));
        writeln!(out, "{indent}now uses another {name}: {after:#x}, where it used {before:#x}{now}")?;
    }
    if switches.len() > most {
        writeln!(out, "{indent}...{}", cut(most, switches.len(), "variables ", format_args!("`diff` with `function` {entry:#x} and a `limit` shows more")))?;
    }
    Ok(())
}

/// Why two functions are taken for the same one.
fn paired_by(evidence: Evidence) -> &'static str {
    match evidence {
        Evidence::Name => "same name",
        Evidence::Body => "same code",
        Evidence::Texts => "the only two with these instructions and texts",
        Evidence::Shape => "the only two with these instructions",
        Evidence::Callee => "called from the same place",
        Evidence::Callers => "same callers",
        Evidence::Order => "same place among its neighbours",
    }
}

/// The C of one function before and after, as the lines that went and the lines that came.
fn diff_function(old: &mut Binary, new: &mut Binary, function: &str, page: Page, timeout: Duration) -> Result<String> {
    /// Unchanged lines shown around a change.
    const CONTEXT: usize = 2;
    let found = recore::diff::diff(&old.program, &new.program);
    // The function is named as either build knows it.
    let pair = match resolve_function(old, function) {
        Ok(entry) => found.pairs.iter().find(|pair| pair.old == entry).with_context(|| format!("{} has no counterpart in the later build", old.program.label(entry)))?,
        Err(_) => {
            let entry = resolve_function(new, function)?;
            found.pairs.iter().find(|pair| pair.new == entry).with_context(|| format!("{} has no counterpart in the earlier build", new.program.label(entry)))?
        }
    };
    let paired: FxHashMap<u64, u64> = found.pairs.iter().map(|pair| (pair.old, pair.new)).collect();
    let merged = changed_lines(old, new, pair, &paired, timeout, page.from > 1)?;
    let mut out = String::new();
    writeln!(out, "{} -> {}", old.program.label(pair.old), new.program.label(pair.new))?;
    write_switched(&mut out, &found, pair.old, "", page.usual(USERS_SHOWN).most())?;
    let changed: Vec<usize> = merged.iter().enumerate().filter(|(_, line)| line.0 != ' ').map(|(index, _)| index).collect();
    if changed.is_empty() {
        let how = match pair.change {
            Change::Same => "and so is its code",
            Change::Variable => "and so is its code but for that",
            Change::Numbers => "though numbers in its code differ that the C does not show",
            Change::Code => "though its instructions differ: the compiler arranged them otherwise",
            Change::Unknown => "but whether its instructions differ is not known: recore could not compare them",
        };
        writeln!(out, "the C is the same line for line, {how}")?;
        return Ok(out);
    }
    writeln!(out, "- is a line only the earlier build has, + one only the later has; names of variables and addresses that merely moved are not counted as a difference")?;
    let near = |index: usize| changed.iter().any(|&at| at.abs_diff(index) <= CONTEXT);
    let mut skipping = false;
    let mut lines = Vec::new();
    for (index, (sign, line)) in merged.iter().enumerate() {
        if near(index) {
            lines.push(format!("{sign} {line}"));
            skipping = false;
        } else if !skipping {
            lines.push("  ...".to_string());
            skipping = true;
        }
    }
    let (listed, cut) = rows(&lines, page.usual(usize::MAX), ANSWER, |out, line| Ok(writeln!(out, "{line}")?))?;
    out += &listed;
    if !cut.is_empty() {
        writeln!(out, "  ...{cut}")?;
    }
    Ok(out)
}

/// What changed between the build at `path` and the one at `to`.
fn diff(cache: &mut Cache, path: PathBuf, args: Diff) -> Result<String> {
    let (old, new) = cache.pair(&path, &args.to)?;
    ensure!(old.program.image.machine == new.program.image.machine, "the two are built for different processors, which leaves no code in common");
    let page = Page::new(args.from, args.limit)?;
    if let Some(function) = &args.function {
        let timeout = time_limits(old, args.timeout, None)?;
        time_limits(new, args.timeout, None)?;
        return diff_function(old, new, function, page, timeout);
    }
    let found = recore::diff::diff(&old.program, &new.program);
    let paired: FxHashMap<u64, u64> = found.pairs.iter().map(|pair| (pair.old, pair.new)).collect();
    // What the C of each changed function lost and gained, for the first of them: the lines
    // of its body, without its header, whose types the decompiler guesses anew in each build.
    /// Changed functions whose C is compared, and lines shown of each.
    const COMPARED: usize = 12;
    const LINES: usize = 8;
    let timeout = time_limits(old, args.timeout, None)?;
    time_limits(new, args.timeout, None)?;
    let mut in_c: FxHashMap<u64, Vec<String>> = FxHashMap::default();
    let mut no_time = 0;
    let rewritten = |pair: &&Pair| matches!(pair.change, Change::Code | Change::Variable);
    for pair in found.pairs.iter().filter(rewritten).skip(page.from - 1).take(page.most().min(COMPARED)).filter(|pair| pair.change == Change::Code) {
        if new.out_of_time() {
            no_time += 1;
            continue;
        }
        let Ok(merged) = changed_lines(old, new, pair, &paired, timeout, false) else { continue };
        let body = merged.iter().position(|(_, line)| line.trim().is_empty() && !merged.is_empty()).map_or(0, |blank| merged[blank + 1..].iter().position(|(_, line)| line.trim().is_empty()).map_or(blank, |next| blank + 1 + next));
        let changed: Vec<String> = merged[body..].iter().filter(|(sign, line)| *sign != ' ' && !line.trim().is_empty()).map(|(sign, line)| format!("{sign} {}", line.trim())).collect();
        in_c.insert(pair.old, changed);
    }
    let (old, new) = (&old.program, &new.program);
    let (old_sizes, new_sizes) = (old.sizes(), new.sizes());
    let size = |sizes: &FxHashMap<u64, u64>, entry: &u64| sizes.get(entry).copied().unwrap_or_default();
    let changed: Vec<_> = found.pairs.iter().filter(rewritten).collect();
    let renumbered: Vec<_> = found.pairs.iter().filter(|pair| pair.change == Change::Numbers).collect();
    let count = |change: Change| found.pairs.iter().filter(|pair| pair.change == change).count();
    let (same, unknown) = (count(Change::Same), count(Change::Unknown));
    let mut out = String::new();
    let not_compared = if unknown == 0 { String::new() } else { format!(", {unknown} whose code could not be compared") };
    writeln!(out, "{} functions before, {} after: {same} the same, {} changed{not_compared}, {} removed, {} added", old.functions().count(), new.functions().count(), changed.len() + renumbered.len(), found.removed.len(), found.added.len())?;
    // What a function refers to, in terms the two builds share: the functions it calls, as
    // the after build knows them, and the strings it uses.
    let refers = |program: &Program, entry: u64, in_new: &dyn Fn(u64) -> Option<u64>| -> (BTreeMap<String, String>, BTreeMap<String, String>) {
        let body = program.body(entry);
        // A function both builds have is told by its address in each: before, then after.
        let both = |callee: u64, after: u64| if std::ptr::eq(program, new) { new.label(after) } else { format!("{} (after: {})", program.label(callee), new.label(after)) };
        // What each is told apart by, and how it is shown.
        let calls = body.iter().flat_map(|&(start, end)| program.calls_in(start, end)).filter_map(|call| match call.target {
            CallTarget::Import(slot) => program.import_name(slot).map(|name| (name.to_string(), name.to_string())),
            CallTarget::Function(callee) => Some((new.label(in_new(callee)?), both(callee, in_new(callee)?))),
        });
        let strings = body.iter().flat_map(|&(start, end)| program.refs_in(start, end)).filter_map(|reference| Some(quoted(&program.string_at(reference.to)?.text))).map(|text| (text.clone(), text));
        (calls.collect(), strings.collect())
    };
    // Lists what only the earlier build of a function refers to, and what only the later does.
    let references = |out: &mut String, pair: &Pair| -> Result<()> {
        write_switched(out, &found, pair.old, "    ", USERS_SHOWN)?;
        let (calls_before, strings_before) = refers(old, pair.old, &|callee| paired.get(&callee).copied());
        let (calls_after, strings_after) = refers(new, pair.new, &|callee| Some(callee));
        for (what, before, after) in [("calls", &calls_before, &calls_after), ("uses", &strings_before, &strings_after)] {
            for (sign, here, there) in [("no longer", before, after), ("now", after, before)] {
                let listed: Vec<&str> = here.iter().filter(|(key, _)| !there.contains_key(*key)).map(|(_, shown)| shown.as_str()).collect();
                if !listed.is_empty() {
                    let most = if args.limit.is_some() { listed.len() } else { USERS_SHOWN.min(listed.len()) };
                    writeln!(out, "    {sign} {what} {}{}", listed[..most].join(", "), cut(most, listed.len(), "", format_args!("`function` {:#x} shows the C", pair.old)))?;
                }
            }
        }
        Ok(())
    };
    let (listed, cut_off) = rows(&changed, page, ANSWER / 2, |out, pair| {
        // Being called from the same places does not make it the same function.
        let doubt = if pair.evidence == Evidence::Callers { ": this function changed, or another took its place" } else { "" };
        let listed = table_names(new, pair.new).first().map_or_else(String::new, |(_, name)| format!(", listed as {name:?}"));
        writeln!(out, "{} {} -> {} {}  ({}{doubt}{listed})", old.label(pair.old), size(&old_sizes, &pair.old), new.label(pair.new), size(&new_sizes, &pair.new), paired_by(pair.evidence))?;
        references(out, pair)?;
        if let Some(lines) = in_c.get(&pair.old) {
            for line in lines.iter().take(LINES) {
                writeln!(out, "    {line}")?;
            }
            match lines.len() {
                0 => writeln!(out, "    the C reads the same")?,
                more if more > LINES => writeln!(out, "    ...{}", cut(LINES, more, "differing lines ", format_args!("`function` {:#x} shows all", pair.old)))?,
                _ => {}
            }
        }
        Ok(())
    })?;
    writeln!(out, "\nchanged, as before -> after with bytes of code{cut_off}; under each, lines of C only the earlier (-) or the later (+) build has, which `function` shows in full")?;
    out += &listed;
    if no_time > 0 {
        writeln!(out, "the request ran out of time before the C of {no_time} of these was compared; `function` compares one")?;
    }
    if !renumbered.is_empty() {
        /// Numbers shown for each function.
        const NUMBERS: usize = 6;
        let slots = |program: &Program| -> FxHashMap<u64, u64> { program.image.relative_targets.iter().copied().collect() };
        let (old_slots, new_slots) = (slots(old), slots(new));
        let numbers = |program: &Program, slots: &FxHashMap<u64, u64>, entry: u64| recore::signature::numbers(&program.image, slots, &program.body(entry));
        let number = |number: &Option<i128>| match number {
            Some(number) => format!("{}{:#x}", if *number < 0 { "-" } else { "" }, number.unsigned_abs()),
            None => "an address".to_string(),
        };
        let (listed, cut_off) = rows(&renumbered, page, ANSWER / 6, |out, pair| {
            let (before, after) = (numbers(old, &old_slots, pair.old), numbers(new, &new_slots, pair.new));
            let differ: Vec<String> = if before.len() == after.len() { before.iter().zip(&after).filter(|(a, b)| a != b).map(|(a, b)| format!("{} -> {}", number(a), number(b))).collect() } else { Vec::new() };
            let listed = differ.iter().take(NUMBERS).cloned().collect::<Vec<_>>().join(", ");
            writeln!(out, "{} -> {}  ({})  {listed}{}", old.label(pair.old), new.label(pair.new), paired_by(pair.evidence), cut(NUMBERS, differ.len(), "", format_args!("`diff` with `function` {:#x} shows the C", pair.old)))?;
            references(out, pair)
        })?;
        writeln!(out, "\nchanged in numbers only, {}{cut_off}: the same instructions with other constants or offsets, as when a structure gained a field or an assertion moved to another line of the source; after each, the numbers that differ, before -> after", renumbered.len())?;
        out += &listed;
    }
    for (title, entries, program, sizes) in [("removed", &found.removed, old, &old_sizes), ("added", &found.added, new, &new_sizes)] {
        let (listed, cut_off) = rows(entries, page, ANSWER / 6, |out, entry| Ok(writeln!(out, "{} {}", program.label(*entry), size(sizes, entry))?))?;
        writeln!(out, "\n{title}{cut_off}{}", if entries.is_empty() { ": none" } else { "" })?;
        out += &listed;
    }
    Ok(out)
}

/// A number of seconds given as the option `name`.
pub(crate) fn seconds_arg(name: &str, seconds: f64) -> Result<Duration> {
    /// As good as no limit, and within what a clock counts to.
    const LONGEST: f64 = 1e9;
    Duration::try_from_secs_f64(seconds.min(LONGEST)).ok().filter(|time| !time.is_zero()).with_context(|| format!("`{name}` is a number of seconds above 0, not {seconds:?}"))
}

/// How long each decompilation of a request on `binary` may take, from its `timeout`. The request
/// as a whole gets its `deadline`, or else the longer of that and its usual time.
pub(crate) fn time_limits(binary: &mut Binary, timeout: Option<f64>, deadline: Option<f64>) -> Result<Duration> {
    let timeout = timeout.map_or(Ok(QUICK), |seconds| seconds_arg("timeout", seconds))?;
    binary.give(deadline.map_or(Ok(REQUEST.max(timeout)), |seconds| seconds_arg("deadline", seconds))?);
    Ok(timeout)
}

pub(crate) fn addr_arg(text: &str) -> Result<u64> {
    parse_addr(text).with_context(|| format!("`{text}` is not a hex address"))
}

/// How an address written with decimal digits only was read, for an error about it: addresses
/// are hex with or without `0x`, and `29760` is not the decimal number.
fn read_as_hex(text: &str) -> String {
    let text = text.trim();
    match text.parse::<u64>() {
        Ok(decimal) if decimal >= 10 => format!(" (`{text}` is read as hex, 0x{text}; decimal {text} is {decimal:#x})"),
        _ => String::new(),
    }
}

/// The entry of the function `text` names or points into. A name first: `add` is a hex number
/// too.
pub(crate) fn resolve_function(binary: &Binary, text: &str) -> Result<u64> {
    match (binary.program.function_named(text), parse_addr(text)) {
        (Ok(entry), _) => Ok(entry),
        (Err(_), Some(addr)) if !binary.program.names_function(text) => binary.program.function_at(addr),
        (Err(error), _) => Err(error),
    }
}

/// As `resolve_function`, but an address of code in no function stands for itself, for a tool that
/// takes code the analysis did not make a function of.
pub(crate) fn resolve_code(binary: &Binary, text: &str) -> Result<u64> {
    match (resolve_function(binary, text), parse_addr(text)) {
        (Err(_), Some(addr)) if !binary.program.names_function(text) => {
            ensure!(binary.program.image.is_code(addr), "{addr:#x} is not code");
            Ok(addr)
        }
        (resolved, _) => resolved,
    }
}

/// The function `text` names, or the address it gives, which stands for exactly that place in the
/// code: where a run is to step over a call, or which code is to be read whoever shares it.
pub(crate) fn resolve_place(binary: &Binary, text: &str) -> Result<u64> {
    match binary.program.function_named(text) {
        Ok(entry) => Ok(entry),
        Err(error) if binary.program.names_function(text) => Err(error),
        Err(_) => parse_addr(text).filter(|&addr| binary.program.image.is_code(addr)).with_context(|| format!("`{text}` is neither a function of the binary nor an address in its code")),
    }
}

/// The address `text` gives if it is one inside the function at `entry`, past its first.
pub(crate) fn inside(binary: &Binary, text: &str, entry: u64) -> Option<u64> {
    parse_addr(text).filter(|&addr| addr != entry && binary.program.owners(addr).contains(&entry))
}

/// The names something is listed under in tables of the program's data: for each slot that
/// holds a pointer to it, the text its partner in the table points to. A scripting language's
/// library pairs each function with its name this way, and a table of types each type with
/// its. In a table of pairs, which neighbour is the partner shows from where the run of
/// pointers begins: the slots pair up from there, name first in one table and second in
/// another. A wider record, which may hold a number among its pointers, opens with its name,
/// as a Python module's list of functions does.
pub(crate) fn table_names(program: &Program, entry: u64) -> Vec<(u64, String)> {
    /// How many slots back from the slot the name that opens its record is looked for.
    const FIELDS: u64 = 8;
    let image = &program.image;
    let pointer = image.machine.pointer_size();
    // A name takes as many lookups as its table has slots before it. A file need not list them in order.
    let by_slot = LazyCell::new(|| {
        let mut slots = Cow::Borrowed(&image.relative_targets);
        if !slots.is_sorted_by_key(|&(slot, _)| slot) {
            slots.to_mut().sort_by_key(|&(slot, _)| slot);
        }
        slots
    });
    let target_of = |slot: u64| by_slot.get(by_slot.partition_point(|&(at, _)| at < slot)).filter(|&&(at, _)| at == slot).map(|&(_, target)| target);
    let name_at = |slot: u64| short_text(image, target_of(slot)?);
    let named = |slot: u64| name_at(slot).is_some();
    let partner = |slot: u64| {
        let mut neighbours = [slot.checked_sub(pointer), slot.checked_add(pointer)].into_iter().flatten().filter(|&at| named(at));
        let pairs = neighbours.any(|name| name.checked_sub(2 * pointer).is_some_and(named) || named(name + 2 * pointer));
        if pairs {
            let before = (1..).take_while(|back| slot.checked_sub(back * pointer).is_some_and(|earlier| target_of(earlier).is_some())).count() as u64;
            // An even number of pointers before it: the slot opens a pair, and its partner follows.
            let partner = if before.is_multiple_of(2) { slot + pointer } else { slot - pointer };
            name_at(partner)
        } else {
            (1..=FIELDS).map_while(|back| slot.checked_sub(back * pointer)).find_map(name_at)
        }
    };
    let slots = image.relative_targets.iter().filter(|&&(slot, target)| target == entry && image.section_at(slot).is_some_and(|section| !section.executable));
    slots.filter_map(|&(slot, _)| Some((slot, partner(slot)?))).collect()
}

/// The text at `addr` read as it lies in data, when it is a short run of printable characters
/// that ends in a zero: a name of two or three letters is too short for `strings` to take.
fn short_text(image: &recore::Image, addr: u64) -> Option<String> {
    let bytes = image.bytes_from(addr).filter(|_| image.section_at(addr).is_some_and(|section| !section.executable))?;
    let end = bytes.iter().take(64).position(|&byte| byte == 0).filter(|&length| length > 0)?;
    std::str::from_utf8(&bytes[..end]).ok().filter(|text| text.chars().all(|c| c.is_ascii_graphic())).map(str::to_string)
}

/// The function names a function's failed assertions would report: `assert` passes the name
/// of the function it was written in, and that text is in the program. It is the function's own
/// name unless the assertion came with a function the compiler inlined, so it is a hint.
pub(crate) fn asserted_names(program: &Program, entry: u64) -> BTreeSet<String> {
    /// How far before the call the instructions that load its arguments are looked for.
    const REACH: u64 = 0x28;
    let identifier = |text: &str| text.len() >= 3 && !text.starts_with(|c: char| c.is_ascii_digit()) && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let body = program.body(entry);
    let asserts = body.iter().flat_map(|&(start, end)| program.calls_in(start, end)).filter(|call| matches!(call.target, CallTarget::Import(slot) if matches!(program.import_name(slot), Some("__assert_fail" | "__assert_rtn" | "__assert"))));
    asserts.flat_map(|call| program.refs_in(call.at.saturating_sub(REACH), call.at)).filter_map(|reference| Some(program.string_at(reference.to)?.text.clone())).filter(|text| identifier(text)).collect()
}

/// Which rows of a list an answer shows, from the options `from` and `limit`. Every list that can
/// be long is cut and gone on with this way.
#[derive(Clone, Copy)]
pub(crate) struct Page {
    /// The first row, from 1.
    pub from: usize,
    /// The most rows, however long they are, if the call says so.
    pub limit: Option<usize>,
    /// The most rows if it does not, of those that fit.
    usual: usize,
}

impl Page {
    pub fn new(from: Option<usize>, limit: Option<usize>) -> Result<Page> {
        ensure!(from != Some(0), "`from` counts from 1");
        ensure!(limit != Some(0), "`limit` is at least 1");
        Ok(Page { from: from.unwrap_or(1), limit, usual: DEFAULT_LIMIT })
    }

    pub fn usual(self, usual: usize) -> Page {
        Page { usual, ..self }
    }

    pub fn most(&self) -> usize {
        self.limit.unwrap_or(self.usual)
    }

    /// What to say of a list of `total` rows of which `count` are shown: nothing if that is all.
    pub fn cut(&self, count: usize, total: usize) -> String {
        let last = self.from - 1 + count;
        let which = match (self.from, count) {
            _ if count == total => return String::new(),
            (1, _) => format!("{count} of {total}"),
            (from, 0) => return format!(" (none from {from} on, of {total})"),
            (from, _) => format!("{from} to {last} of {total}"),
        };
        if last < total { format!(" ({which} shown; `from` {} goes on)", last + 1) } else { format!(" ({which} shown)") }
    }
}

/// What an answer says wherever it leaves something out, so that a part is never taken for
/// the whole: how many of how many it shows, and what to ask to get the rest. Every tool that
/// shortens its answer says so through this. Empty when nothing is left out.
pub(crate) fn cut(shown: usize, total: usize, what: &str, rest: impl std::fmt::Display) -> String {
    if total > shown { format!(" ({shown} of {total} {what}shown; {rest})") } else { String::new() }
}

/// The rows of a list that `page` asks for, and what to say of the others: without a limit as many
/// as `room` characters hold. A first row too long for that by itself, as a class with a thousand
/// methods is, ends at one of its lines.
pub(crate) fn rows<'a, T>(items: &'a [T], page: Page, room: usize, mut row: impl FnMut(&mut String, &'a T) -> Result<()>) -> Result<(String, String)> {
    let mut out = String::new();
    let mut count = 0;
    for item in items.iter().skip(page.from - 1).take(page.most()) {
        let before = out.len();
        row(&mut out, item)?;
        if page.limit.is_none() && out.len() > room {
            if count > 0 {
                out.truncate(before);
            } else {
                count = 1;
                let total = out.lines().count();
                let mut taken = 0;
                let kept: Vec<&str> = out.lines().take_while(|line| {
                    taken += line.len() + 1;
                    taken <= room
                }).collect();
                // One line is not cut.
                if !kept.is_empty() {
                    out = format!("{}\n  ...{}\n", kept.join("\n"), cut(kept.len(), total, "lines ", format_args!("`from` {} with `limit` 1 shows all of it", page.from)));
                }
            }
            break;
        }
        count += 1;
    }
    Ok((out, page.cut(count, items.len())))
}

/// The first `limit` of `items` on one line, and a count of the rest. `rest` says what lists all.
pub(crate) fn few(items: &[String], limit: usize, rest: impl std::fmt::Display) -> String {
    items[..items.len().min(limit)].join(" ") + &cut(limit, items.len(), "", rest)
}

/// A string's text quoted, cut short if it is long.
fn quoted(text: &str) -> String {
    match text.char_indices().nth(TEXT_SHOWN) {
        Some((end, _)) => format!("{:?}...{}", &text[..end], cut(TEXT_SHOWN, text.chars().count(), "characters ", "`strings` with `full` shows it whole")),
        None => format!("{text:?}"),
    }
}

/// Function labels on one line, the first few and a count of the rest.
/// `rest` says what lists them all.
fn labels(binary: &Binary, entries: &BTreeSet<u64>, rest: impl std::fmt::Display) -> String {
    if entries.is_empty() {
        return "none".into();
    }
    let line = entries.iter().take(USERS_SHOWN).map(|&entry| binary.program.label(entry)).collect::<Vec<_>>().join(" ");
    line + &cut(USERS_SHOWN, entries.len(), "", rest)
}

/// The first slots at `addr` when one of them is a pointer, as `{"files", function 0x1402534f0,
/// 0x8}`: each pointer as what it reaches, followed `depth` pointers deep, and other values as
/// numbers, with `...` where the table goes on. Numbers alone are raw data, which `bytes` shows.
fn holding(binary: &Binary, addr: u64, depth: usize) -> Option<String> {
    if depth == 0 {
        return None;
    }
    let table = Table::at(binary, addr, RECORD);
    // Imports alone are the GOT, which much position-independent code refers to.
    table.slots.iter().find(|(_, held)| matches!(held, Held::Pointer(_)))?;
    let last = table.slots.iter().rposition(|(_, held)| held.is_pointer())?;
    let program = &binary.program;
    let brief = |text: &str| match text.char_indices().nth(BRIEF) {
        Some((end, _)) => format!("{:?}...", &text[..end]),
        None => format!("{text:?}"),
    };
    let slots: Vec<String> = table.slots[..=last]
        .iter()
        .map(|&(_, held)| match held {
            Held::Pointer(target) if program.function(target).is_some() => pointed_function(program, target),
            Held::Pointer(target) => match program.string_at(target).map(|string| string.text.clone()).or_else(|| short_text(&program.image, target)) {
                Some(text) => brief(&text),
                None => format!("{target:#x} {}", describe_to(binary, target, depth - 1)),
            },
            Held::Import(name) => format!("import {name}"),
            Held::Number(value) => format!("{value:#x}"),
        })
        .collect();
    let more = if table.end.is_none() { ", ..." } else { "" };
    Some(format!("{{{}{more}}}", slots.join(", ")))
}

/// The comments on addresses inside `body`, in address order.
fn comments<'a>(binary: &'a Binary, body: &[(u64, u64)]) -> Vec<(u64, &'a str)> {
    let mut found: Vec<(u64, &str)> = body.iter().flat_map(|&(start, end)| binary.edits.comments.range(start..end)).map(|(&addr, text)| (addr, text.as_str())).collect();
    found.sort_unstable();
    found
}

/// What lies at a data address, as far as the analysis knows. Data that has no name of its own
/// is told by what it holds, its pointers followed to what they reach.
pub(crate) fn describe(binary: &Binary, addr: u64) -> String {
    describe_to(binary, addr, FOLLOWED)
}

/// The function at `entry`, or the one behind it where it only jumps on, which is the one a
/// reader of a table looks for.
fn pointed_function(program: &Program, entry: u64) -> String {
    match program.behind(entry) {
        Some(function) => format!("function {} through a stub", program.label(function)),
        None => format!("function {}", program.label(entry)),
    }
}

/// How many pointers deep `describe` follows data.
const FOLLOWED: usize = 2;
/// The slots of a record `describe` shows, and the characters of each string in it.
const RECORD: usize = 4;
const BRIEF: usize = 40;
/// The most slots of a table `addr` counts and `xrefs` lists.
const LONGEST: usize = 4096;

fn describe_to(binary: &Binary, addr: u64, depth: usize) -> String {
    let held = || holding(binary, addr, depth).map_or_else(String::new, |record| format!(", holding {record}"));
    if let Some((_, name, kind)) = binary.edits.globals(&binary.program.analysis).into_iter().find(|global| global.0 == addr) {
        return format!("{name}{}{}", kind.map_or_else(String::new, |kind| format!(" ({kind})")), held());
    }
    if let Some(string) = binary.program.string_at(addr) {
        return format!("string {}", quoted(&string.text));
    }
    // Text too short to be among the strings, as `xrefs` shows it where a table points to it.
    let pointed_to = || binary.program.image.relative_targets.iter().any(|&(_, target)| target == addr);
    if let Some(text) = short_text(&binary.program.image, addr).filter(|_| pointed_to()) {
        return format!("text {text:?}");
    }
    let object = binary.objects().at(addr);
    if let Some((start, name, layout)) = object.filter(|object| object.0 != addr) {
        return match layout.pointers.iter().find(|member| member.0 == addr - start) {
            Some((_, path, _)) => format!("{name}.{path}, in {name}, a struct {}", layout.name),
            None => format!("{name}+{:#x}, in a struct {}", addr - start, layout.name),
        };
    }
    if let Some(name) = binary.program.image.symbol_names.get(&addr).filter(|_| binary.program.function(addr).is_none()) {
        let image = &binary.program.image;
        let name = match object {
            Some((_, _, layout)) => format!("{name}, a struct {} by the prototypes of the functions it holds", layout.name),
            None => name.clone(),
        };
        // A raw image carries no names but a kernel's kallsyms: its layout gives them, with its
        // machine or in a names file.
        let source = if image.format == Format::Raw && image.kernel_image {
            "a name the kernel's kallsyms gives"
        } else if image.format == Format::Raw {
            "a name the layout gives"
        } else if image.il2cpp.as_ref().is_some_and(|il2cpp| il2cpp.is_usage(addr)) {
            "a usage slot the IL2CPP metadata names, which holds it once the runtime fills it in"
        } else {
            "a name the file carries"
        };
        let bits: Vec<String> = recore::hardware::bits(image, addr).into_iter().map(|(bit, name)| format!("{name} is bit {bit:#x}")).collect();
        return format!("{name}, {source}{}{}", if bits.is_empty() { String::new() } else { format!(" ({})", bits.join(", ")) }, held());
    }
    if let Some(name) = binary.program.import_name(addr) {
        return format!("import slot of {name}");
    }
    if binary.program.function(addr).is_some() {
        return pointed_function(&binary.program, addr);
    }
    if let Some(class) = binary.program.analysis.classes.iter().find(|class| class.vtable == addr) {
        return format!("vtable of {}", class.name);
    }
    match binary.program.image.section_at(addr) {
        Some(section) if section.executable => pool_word(binary, addr, depth).or_else(|| table_entry(binary, addr)).unwrap_or_else(|| format!("code in {}", binary.program.site_label(addr))),
        Some(section) => match holding(binary, addr, depth) {
            Some(record) => format!("{} holding {record}", section.name),
            None => section.name.clone(),
        },
        // On a machine with several memories, which one says more than that it holds no bytes.
        None if binary.program.image.is_zero_filled(addr) && recore::hardware::space(&binary.program.image, addr).is_some() => recore::hardware::place(&binary.program.image, addr),
        None if binary.program.image.is_zero_filled(addr) => "uninitialized data".into(),
        None => "not mapped".into(),
    }
}

/// How many of the instructions that load a literal pool word its description names.
const POOL_LOADS_SHOWN: usize = 3;

/// What the word of a literal pool at `addr` holds, and the code that loads it.
fn pool_word(binary: &Binary, addr: u64, depth: usize) -> Option<String> {
    let program = &binary.program;
    let loads = program.pool_loads(addr);
    let &(first, (start, end)) = loads.first()?;
    let value = program.image.bytes_from(start)?.get(..(end - start) as usize)?.iter().rev().fold(0, |value, &byte| value << 8 | u64::from(byte));
    // The loader relocates a word that is an address in a file with relative relocations. Any
    // other is an offset, which the code adds the PC or a base to, or a plain number.
    let relocated = &program.image.relative_targets;
    let target = relocated.iter().find(|&&(slot, _)| slot == start).map(|&(_, target)| target);
    let target = target.or_else(|| program.refs_in(first, first + 1).find(|reference| !reference.access).map(|reference| reference.to));
    let meaning = match target {
        Some(target) if depth > 0 => format!(" ({})", describe_to(binary, target, depth - 1)),
        None if !relocated.is_empty() => " (an offset or a number, not an address in this file)".into(),
        _ => String::new(),
    };
    let mut sites: Vec<String> = loads.iter().take(POOL_LOADS_SHOWN).map(|&(load, _)| format!("{load:#x} in {}", program.site_label(load))).collect();
    if let Some(more) = loads.len().checked_sub(POOL_LOADS_SHOWN).filter(|&more| more > 0) {
        sites.push(format!("and {more} more"));
    }
    Some(format!("a literal pool word, not code, holding {value:#x}{meaning}, loaded at {}", sites.join(", ")))
}

/// The jumps that read the jump tables that [`Program::table_entries`] found.
fn table_jumps(program: &Program, tables: &[(&JumpTable, usize)]) -> Option<String> {
    let jumps: Vec<String> = tables.iter().map(|(table, _)| format!("{:#x} in {}", table.jump, program.site_label(table.jump))).collect();
    Some(format!("read by the jump at {}", few(&jumps, USERS_SHOWN, format_args!("`xrefs` of {:#x} lists all", tables.first()?.0.table))))
}

/// Which entry of a jump table among the code is at `addr`, or which byte of the table of indexes
/// after one, where it leads, and the jump that reads it.
fn table_entry(binary: &Binary, addr: u64) -> Option<String> {
    let program = &binary.program;
    let tables = program.table_entries(addr);
    let &(table, index) = tables.first()?;
    let target = match table.entries().nth(index)? {
        Some(target) => format!("which leads to {target:#x}"),
        None => "a case that never happens".into(),
    };
    let place = match table.entry_at(addr) {
        Some(_) => format!("entry {}, from 0, of the jump table at {:#x}, not code", code::number(index), table.table),
        None => format!("byte {}, from 0, of the byte table at {:#x}, not code, which holds index {} into the jump table at {:#x}", code::number((addr - table.end()) as usize), table.end(), code::number(index), table.table),
    };
    Some(format!("{place}, {target}, {}", table_jumps(program, &tables)?))
}

/// What a pointer-sized slot of data holds.
#[derive(Clone, Copy)]
enum Held<'a> {
    Pointer(u64),
    /// The import the loader puts there.
    Import(&'a str),
    /// Any other value, such as a count, a flag or a null.
    Number(u64),
}

impl Held<'_> {
    fn is_pointer(self) -> bool {
        !matches!(self, Held::Number(_))
    }
}

/// The data at an address, a pointer-sized slot at a time.
struct Table<'a> {
    slots: Vec<(u64, Held<'a>)>,
    /// Where something else begins, or `None` when the table goes on past the slots read.
    end: Option<u64>,
    /// How far to trust `end`.
    extent: Extent,
}

enum Extent {
    /// The table says itself how long it is.
    Known,
    /// The next address that has a name, a reference or a string, or the end of the section.
    Next,
    /// The same, and nothing refers to the table's own address either. The tables after it may
    /// be as unknown, and are then counted with it.
    Unreferenced,
}

impl<'a> Table<'a> {
    /// The slots from `addr` to the next address that has a name or that code or another pointer
    /// refers to, `longest` at most. Empty slots do not end it: a struct of functions such as
    /// Linux's `file_operations` leaves out most of them. Only a class's vtable and an object of a
    /// known struct say how long they are.
    fn at(binary: &'a Binary, addr: u64, longest: usize) -> Table<'a> {
        let program = &binary.program;
        let image = &program.image;
        // An import the program calls through is nearly always a slot of the loader's table, whose
        // other slots say nothing of it. A table of the program's own that starts so is not listed.
        let import = image.import_slots.contains_key(&addr) && program.calls_to(addr).next().is_some();
        let Some(section) = image.section_at(addr).filter(|section| !section.executable && !import) else {
            return Table { slots: Vec::new(), end: Some(addr), extent: Extent::Known };
        };
        let size = image.machine.pointer_size();
        let reach = addr.saturating_add(longest as u64 * size);
        let vtable = || program.analysis.classes.iter().find(|class| class.vtable == addr && !class.objc).map(|class| addr + class.methods.len() as u64 * size);
        let object = || binary.objects().at(addr).filter(|object| object.0 == addr).map(|(_, _, layout)| addr.saturating_add(layout.size));
        let known = object().or_else(vtable);
        // Every slot is read below, so the pointers among them are looked up once, here.
        let mut end = known.unwrap_or(section.end()).min(section.end());
        let (mut relocated, mut relocated_to) = (BTreeSet::new(), false);
        for &(slot, target) in &image.relative_targets {
            if (addr..reach).contains(&slot) {
                relocated.insert(slot);
            }
            relocated_to |= target == addr;
            // An empty list's head points to itself, twice.
            if known.is_none() && target > addr && target < end && slot != target && slot.checked_sub(size) != Some(target) {
                end = target;
            }
        }
        if known.is_none() {
            // Code reads and writes the fields of an object as it does variables of their own. They
            // are taken for fields where the same function also refers to the object.
            let refers = |function: &u64| program.body(*function).iter().any(|&(start, end)| program.refs_in(start, end).any(|reference| reference.to == addr));
            let object = relocated_to || program.refs_to(addr).any(|reference| !reference.access);
            let field = |reference: &DataRef| object && reference.access && program.owners(reference.from).iter().any(refers);
            let strings = &program.analysis.strings;
            let string = strings.get(strings.partition_point(|string| string.addr <= addr)).map(|string| string.addr);
            end = string.map_or(end, |string| string.min(end));
            let begins = |at: &u64| program.refs_to(*at).any(|reference| !field(reference)) || image.symbol_names.contains_key(at);
            end = (addr + 1..end.min(reach.saturating_add(1))).find(begins).unwrap_or(end);
        }
        let stubs = LazyCell::new(|| if image.machine == Machine::Aarch64 { Arm64::plt_stubs(image) } else { X86::<64, false>::plt_stubs(image) });
        let held = |slot: u64, bytes: &[u8]| {
            let value = bytes.iter().rev().fold(0, |value, &byte| value << 8 | u64::from(byte));
            // Without relocations to say so, a value that lies in the image is taken for a pointer.
            if relocated.contains(&slot) || image.relative_targets.is_empty() && image.section_at(value).is_some() {
                // A pointer to a Thumb function has its low bit set.
                let thumb = matches!(image.machine, Machine::Arm | Machine::Thumb) && image.is_code(value & !1);
                return Held::Pointer(if thumb { value & !1 } else { value });
            }
            // What a kernel module takes from the kernel has an address too, which recore gave it:
            // that of a stub where the module also calls it, and otherwise of memory with its name.
            let from_kernel = || match image.section_at(value) {
                _ if !image.kernel_module => None,
                Some(section) if section.is_stubs() => image.import_slots.get(stubs.get(&value)?),
                Some(_) => None,
                None => image.symbol_names.get(&value),
            };
            match image.import_slots.get(&slot).or_else(from_kernel) {
                Some(name) => Held::Import(name),
                None => Held::Number(value),
            }
        };
        let bytes = image.bytes_from(addr).unwrap_or_default();
        let slots = bytes.chunks_exact(size as usize).zip((addr..end.min(reach)).step_by(size as usize)).map(|(bytes, slot)| (slot, held(slot, bytes))).collect();
        let named = relocated_to || image.symbol_names.contains_key(&addr) || program.refs_to(addr).next().is_some();
        let extent = if known.is_some() { Extent::Known } else if named { Extent::Next } else { Extent::Unreferenced };
        Table { slots, end: Some(end).filter(|&end| end <= reach), extent }
    }

    /// The table `addr` is in past its first slot: the nearest address before it that has a name or
    /// that code or another pointer refers to, where a table from there reaches `addr`.
    fn around(binary: &'a Binary, addr: u64) -> Option<(u64, Table<'a>)> {
        let program = &binary.program;
        let image = &program.image;
        let section = image.section_at(addr).filter(|section| !section.executable)?;
        let size = image.machine.pointer_size();
        let first = section.addr.max(addr.saturating_sub(LONGEST as u64 * size));
        let begins = |at: &u64| image.symbol_names.contains_key(at) || program.refs_to(*at).any(|reference| !reference.access);
        let named = (1..).map_while(|back| addr.checked_sub(back * size)).take_while(|&at| at >= first).find(begins);
        let pointed_to = image.relative_targets.iter().map(|&(_, target)| target).filter(|&target| target >= first && target < addr && (addr - target).is_multiple_of(size)).max();
        let start = named.max(pointed_to)?;
        let table = Table::at(binary, start, LONGEST);
        (table.slots.last()?.0 >= addr).then_some((start, table))
    }

    /// How many slots it has and what they hold, as `20 slots to the next name, reference or
    /// string, at 0x4978: 4 with a function, 1 with another pointer`. `None` without a pointer in it.
    fn count(&self, binary: &Binary) -> Option<String> {
        let pointers = self.slots.iter().filter(|(_, held)| held.is_pointer()).count();
        if pointers == 0 {
            return None;
        }
        let functions = self.slots.iter().filter(|(_, held)| matches!(held, Held::Pointer(target) if binary.program.function(*target).is_some())).count();
        let imports = self.slots.iter().filter(|(_, held)| matches!(held, Held::Import(_))).count();
        let section = |end: u64| binary.program.image.section_at(self.slots[0].0).filter(|section| section.end() == end);
        let end = match (self.end, &self.extent) {
            (None, _) => "or more".into(),
            (Some(end), Extent::Known) => format!("to {end:#x}"),
            (Some(end), _) => match section(end) {
                Some(section) => format!("to the end of {}, at {end:#x}", section.name),
                None => format!("to the next name, reference or string, at {end:#x}"),
            },
        };
        let several = if matches!(self.extent, Extent::Unreferenced) && self.slots.len() > 1 { "; nothing refers to this address, so they may be several tables" } else { "" };
        let counts = [(functions, "a function"), (imports, "an import"), (pointers - functions - imports, "another pointer")];
        let counts: Vec<String> = counts.into_iter().filter(|(count, _)| *count > 0).map(|(count, what)| format!("{count} with {what}")).collect();
        Some(format!("{} slot{} {end}: {}{several}", self.slots.len(), if self.slots.len() == 1 { "" } else { "s" }, counts.join(", ")))
    }
}

options! {
    struct Unnamed {
        space: Option<String> = json!({ "type": "string", "description": "Only the addresses in this memory of an 8051: `sfr`, `xdata` or `idata`." }),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = schema::limit(),
    }
}

fn unnamed(binary: &mut Binary, args: Unnamed) -> Result<String> {
    let program = &binary.program;
    let is_named = |addr: u64| program.image.symbol_names.contains_key(&addr) || binary.edits.names.contains_key(&addr);
    let space = |addr: u64| recore::hardware::space(&program.image, addr).map(|(space, _)| space);
    let mut found = recore::hardware::unnamed(program, is_named);
    let mut spaces: BTreeMap<&str, usize> = BTreeMap::new();
    found.iter().filter_map(|accessed| space(accessed.addr)).for_each(|space| *spaces.entry(space).or_default() += 1);
    if let Some(wanted) = &args.space {
        ensure!(spaces.contains_key(wanted.as_str()), "no unnamed address is in a space called `{wanted}`: the code reaches {}", if spaces.is_empty() { "one space only".to_string() } else { spaces.keys().copied().collect::<Vec<_>>().join(", ") });
        found.retain(|accessed| space(accessed.addr) == Some(wanted));
    }
    let within = match &args.space {
        Some(space) => format!(" in {space}"),
        None if spaces.is_empty() => String::new(),
        None => format!(": {}", spaces.iter().map(|(space, count)| format!("{count} in {space}")).collect::<Vec<_>>().join(", ")),
    };
    let (listed, cut) = rows(&found, Page::new(args.from, args.limit)?, ANSWER, |out, accessed| {
        let place = recore::hardware::place(&program.image, accessed.addr);
        writeln!(out, "{:#x} {place}: {} reads, {} writes, in {} functions: {}", accessed.addr, accessed.reads, accessed.writes, accessed.functions.len(), labels(binary, &accessed.functions, format_args!("xrefs {:#x}", accessed.addr)))?;
        Ok(())
    })?;
    Ok(format!("{} data addresses without a name{within}{cut}\n{listed}", found.len()))
}

options! {
    struct Summary {}
}

fn summary(binary: &mut Binary, _: Summary) -> Result<String> {
    let Program { image, analysis, .. } = &binary.program;
    let format = match image.format {
        Format::Elf => "ELF",
        Format::Pe => "PE",
        Format::MachO => "Mach-O",
        Format::Raw => "raw",
    };
    let machine = match image.machine {
        Machine::X86 => "x86 (32-bit)",
        Machine::X86_64 => "x86-64",
        Machine::Aarch64 => "AArch64",
        Machine::I8051 => "8051",
        Machine::Thumb => "Cortex-M (Thumb)",
        Machine::Arm => "ARM (32-bit, A32 and Thumb)",
    };
    let mut out = String::new();
    writeln!(out, "{}: {format}, {machine}, image base {:#x}, entry {:#x}", image.name, image.base, image.entry)?;
    writeln!(
        out,
        "{} functions ({} never return), {} instructions, {} calls, {} imports, {} strings, {} jump tables",
        binary.program.functions().count(),
        binary.program.functions().filter(|f| f.noreturn).count(),
        analysis.instructions,
        analysis.calls.len(),
        analysis.imports.len(),
        analysis.strings.len(),
        analysis.jump_tables.len(),
    )?;
    if let Some(il2cpp) = &image.il2cpp {
        writeln!(
            out,
            "Unity IL2CPP build, named from its global-metadata.dat (version {}): {} types, {} methods with code, {} generic method instances, {} usage slots. Methods take a trailing MethodInfo; `this->klass->Name` is a virtual call to the method of that name",
            il2cpp.version,
            il2cpp.types.len(),
            il2cpp.methods.iter().filter(|method| method.addr.is_some()).count(),
            il2cpp.generic_methods.len(),
            il2cpp.usages.len(),
        )?;
    }
    if let Some(banking) = recore::i8051::banking_summary(image, analysis) {
        writeln!(out, "{banking}")?;
    }
    writeln!(out, "analyzed in {:.0} ms, kept until the file changes", binary.analysis_ms)?;
    let edits = &binary.edits;
    writeln!(out, "edits: {} names, {} named variables, {} comments, {} declarations, {} typed data, saved in {}", edits.names.len(), edits.locals.values().map(|names| names.len()).sum::<usize>(), edits.comments.len(), edits.declarations.len(), edits.types.len(), binary.edits_file().display())?;
    writeln!(out, "sections:")?;
    for section in image.sections.iter().take(DEFAULT_LIMIT) {
        let kind = if section.executable { "code" } else if section.writable { "data" } else { "read-only data" };
        let stored = section.file_offset.map_or_else(String::new, |offset| format!(", file offset {offset:#x}"));
        writeln!(out, "  {:#x}-{:#x} {} ({kind}{stored})", section.addr, section.end(), section.name)?;
    }
    if image.sections.len() > DEFAULT_LIMIT {
        writeln!(out, "  ...{}", cut(DEFAULT_LIMIT, image.sections.len(), "sections ", "`addr` says which one an address is in"))?;
    }
    for (start, end) in &image.zero_filled {
        writeln!(out, "  {start:#x}-{end:#x} uninitialized data (zero-filled at load, not in the file)")?;
    }
    Ok(out)
}

options! {
    struct Strings {
        pattern: Option<String> = schema::pattern("text"),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = schema::limit(),
        #[serde(default)]
        full: bool = json!({ "type": "boolean", "description": "Print long strings whole. They are cut to 200 characters otherwise." }),
    }
}

fn strings(binary: &mut Binary, args: Strings) -> Result<String> {
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let found: Vec<_> = binary.program.analysis.strings.iter().filter(|s| matches(&s.text, pattern.as_ref())).collect();
    let (listed, cut) = rows(&found, Page::new(args.from, args.limit)?, ANSWER, |out, string| {
        let users = binary.program.users(binary.program.refs_to(string.addr).map(|r| r.from));
        // A string no instruction refers to is reached through a pointer in data, which `xrefs` shows.
        let text = if args.full { format!("{:?}", string.text) } else { quoted(&string.text) };
        writeln!(out, "{:#x} {text}{} used by: {}", string.addr, if string.wide { " (UTF-16)" } else { "" }, labels(binary, &users, format_args!("`xrefs` of {:#x} lists all", string.addr)))?;
        Ok(())
    })?;
    Ok(format!("{} strings{cut}\n{listed}", found.len()))
}

options! {
    struct Imports {
        pattern: Option<String> = schema::pattern("import name"),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = schema::limit(),
    }
}

fn imports(binary: &mut Binary, args: Imports) -> Result<String> {
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let found: Vec<_> = binary.program.analysis.imports.iter().filter(|i| matches(&i.name, pattern.as_ref())).collect();
    let (listed, cut) = rows(&found, Page::new(args.from, args.limit)?, ANSWER, |out, import| {
        let callers = binary.program.users(binary.program.calls_to(import.slot).map(|call| call.at));
        writeln!(out, "{} (slot {:#x}){} called by: {}", import.name, import.slot, if import.noreturn { ", never returns" } else { "" }, labels(binary, &callers, format_args!("`xrefs` of {:#x} lists all", import.slot)))?;
        Ok(())
    })?;
    Ok(format!("{} imports{cut}\n{listed}", found.len()))
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Sort {
    #[default]
    Address,
    Size,
    Callers,
}

options! {
    struct Functions {
        pattern: Option<String> = schema::pattern("function name"),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = schema::limit(),
        #[serde(default)]
        sort: Sort = json!({ "type": "string", "enum": ["address", "size", "callers"], "description": "Ascending address (default), largest first, or called by the most functions first." }),
    }
}

fn functions(binary: &mut Binary, args: Functions) -> Result<String> {
    let sizes = binary.program.sizes();
    let size = |entry: u64| sizes.get(&entry).copied().unwrap_or(0);
    // Without a pattern every function is listed; with one, only functions that have a name.
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let mut found: Vec<_> = binary.program.functions().filter(|f| pattern.is_none() || f.name.as_deref().is_some_and(|name| matches(name, pattern.as_ref()))).collect();
    let callers = |entry: u64| binary.program.users(binary.program.sites_reaching(entry)).len();
    match args.sort {
        Sort::Address => {}
        Sort::Size => found.sort_by_key(|f| std::cmp::Reverse(size(f.addr))),
        Sort::Callers => found.sort_by_cached_key(|f| std::cmp::Reverse(callers(f.addr))),
    }
    let (listed, cut) = rows(&found, Page::new(args.from, args.limit)?, ANSWER, |out, function| {
        writeln!(out, "{:#x} {} {} {}", function.addr, size(function.addr), callers(function.addr), function.name.as_deref().unwrap_or("-"))?;
        Ok(())
    })?;
    Ok(format!("{} functions{cut}\naddress size callers name\n{listed}", found.len()))
}

options! {
    struct Function {
        function: Option<String> = schema::function(),
        addr: Option<String> = schema::addr("The same as `function`, by an address inside it"),
        name: Option<String> = json!({ "type": "string", "description": "The same as `function`, by its name or a part of it that only one function has." }),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = json!({ "type": "integer", "minimum": 1, "description": format!("Most rows of each of its lists (default {DEFAULT_LIMIT}, or as many as fit).") }),
        #[serde(default)]
        sites: bool = json!({ "type": "boolean", "description": "List every call of a function that makes many. Without it each callee is listed once, at its first call, with the number of calls." }),
    }
}

fn function(binary: &mut Binary, args: Function) -> Result<String> {
    let entry = match (&args.function, &args.addr, &args.name) {
        (Some(function), None, None) => resolve_function(binary, function)?,
        (None, Some(addr), None) => binary.program.function_at(addr_arg(addr)?)?,
        (None, None, Some(name)) => binary.program.function_named(name)?,
        _ => bail!("`function` needs `function`, a name or an address"),
    };
    /// Characters of one of the lists, of which the calls, the strings and the globals can be long.
    const LIST: usize = ANSWER / 4;
    /// Calls up to which each is listed. Of more, a callee is listed once, at its first call.
    const EACH: usize = 20;
    let page = Page::new(args.from, args.limit)?;
    let body = binary.program.body(entry);
    let mut out = String::new();
    let extent: Vec<String> = body.iter().map(|(start, end)| format!("{start:#x}-{end:#x}")).collect();
    let noreturn = binary.program.function(entry).is_some_and(|f| f.noreturn);
    let size: u64 = body.iter().map(|(start, end)| end - start).sum();
    writeln!(out, "function {}: {size} bytes at {}{}", binary.program.label(entry), few(&extent, USERS_SHOWN, "`disassemble` goes through them"), if noreturn { ", never returns" } else { "" })?;
    if let Some(inside) = args.function.or(args.addr).and_then(|text| inside(binary, &text, entry)) {
        writeln!(out, "{inside:#x} is inside it, not a function of its own")?;
    }

    // Functions with the same code are often one, which may then stand in thousands of tables.
    let tables = table_names(&binary.program, entry).into_iter().map(|(slot, name)| format!("listed as {name:?} in the table at {slot:#x}"));
    let classes = binary.program.analysis.classes.iter().filter(|class| !class.objc);
    let slots = classes.flat_map(|class| class.methods.iter().enumerate().filter(|&(_, &method)| method == entry).map(move |(index, _)| format!("virtual function {index} of {} (vtable {:#x})", class.name, class.vtable)));
    let places: Vec<String> = tables.chain(slots).collect();
    let (listed, cut) = rows(&places, page.usual(USERS_SHOWN), LIST, |out, place| Ok(writeln!(out, "{place}")?))?;
    out += &listed;
    if !cut.is_empty() {
        writeln!(out, "...{cut}")?;
    }
    let asserted = asserted_names(&binary.program, entry);
    if !asserted.is_empty() {
        writeln!(out, "its assertions name {}: its own name, or that of a function compiled into it", asserted.iter().map(|name| format!("`{name}`")).collect::<Vec<_>>().join(", "))?;
    }
    for (addr, comment) in comments(binary, &body) {
        writeln!(out, "// {addr:#x}: {comment}")?;
    }
    let graph = recore::cfg::cfg(&binary.program.image, &binary.program.analysis, &body);
    writeln!(out, "{} basic blocks, {} instructions; `disassemble` lists them", graph.blocks.len(), graph.instructions.len())?;
    let callers = binary.program.users(binary.program.sites_reaching(entry));
    let by_message = binary.program.sends_to(entry).count();
    let how = if by_message == 0 { String::new() } else { format!(", {by_message} of the call sites by message send") };
    writeln!(out, "called by ({}{how}): {}", callers.len(), labels(binary, &callers, format_args!("`xrefs` of {entry:#x} lists all")))?;

    let unresolved = graph.unresolved_calls.iter().map(|&site| (site, None));
    let calls: Vec<_> = unresolved.chain(body.iter().flat_map(|&(start, end)| binary.program.calls_in(start, end)).map(|call| (call.at, Some(call)))).collect();
    let to = |call: Option<&CallSite>| {
        let Some(call) = call else { return "calls through a register or pointer the analysis could not resolve".to_string() };
        let target = match call.target {
            CallTarget::Function(target) => binary.program.label(target),
            CallTarget::Import(slot) => binary.program.import_name(slot).unwrap_or("?").to_string(),
        };
        // A message send names its selector, and the one method this binary has for it.
        let target = match recore::objc::send_at(&binary.program.analysis, call.at) {
            Some(send) => format!("{}{}", send.label(), send.implementation.map_or_else(String::new, |method| format!(", implemented only by {}", binary.program.label(method)))),
            None => target,
        };
        format!("{} {target}", if call.tail { "tail-calls" } else { "calls" })
    };
    let each = args.sites || calls.len() <= EACH;
    let mut listed: Vec<(u64, String, usize)> = Vec::new();
    let mut first: FxHashMap<String, usize> = FxHashMap::default();
    for &(site, call) in &calls {
        let to = to(call);
        match first.get(&to).filter(|_| !each) {
            Some(&index) => listed[index].2 += 1,
            None => {
                first.insert(to.clone(), listed.len());
                listed.push((site, to, 1));
            }
        }
    }
    let grouped = if listed.len() < calls.len() { format!(", {} in all, `sites` lists each", calls.len()) } else { String::new() };
    let (listed, cut) = rows(&listed, page, LIST, |out, (site, to, count)| Ok(writeln!(out, "  {site:#x} {to}{}", if *count > 1 { format!(", {count} times") } else { String::new() })?))?;
    writeln!(out, "calls{grouped}{cut}:")?;
    out += &listed;
    if let Some(next) = binary.program.function(entry).and_then(|function| function.runs_on) {
        writeln!(out, "  runs on into {}, which returns for both", binary.program.label(next))?;
    }

    // Per address referred to: the instructions that read or write it, and those that take it.
    let mut targets: BTreeMap<u64, [Vec<u64>; 2]> = BTreeMap::new();
    for reference in body.iter().flat_map(|&(start, end)| binary.program.refs_in(start, end)) {
        targets.entry(reference.to).or_default()[usize::from(reference.access)].push(reference.from);
    }
    let sites = |addr: u64, sites: &[u64]| few(&sites.iter().map(|site| format!("{site:#x}")).collect::<Vec<_>>(), USERS_SHOWN, format_args!("`xrefs` of {addr:#x} lists all"));
    let (mut strings, globals): (Vec<_>, Vec<_>) = targets.iter().partition(|(addr, _)| binary.program.string_at(**addr).is_some());
    // In the order the code comes to them, which for the messages of a function is their order.
    strings.sort_by_key(|(_, [taken, accessed])| taken.iter().chain(accessed).min().copied());
    let (listed, cut) = rows(&strings, page, LIST, |out, (addr, [taken, _])| Ok(writeln!(out, "  {addr:#x} {} at {}", quoted(&binary.program.string_at(**addr).expect("partitioned on it").text), sites(**addr, taken))?))?;
    writeln!(out, "strings, in the order the code uses them{cut}:")?;
    out += &listed;
    let (listed, cut) = rows(&globals, page, LIST, |out, (addr, [taken, accessed])| {
        let uses: Vec<String> = [("read or written at", accessed), ("address taken at", taken)]
            .into_iter()
            .filter(|(_, at)| !at.is_empty())
            .map(|(how, at)| format!("{how} {}", sites(**addr, at)))
            .collect();
        // A function that reads a table is after all of it, not its first entry.
        let tables = binary.program.table_entries(**addr);
        let table = table_jumps(&binary.program, &tables).filter(|_| tables[0].0.table == **addr).map(|jumps| format!("jump table, {jumps}"));
        Ok(writeln!(out, "  {addr:#x} {}: {}", table.unwrap_or_else(|| describe(binary, **addr)), uses.join("; "))?)
    })?;
    writeln!(out, "globals{cut}:")?;
    out += &listed;
    Ok(out)
}

options! {
    struct Xrefs {
        addr: Option<String> = schema::addr("The function entry or data address"),
        offset: Option<String> = schema::addr("Instead of `addr`: the offset of a field in a structure. Lists the functions that read or write memory at that offset from a register, which is how to find who sets or uses a field"),
        function: Option<String> = json!({ "type": "string", "description": "With `offset`, look in this function only. Alone, the function to list the references to: its name, or a hex address anywhere inside it." }),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = schema::limit(),
    }
}

/// The instructions that reach memory at `offset` from a register, by function: where code
/// uses the field at that offset of some structure.
fn field_xrefs(binary: &Binary, offset: u64, function: Option<&str>, page: Page) -> Result<String> {
    let program = &binary.program;
    let only = function.map(|function| resolve_function(binary, function)).transpose()?;
    let mut found: Vec<(u64, Vec<(u64, FieldUse)>)> = program
        .functions()
        .filter(|candidate| only.is_none_or(|entry| entry == candidate.addr))
        .map(|candidate| (candidate.addr, recore::cfg::field_uses(&program.image, &program.body(candidate.addr), offset)))
        .filter(|(_, uses)| !uses.is_empty())
        .collect();
    found.sort_by_key(|(entry, _)| *entry);
    // One function asked for is listed whole.
    let most = if only.is_some() { usize::MAX } else { USERS_SHOWN };
    let (listed, cut) = rows(&found, page, ANSWER, |out, (entry, uses)| {
        let by = |wanted: FieldUse| few(&uses.iter().filter(|used| used.1 == wanted).map(|used| format!("{:#x}", used.0)).collect::<Vec<_>>(), most, format_args!("with `function` {entry:#x} all are listed"));
        let parts: Vec<String> = [("writes at", FieldUse::Write), ("reads at", FieldUse::Read), ("takes its address at", FieldUse::Address)].into_iter().filter(|(_, wanted)| uses.iter().any(|used| used.1 == *wanted)).map(|(how, wanted)| format!("{how} {}", by(wanted))).collect();
        Ok(writeln!(out, "{} {}", program.label(*entry), parts.join("; "))?)
    })?;
    let mut out = String::new();
    writeln!(out, "{} functions reach memory at {offset:#x} from a register{cut}", found.len())?;
    writeln!(out, "these are the uses of a field at that offset of any structure; whether it is the same structure is for the code to show")?;
    Ok(out + &listed)
}

/// The slots of `table`, one a line with what each holds: `limit` lines at most, or without
/// one as many as fit beside the references, `DEFAULT_LIMIT` at most. Empty slots in
/// a row share one line, and so do numbers that are too many to be the fields of a struct.
fn slot_lines(binary: &Binary, table: &Table, limit: Option<usize>) -> Result<String> {
    /// Numbers in a row that still get a line each.
    const NUMBERS: usize = 4;
    let program = &binary.program;
    let start = table.slots[0].0;
    let mut out = String::new();
    let kind = |held: Held| match held {
        Held::Number(0) => 0,
        Held::Number(_) => 1,
        _ => 2,
    };
    let mut lines = 0;
    for run in table.slots.chunk_by(|(_, one), (_, next)| kind(*one) == kind(*next)) {
        let folded = match run[0].1 {
            Held::Number(0) => Some("empty"),
            Held::Number(_) if run.len() > NUMBERS => Some("not pointers; `bytes` shows them"),
            _ => None,
        };
        let rows = if folded.is_some() { &run[..1] } else { run };
        for &(slot, held) in rows {
            if lines == limit.unwrap_or(DEFAULT_LIMIT) || limit.is_none() && out.len() > ANSWER / 2 {
                writeln!(out, "  ... the table goes on; `xrefs` of {slot:#x} reads on")?;
                return Ok(out);
            }
            lines += 1;
            let at = format!("{slot:#x} +{:#x}", slot - start);
            match (held, folded) {
                (_, Some(what)) if run.len() > 1 => writeln!(out, "  {at} to +{:#x}: {} slots {what}", run[run.len() - 1].0 - start, run.len())?,
                (_, Some(what)) => writeln!(out, "  {at} {what}")?,
                (Held::Pointer(target), _) => match short_text(&program.image, target).filter(|_| program.string_at(target).is_none() && program.function(target).is_none()) {
                    // A name too short to be among the strings is still read where a table points to it.
                    Some(text) => writeln!(out, "  {at} -> {target:#x} text {text:?}")?,
                    None => writeln!(out, "  {at} -> {target:#x} {}", describe(binary, target))?,
                },
                (Held::Import(name), _) => writeln!(out, "  {at} -> import {name}")?,
                (Held::Number(value), _) => writeln!(out, "  {at} {value:#x}, not a pointer")?,
            }
        }
    }
    if let (None, Some((last, _))) = (table.end, table.slots.last()) {
        writeln!(out, "  ... the table may go on; `xrefs` of {:#x} reads on", last + program.image.machine.pointer_size())?;
    }
    Ok(out)
}

fn xrefs(binary: &mut Binary, args: Xrefs) -> Result<String> {
    let page = Page::new(args.from, args.limit)?;
    let addr = match (&args.addr, &args.offset) {
        (Some(addr), None) => addr_arg(addr)?,
        (None, Some(offset)) => return field_xrefs(binary, addr_arg(offset)?, args.function.as_deref(), page),
        (Some(_), Some(_)) => bail!("`xrefs` takes `addr` or `offset`, not both: `addr` for what refers to an address, `offset` alone for what uses the field at that offset of a structure. For the slot at an offset in a table, give the slot's own address as `addr`"),
        (None, None) => resolve_function(binary, args.function.as_deref().context("`xrefs` needs either `addr` or `offset`, or a `function`")?)?,
    };
    let program = &binary.program;
    // What refers to it, the fewest and most telling first: pointers in data, which are tables
    // of strings, of functions, of methods, then calls, then the instructions that use it.
    let mut lines = Vec::new();
    let names: LazyCell<FxHashMap<u64, String>, _> = LazyCell::new(|| table_names(program, addr).into_iter().collect());
    for &(slot, _) in program.image.relative_targets.iter().filter(|&&(_, target)| target == addr) {
        if let Some(section) = program.image.section_at(slot).filter(|section| !section.executable) {
            let named = names.get(&slot).map_or_else(String::new, |name| format!(", paired with the name {name:?}"));
            lines.push(format!("{slot:#x} in {} holds a pointer to it{named}", section.name));
        }
    }
    lines.extend(program.calls_to(addr).map(|call| format!("{:#x} in {} {} it", call.at, program.site_label(call.at), if call.tail { "tail-calls" } else { "calls" })));
    lines.extend(program.functions().filter(|function| function.runs_on == Some(addr)).map(|function| format!("{} runs on into it", program.label(function.addr))));
    lines.extend(program.sends_to(addr).map(|send| format!("{:#x} in {} sends {}, which only it implements", send.at, program.site_label(send.at), send.label())));
    lines.extend(program.refs_to(addr).map(|reference| format!("{:#x} in {} {}", reference.from, program.site_label(reference.from), if reference.access { "reads or writes it" } else { "takes its address" })));
    lines.extend(program.pool_loads(addr).into_iter().map(|(load, _)| format!("{load:#x} in {} loads it", program.site_label(load))));
    let count = lines.len();
    let mut out = String::new();
    writeln!(out, "{addr:#x}: {}", describe(binary, addr))?;
    if count > 0 {
        let (listed, cut) = rows(&lines, page, ANSWER / 2, |out, line| Ok(writeln!(out, "{line}")?))?;
        writeln!(out, "{count} references{cut}")?;
        out += &listed;
    }
    // What it holds came with the first of them.
    if page.from > 1 {
        return Ok(out);
    }
    if let Some((_, name, layout)) = binary.objects().at(addr).filter(|object| object.0 == addr) {
        writeln!(out, "{name} is a struct {}, and its pointers hold:", layout.name)?;
        let image = &program.image;
        let size = image.machine.pointer_size() as usize;
        for (offset, path, _) in &layout.pointers {
            let Some(slot) = addr.checked_add(*offset) else { continue };
            let Some(bytes) = image.bytes_from(slot).and_then(|bytes| bytes.get(..size)) else { continue };
            let target = bytes.iter().rev().fold(0, |value, &byte| value << 8 | u64::from(byte));
            if target != 0 {
                writeln!(out, "  {slot:#x} .{path} -> {target:#x} {}", describe(binary, target))?;
            }
        }
    }
    let table = Table::at(binary, addr, LONGEST);
    if let Some(count) = table.count(binary).filter(|_| binary.objects().at(addr).is_none()) {
        writeln!(out, "it holds {count}")?;
        out += &slot_lines(binary, &table, args.limit)?;
    }
    if count == 0 {
        writeln!(out, "nothing refers to it directly")?;
        if let Some(entry) = binary.program.owners(addr).first().filter(|&&entry| entry != addr) {
            writeln!(out, "it is inside function {}; references are recorded to function entries and data addresses", binary.program.label(*entry))?;
        }
    }
    Ok(out)
}

options! {
    struct Decompile {
        #[serde(default)]
        functions: Vec<String> = json!({ "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Hex addresses (anywhere inside a function) or function names. From a shell, several separated by spaces or commas." }),
        function: Option<String> = json!({ "type": "string", "description": "The same as `functions` with one." }),
        #[serde(default)]
        addresses: bool = json!({ "type": "boolean", "description": "Print before each line of C the address of the instruction it came from, to match a line with what `xrefs`, `disassemble` and `comment` say about an address." }),
        around: Option<String> = schema::addr("Show only the lines of C that came from the instructions near this address, with their addresses. The function it is in need not be given. For a word of a literal pool or a jump table among the code, the lines are those that load it"),
        from: Option<usize> = json!({ "type": "integer", "minimum": 1, "description": "The line of one function's C to start at, where an earlier answer stopped." }),
        limit: Option<usize> = json!({ "type": "integer", "minimum": 1, "description": format!("Most lines of C to show of each function (default as many as fit an answer of {ANSWER} characters, which says what it leaves out).") }),
        timeout: Option<f64> = json!({ "type": "number", "exclusiveMinimum": 0, "description": "Seconds each function may take (default 30)." }),
        deadline: Option<f64> = json!({ "type": "number", "exclusiveMinimum": 0, "description": "Seconds after which no more functions are begun, and the answer says which are left (default 60, or `timeout` where that is longer)." }),
    }
}

/// The lines of C printed with addresses that are nearest the instruction at `addr`: the line
/// that came from it or from the last instruction before it, and a few on each side.
fn around(c_text: &str, addr: u64) -> String {
    /// Lines shown on each side.
    const REACH: usize = 8;
    let lines: Vec<&str> = c_text.lines().collect();
    let at = |line: &&str| line.split_once('|').and_then(|(column, _)| u64::from_str_radix(column.trim(), 16).ok());
    let nearest = lines.iter().enumerate().filter_map(|(index, line)| Some((index, at(line)?))).filter(|&(_, from)| from <= addr).max_by_key(|&(index, from)| (from, std::cmp::Reverse(index)));
    let Some((index, _)) = nearest else { return c_text.to_string() };
    let (start, end) = (index.saturating_sub(REACH), (index + REACH + 1).min(lines.len()));
    let mut out = String::new();
    if start > 0 {
        // The function's own line says what the parameters in the lines shown are.
        let header = lines.iter().position(|line| line.contains('(')).unwrap_or(0);
        out += &format!("{}\n  ...\n", lines[header]);
    }
    out += &lines[start..end].join("\n");
    out + &format!("\n  ...{}", cut(end - start, lines.len(), "lines ", "`decompile` without `around` shows all"))
}

/// The lines of a function's C that `page` asks for, as many as `room` characters hold without a
/// limit, and where to go on.
fn lines_of(c_text: &str, page: Page, room: usize) -> Result<String> {
    if page.from == 1 && page.limit.is_none() && c_text.len() <= room {
        return Ok(c_text.to_string());
    }
    let lines: Vec<&str> = c_text.lines().collect();
    ensure!(page.from <= lines.len(), "there are {} lines to show, so none at `from` {}", lines.len(), page.from);
    let (listed, cut) = rows(&lines, page.usual(usize::MAX), room, |out, line| Ok(writeln!(out, "{line}")?))?;
    Ok(if cut.is_empty() { listed.trim_end_matches('\n').to_string() } else { format!("{listed}  ...{cut}") })
}

options! {
    struct Structs {
        function: String = schema::function(),
        #[serde(default)]
        refused: bool = json!({ "type": "boolean", "description": "Also list the pointers that got no struct, with the reason." }),
        timeout: Option<f64> = schema::timeout(),
    }
}

fn structs(binary: &mut Binary, args: Structs) -> Result<String> {
    let function = resolve_function(binary, &args.function)?;
    let timeout = time_limits(binary, args.timeout, None)?;
    let report = binary.structs(function, timeout)?;
    // Nothing read or written through a pointer is no struct to miss.
    let shown: Vec<&ObjectReport> = report.objects.iter().filter(|object| object.decision.is_ok() || args.refused && object.decision != Err(Refusal::Unused)).collect();
    let given = report.objects.iter().filter(|object| object.decision.is_ok()).count();
    let refused = report.objects.iter().filter(|object| object.decision.is_err() && object.decision != Err(Refusal::Unused)).count();
    let pointers = if given == 1 { "pointer" } else { "pointers" };
    let mut out = format!("{}: {given} {pointers} with a struct, {refused} read through without one{}\n", binary.program.label(function), if args.refused || refused == 0 { "" } else { " (`refused` lists them)" });
    for object in shown {
        let place = match (object.slots.as_slice(), &object.field) {
            ([], Some((owner, offset))) => format!("{owner} +{offset:#x}"),
            ([], None) => "a pointer no parameter reaches".to_string(),
            (slots, _) => slots.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),
        };
        let low = object.accesses.iter().map(|&(offset, _)| offset).min().unwrap_or(0);
        let high = object.accesses.iter().map(|&(offset, size)| offset + i64::from(size)).max().unwrap_or(0);
        let count = object.accesses.len();
        let reach = format!("{count} {}, +{low:#x} to +{high:#x}", if count == 1 { "access" } else { "accesses" });
        match &object.decision {
            Ok(name) => {
                let printed = object.label.as_ref().map_or_else(String::new, |label| format!(", printed as {label}"));
                writeln!(out, "{place}: {name}{}{printed}, {reach}", if object.named { " (named)" } else { "" })?
            }
            Err(refusal) => writeln!(out, "{place}: no struct, {}; {reach}", refusal.reason())?,
        }
    }
    for warning in &report.warnings {
        writeln!(out, "warning: {warning}")?;
    }
    if let Some(note) = binary.callees_left() {
        writeln!(out, "{note}")?;
    }
    Ok(out)
}

fn decompile(binary: &mut Binary, args: Decompile) -> Result<String> {
    let near = args.around.as_deref().map(addr_arg).transpose()?;
    let mut functions = args.functions;
    functions.extend(args.function);
    // The function an address is in need not be named as well.
    if functions.is_empty() {
        functions.extend(args.around.clone());
    }
    ensure!(!functions.is_empty(), "`decompile` needs at least one function, or `around`");
    let timeout = time_limits(binary, args.timeout, args.deadline)?;
    // A word of a literal pool or of a jump table, which is in no function, stands for the code
    // that loads it.
    let loads = |addr: u64| -> Vec<u64> {
        let pool = binary.program.pool_loads(addr).into_iter().map(|(load, _)| load);
        pool.chain(binary.program.table_entries(addr).into_iter().map(|(table, _)| table.jump)).collect()
    };
    let entry_and_word = |function: &String| {
        let code = resolve_code(binary, function)?;
        Ok(loads(code).first().map_or((code, None), |&load| (binary.program.function_at(load).unwrap_or(load), Some(code))))
    };
    let entries: Vec<Result<(u64, Option<u64>)>> = functions.iter().map(entry_and_word).collect();
    let near = near.map(|addr| (addr, loads(addr)));
    let page = Page::new(args.from, args.limit)?;
    ensure!(page.from == 1 || entries.len() == 1, "`from` is a line of one function, and {} are given", entries.len());

    /// What is left of an answer, in characters, for a function still to be worth beginning.
    const LEAST: usize = 2_000;
    /// The characters of one function's C from which on the answer names the way to a part of it.
    const LONG: usize = 5_000;
    /// Names of no function that are told why, and the others that are named.
    const REASONS: usize = 5;
    // The smallest first, so that one that takes all the time or room there is costs no other.
    // What is no function comes last.
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by_cached_key(|&index| entries[index].as_ref().map_or(u64::MAX, |&(entry, _)| binary.program.body(entry).iter().map(|(start, end)| end - start).sum::<u64>()));
    let resolved = entries.iter().filter(|entry| entry.is_ok()).count();
    let mut answers = vec![String::new(); entries.len()];
    let mut failed = 0;
    let (mut left_out, mut why) = (Vec::new(), "");
    let mut unresolved = Vec::new();
    for (done, index) in order.into_iter().enumerate() {
        let asked = &functions[index];
        let taken: usize = answers.iter().map(String::len).sum();
        let out = &mut answers[index];
        let (entry, word) = match &entries[index] {
            &Ok(found) => found,
            Err(error) => {
                failed += 1;
                if unresolved.len() < REASONS {
                    writeln!(out, "// {asked}: {error:#}\n")?;
                }
                unresolved.push(asked.clone());
                continue;
            }
        };
        let label = binary.program.label(entry);
        let room = if args.limit.is_some() { usize::MAX } else { ANSWER.saturating_sub(taken + label.len()) };
        let full = room < LEAST;
        if full || done > 0 && binary.out_of_time() {
            why = if full { "the answer is full" } else { "the request ran out of time" };
            left_out.push(index);
            continue;
        }
        let near_word = near.as_ref().filter(|(_, loads)| !loads.is_empty()).map(|&(addr, _)| addr);
        for word in word.into_iter().chain(near_word.filter(|&near| Some(near) != word)) {
            writeln!(out, "// {word:#x}: {}", describe(binary, word))?;
        }
        let (record, c_text) = binary.decompile(entry, timeout, page.from > 1);
        // With addresses the C is printed again, which the function's first decompilation
        // has shown to work.
        let c_text = match c_text {
            Some(_) if args.addresses || near.is_some() => binary.addressed(entry, timeout, page.from > 1).ok(),
            c_text => c_text,
        };
        let c_text = match &near {
            Some((addr, loads)) => {
                let at = loads.iter().find(|&&load| binary.program.owners(load).contains(&entry)).unwrap_or(addr);
                c_text.map(|text| around(&text, *at).into())
            }
            None => c_text,
        };
        match (record.status, c_text) {
            (Status::Ok, Some(text)) => {
                let text = text.trim_matches('\n');
                // One too long for the room left takes no more of it than its share, so that the
                // others are shown too.
                let share = if text.len() <= room { room } else { (room / (resolved - done)).max(LEAST) };
                let text = lines_of(text, page, share).with_context(|| label.clone())?;
                writeln!(out, "// {label} ({:.0} ms)", record.ms)?;
                let asserted = asserted_names(&binary.program, entry);
                if !asserted.is_empty() {
                    writeln!(out, "// its assertions name {}: its own name, or that of a function compiled into it", asserted.iter().map(|name| format!("`{name}`")).collect::<Vec<_>>().join(", "))?;
                }
                // The decompiler prints a comment beside the code of its instruction. One on
                // an instruction that left no code of its own is listed here instead.
                for (addr, comment) in comments(binary, &binary.program.body(entry)).into_iter().filter(|(_, comment)| !text.contains(comment)) {
                    writeln!(out, "// {addr:#x}: {comment}")?;
                }
                if let Some(note) = binary.callees_left() {
                    writeln!(out, "// {note}")?;
                }
                writeln!(out, "{text}\n")?;
            }
            (status, _) => {
                failed += 1;
                let how = match status {
                    Status::Timeout => "timed out; the decompiler process was replaced",
                    Status::Crash => "crashed the decompiler; its process was replaced",
                    Status::Ok | Status::Error => "failed",
                };
                writeln!(out, "// {label}: {how}: {}\n", record.message.as_deref().unwrap_or("no output"))?;
            }
        }
    }
    let mut out = answers.concat();
    if near.is_none() && page.from == 1 && answers.iter().any(|answer| answer.len() > LONG) {
        writeln!(out, "// `around` with an address in a long function, such as that of a call or a reference, shows only the C near it")?;
    }
    if !left_out.is_empty() {
        left_out.sort_unstable();
        let again: Vec<String> = left_out.iter().map(|&index| functions[index].clone()).collect();
        writeln!(out, "// {} of the {} functions are left out, for {why}. Ask for them again: {}", left_out.len(), functions.len(), few(&again, DEFAULT_LIMIT, "the others are those not above"))?;
    }
    if let Some(others) = unresolved.get(REASONS..).filter(|others| !others.is_empty()) {
        writeln!(out, "// {} more of the {} asked for are no function either: {}", others.len(), functions.len(), few(others, REASONS, "one asked for alone says why"))?;
    }
    // Partial results are results; only a call with nothing to show is an error.
    ensure!(failed < functions.len(), "{}", out.trim());
    Ok(out)
}

options! {
    struct Bytes {
        addr: String = schema::addr("Address of the first byte"),
        len: Option<usize> = json!({ "type": "integer", "minimum": 1, "maximum": MAX_BYTES, "description": "Number of bytes (default 256, or to the end of a longer table of pointers, up to 1024)." }),
    }
}

fn bytes(binary: &mut Binary, args: Bytes) -> Result<String> {
    let addr = addr_arg(&args.addr)?;
    let len = args.len.unwrap_or_else(|| {
        let table = Table::at(binary, addr, LONGEST);
        let end = table.end.filter(|_| table.slots.iter().any(|(_, held)| held.is_pointer())).unwrap_or(addr);
        ((end - addr) as usize).clamp(256, 1024)
    });
    ensure!((1..=MAX_BYTES).contains(&len), "`len` must be between 1 and {MAX_BYTES}");
    let image = &binary.program.image;
    let Some(section) = image.section_at(addr) else {
        let mapped: Vec<String> = image.sections.iter().take(USERS_SHOWN).map(|s| format!("{} {:#x}-{:#x}", s.name, s.addr, s.end())).collect();
        bail!("{addr:#x}{} has no bytes in the file (unmapped, or data that is only zero-filled at load). Mapped: {}{}", read_as_hex(&args.addr), mapped.join(", "), cut(USERS_SHOWN, image.sections.len(), "sections ", "`summary` lists them"));
    };
    let available = image.bytes_from(addr).expect("inside a section");
    let data = &available[..len.min(available.len())];
    let mut out = String::new();
    let stored = section.file_offset.map_or_else(String::new, |offset| format!(", file offset {:#x}", offset + (addr - section.addr)));
    writeln!(out, "{} bytes at {addr:#x} in {}{stored}", data.len(), section.name)?;
    for (index, row) in data.chunks(16).enumerate() {
        let hex: Vec<String> = row.iter().map(|byte| format!("{byte:02x}")).collect();
        let text: String = row.iter().map(|&byte| if byte.is_ascii_graphic() || byte == b' ' { byte as char } else { '.' }).collect();
        writeln!(out, "{:08x}  {:<47}  |{text}|", addr + 16 * index as u64, hex.join(" "))?;
    }
    if data.len() < len {
        writeln!(out, "{} ends at {:#x}", section.name, section.end())?;
    }
    Ok(out)
}

options! {
    struct Addr {
        addr: Option<String> = schema::addr("Address in the image"),
        offset: Option<String> = schema::addr("Offset in the file"),
    }
}

fn addr(binary: &mut Binary, args: Addr) -> Result<String> {
    let image = &binary.program.image;
    let (section, addr) = match (&args.addr, &args.offset) {
        (Some(addr), None) => {
            let addr = addr_arg(addr)?;
            match image.section_at(addr) {
                Some(section) => (section, addr),
                // Memory the loader zero-fills, as `.bss` is, has no bytes in the file but is
                // data all the same.
                None if image.is_zero_filled(addr) => return Ok(format!("address {addr:#x}, not stored in the file: {}\n", describe(binary, addr))),
                None => bail!("{addr:#x} is in no section of the file, nor in memory the loader fills with zeros"),
            }
        }
        (None, Some(offset)) => {
            let offset = addr_arg(offset)?;
            let holds = |start: u64, len: usize| offset >= start && offset < start + len as u64;
            let (section, start) = image
                .sections
                .iter()
                .find_map(|section| Some((section, section.file_offset.filter(|&start| holds(start, section.data.len()))?)))
                .with_context(|| format!("file offset {offset:#x} is not in any mapped section (headers, or data the loader does not map)"))?;
            (section, section.addr + (offset - start))
        }
        _ => bail!("`addr` needs exactly one of `addr` and `offset`"),
    };
    let stored = match section.file_offset {
        Some(start) => format!("file offset {:#x}", start + (addr - section.addr)),
        None => "not stored in the file as mapped".into(),
    };
    let mut out = format!("address {addr:#x}, {stored}, in {}: {}\n", section.name, describe(binary, addr));
    let table = Table::at(binary, addr, LONGEST);
    // Counted from an address inside a table, its slots would read as a table of their own.
    let whole = if matches!(table.extent, Extent::Unreferenced) { Table::around(binary, addr) } else { None };
    if let Some((start, count)) = whole.and_then(|(start, table)| Some((start, table.count(binary)?))) {
        let name = binary.program.image.symbol_names.get(&start).map_or_else(String::new, |name| format!("({name})"));
        writeln!(out, "slot {} (+{:#x}) of the table at {start:#x}{name}, which has {count}; `xrefs` of {start:#x} lists them", (addr - start) / image.machine.pointer_size(), addr - start)?;
        return Ok(out);
    }
    // A short one is told whole above.
    if let Some(count) = table.count(binary).filter(|_| table.slots.len() > RECORD) {
        writeln!(out, "a table of {count}; `xrefs` lists them")?;
    }
    Ok(out)
}

options! {
    struct Classes {
        pattern: Option<String> = schema::pattern("class name"),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = json!({ "type": "integer", "minimum": 1, "description": format!("Most classes to return, whole (default {DEFAULT_LIMIT}, or as many as fit).") }),
    }
}

fn classes(binary: &mut Binary, args: Classes) -> Result<String> {
    enum Listed<'a> {
        Class(&'a recore::report::Class),
        Swift(&'a recore::report::SwiftType),
    }
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let program = &binary.program;
    let classes = program.analysis.classes.iter().filter(|class| matches(&class.name, pattern.as_ref())).map(Listed::Class);
    let types = program.analysis.types.iter().filter(|class| matches(&class.name, pattern.as_ref())).map(Listed::Swift);
    let found: Vec<Listed> = classes.chain(types).collect();
    let (listed, cut) = rows(&found, Page::new(args.from, args.limit)?, ANSWER, |out, listed| match listed {
        Listed::Class(class) => {
            let bases = if class.bases.is_empty() { String::new() } else { format!(" : {}", class.bases.join(", ")) };
            writeln!(out, "{}{bases}, {} {:#x}", class.name, if class.objc { "Objective-C class at" } else { "vtable" }, class.vtable)?;
            for (index, &method) in class.methods.iter().enumerate() {
                // A C++ slot bound to another image's function is listed by the slot's address.
                match program.import_name(method).filter(|_| !class.objc) {
                    Some(import) => writeln!(out, "  {index} import {import}")?,
                    None if method == 0 => writeln!(out, "  {index} null")?,
                    None => writeln!(out, "  {index} {}", program.label(method))?,
                }
            }
            Ok(())
        }
        Listed::Swift(class) => {
            let bases: Vec<&str> = class.bases.iter().chain(&class.conformances).map(String::as_str).collect();
            let bases = if bases.is_empty() { String::new() } else { format!(" : {}", bases.join(", ")) };
            writeln!(out, "{}{bases}, Swift {} described at {:#x}", class.name, class.kind, class.descriptor)?;
            for field in &class.fields {
                let type_name = field.type_name.as_ref().map_or_else(String::new, |type_name| format!(": {type_name}"));
                writeln!(out, "  {} {}{type_name}", if class.kind == "enum" { "case" } else { "var" }, field.name)?;
            }
            for (index, &method) in class.methods.iter().enumerate().filter(|&(_, &method)| method != 0) {
                writeln!(out, "  {index} {}", program.label(method))?;
            }
            Ok(())
        }
    })?;
    Ok(format!("{} classes{cut}\n{listed}", found.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A value of the type `schema` gives.
    fn sample(schema: &Value) -> Value {
        if let Some(first) = schema["enum"].get(0) {
            return first.clone();
        }
        // `run`'s `args` are integers or strings.
        match schema["type"].as_str().or_else(|| schema["type"][0].as_str()) {
            Some("boolean") => json!(true),
            Some("integer" | "number") => json!(1),
            Some("array") => json!([sample(&schema["items"])]),
            Some("object") => schema["properties"].as_object().unwrap().iter().map(|(name, property)| (name.clone(), sample(property))).collect(),
            _ => json!("1"),
        }
    }

    /// Each tool takes every option it lists, and needs no more than it lists as required: the
    /// call gets as far as reading the binary, which is not there.
    #[test]
    fn every_tool_takes_the_options_it_lists() {
        let mut cache = Cache::new(false);
        for described in list().as_array().unwrap() {
            let name = described["name"].as_str().unwrap();
            let schema = &described["inputSchema"];
            let required = schema["required"].as_array().unwrap();
            let all: Map<String, Value> = schema["properties"].as_object().unwrap().iter().map(|(option, property)| (option.clone(), sample(property))).collect();
            let needed: Map<String, Value> = all.clone().into_iter().filter(|(option, _)| required.contains(&json!(option))).collect();
            for mut arguments in [all, needed] {
                arguments.insert("path".into(), json!("/nonexistent/binary"));
                let error = call(&mut cache, name, Value::Object(arguments)).unwrap().unwrap_err();
                assert!(error.to_string().starts_with("cannot read /nonexistent/binary"), "{name}: {error:#}");
            }
        }
    }

    #[test]
    fn an_option_a_tool_does_not_take_is_refused() {
        let mut cache = Cache::new(false);
        let error = call(&mut cache, "functions", json!({ "path": "/nonexistent/binary", "limt": 2, "patern": "zzz" })).unwrap().unwrap_err();
        assert_eq!(error.to_string(), "`functions` has no option `limt` (did you mean `limit`?), `patern` (did you mean `pattern`?). Its options: `from`, `limit`, `path`, `pattern`, `sort`.");
        let error = call(&mut cache, "diff", json!({ "path": "/nonexistent/binary", "to": "/nonexistent/other", "context": 3 })).unwrap().unwrap_err();
        assert_eq!(error.to_string(), "`diff` has no option `context`. Its options: `from`, `function`, `limit`, `path`, `timeout`, `to`.");
    }

    /// A file may list its relocations in any order, and one slot twice, of which the first counts.
    #[test]
    fn the_names_of_a_table_do_not_depend_on_the_order_of_its_relocations() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/tables.elf");
        let image = recore::Image::load(std::path::Path::new(path)).unwrap();
        let analysis = recore::analyze(&image);
        let mut program = Program::new(image, analysis);
        let slots = program.image.relative_targets.clone();
        let names = |program: &Program| slots.iter().map(|&(_, target)| table_names(program, target).into_iter().collect()).collect::<Vec<BTreeSet<_>>>();
        let listed = names(&program);
        assert!(listed.iter().any(|names| !names.is_empty()));
        program.image.relative_targets.reverse();
        program.image.relative_targets.extend(slots.iter().map(|&(slot, _)| (slot, 0)));
        assert_eq!(names(&program), listed);
    }

    /// A recovered struct is named after the function it was recovered in. In a later build
    /// where that function moved, the line that names it is the same line.
    #[test]
    fn a_recovered_struct_named_after_a_function_that_moved_compares_equal() {
        // `total` is at 0x40100b in this build; say it was at 0x401000 in the earlier one.
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../decomp/tests/data/types-patched.elf");
        let image = recore::Image::load(std::path::Path::new(path)).unwrap();
        let analysis = recore::analyze(&image);
        let program = Program::new(image, analysis);
        let before = comparable("// header\nif (param_1 == (S_401000_RDI_8 *)0x0) {", &program, &|entry| (entry == 0x401000).then_some(0x40100b));
        let after = comparable("// header\nif (param_1 == (S_40100b_RDI_8 *)0x0) {", &program, &Some);
        assert_eq!(before, ["if (param_1 == (S_40100b_RDI_8 *)0x0) {"]);
        assert_eq!(after, before);
        // A name that leads to no function is left as it is.
        assert_eq!(comparable("// header\nS_dead_RDI *p;", &program, &Some), ["S_dead_RDI *p;"]);
    }
}
