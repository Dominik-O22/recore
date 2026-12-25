//! The tools that record what the caller has worked out: names, comments and data types.

use std::fmt::Write;

use anyhow::{Context, Result, anyhow, bail, ensure};
use recore::edits::Edits;
use recore::program::{Pattern, matches};
use recore::structs::{Recovered, Slot, auto_function, field_name};
use serde::Deserialize;
use serde_json::json;

use crate::binary::{Binary, QUICK};
use crate::tools::{self, ANSWER, DEFAULT_LIMIT, Page, addr_arg, cut, describe, options, resolve_function, schema};

#[derive(Deserialize)]
struct Naming {
    addr: Option<String>,
    function: Option<String>,
    /// The variable of the function to name, by its present name.
    var: Option<String>,
    name: String,
}

options! {
    pub struct Rename {
        addr: Option<String> = schema::addr("A function entry or a data address; with `var`, the function, by address or name. Or a struct, `Struct.field` for one of its fields"),
        function: Option<String> = json!({ "type": "string", "description": "Instead of `addr`, for a function or with `var` a variable of it: its name, or a hex address anywhere inside it." }),
        var: Option<String> = json!({ "type": "string", "description": "A parameter or local variable of the function, as `decompile` spells it now: `param_1`, `local_18`, `uVar3`." }),
        name: Option<String> = json!({ "type": "string", "description": "The new name; empty to remove." }),
        #[serde(default)]
        names: Vec<Naming> = json!({ "type": "array", "items": { "type": "object", "properties": { "addr": { "type": "string" }, "function": { "type": "string" }, "var": { "type": "string" }, "name": { "type": "string" } }, "required": ["name"] }, "description": "Several renames at once, each with `addr` or `function`. From a shell, an address and a name, again and again." }),
    }
}

/// What one renaming names.
enum Named {
    /// A function entry or data.
    Address(u64),
    /// A variable of the function at `function`, at the place the decompiler reports for it.
    Local { function: u64, place: String, was: String },
    /// A struct by the name it has now, with its recovered tree when the edits do not keep it
    /// yet.
    Struct { name: String, recovered: Option<Recovered> },
    /// A field of a struct, by its name now.
    Field { name: String, recovered: Option<Recovered>, field: String },
}

/// Checks that `addr` can carry a name: a function entry, or data.
fn nameable(binary: &Binary, addr: u64) -> Result<()> {
    let program = &binary.program;
    // Memory the file holds no bytes for is data all the same: variables, and a chip's registers.
    ensure!(program.image.section_at(addr).is_some() || program.image.is_zero_filled(addr), "{addr:#x} is not in any section of the file");
    if program.image.is_code(addr) && program.function(addr).is_none() {
        match program.function_at(addr) {
            Ok(entry) => bail!("{addr:#x} is inside function {}; name the function at its entry, a variable of it with `var`, or use `comment` for a place inside it", program.label(entry)),
            Err(_) => bail!("{addr:#x} is code in no function the analysis found"),
        }
    }
    Ok(())
}

/// Finds the variable called `var` in the function `function` names, and checks that `name` is
/// free there.
fn local(binary: &mut Binary, function: &str, var: &str, name: &str) -> Result<Named> {
    let function = resolve_function(binary, function)?;
    let label = binary.program.label(function);
    let locals = binary.locals(function, QUICK).with_context(|| format!("{label} was not decompiled"))?;
    ensure!(name.is_empty() || name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !name.starts_with(|c: char| c.is_ascii_digit()), "`{name}` is not a C identifier");
    ensure!(name == var || locals.iter().all(|local| local.name != name), "{label} already has a variable `{name}`");
    let Some(found) = locals.iter().find(|local| local.name == var) else {
        let names: Vec<&str> = locals.iter().take(DEFAULT_LIMIT).map(|local| local.name.as_str()).collect();
        bail!("{label} has no variable `{var}`; it has {}{}", names.join(", "), cut(DEFAULT_LIMIT, locals.len(), "", "`decompile` shows all"));
    };
    Ok(Named::Local { function, place: found.place.clone(), was: var.to_string() })
}

/// The struct, or with `Struct.field` the field, that `text` names: one the edits keep, or
/// one the decompiler recovered, by the name `decompile` prints. None for anything else.
fn struct_target(binary: &mut Binary, text: &str) -> Result<Option<Named>> {
    let (name, field) = match text.split_once('.') {
        Some((name, field)) => (name, Some(field)),
        None => (text, None),
    };
    let kept = binary.edits.structs.contains_key(name);
    if !kept && auto_function(name).is_none() {
        let Some(field) = field else { return Ok(None) };
        // The name the C prints a struct as, where it stands for one struct: the field is that
        // struct's, kept by the edits or not.
        let recovered = binary.recovered(name).map_err(|_| match binary.type_layout(name) {
            // The layout's first line says that no struct is recovered; the others list them.
            Ok(layout) if layout.starts_with(&format!("struct {name} has no layout of its own.")) && layout.lines().count() == 1 => anyhow!("{layout}Decompile a function that takes one, then name `{name}.{field}` again"),
            Ok(layout) if layout.starts_with(&format!("struct {name} has no layout of its own.")) => anyhow!("{layout}Name the field of one of them, as `<struct>.{field}`"),
            _ => anyhow!("there is no struct `{name}`"),
        })?;
        let owner = recovered.structs.first().map(|(owner, _)| owner.clone()).context("a recovered struct has a name")?;
        let recovered = (!binary.edits.structs.contains_key(&owner)).then_some(recovered);
        return Ok(Some(Named::Field { name: owner, recovered, field: field.to_string() }));
    }
    let recovered = if kept { None } else { Some(binary.recovered(name)?) };
    Ok(Some(match field {
        Some(field) => Named::Field { name: name.to_string(), recovered, field: field.to_string() },
        None => Named::Struct { name: name.to_string(), recovered },
    }))
}

/// Gives the struct `name` the name `new` in `edits`, keeping its recovered tree first if
/// `recovered` holds one, and says what happened. `typed` is whether the decompiler knows a
/// type called `new`.
fn name_struct(edits: &mut Edits, name: &str, recovered: Option<&Recovered>, new: &str, typed: bool) -> Result<String> {
    ensure!(!new.is_empty(), "a struct keeps a name; give it another");
    // A type of the engine's, or one declared in C, would be shadowed.
    if !edits.structs.contains_key(new) && typed {
        bail!("the decompiler already has a type `{new}`");
    }
    let mut out = String::new();
    if let Some(recovered) = recovered {
        edits.adopt(recovered);
        write!(out, "{name} is now {new}, the struct {:#x} is passed in {}", recovered.function, recovered.slot)?;
        let others: Vec<&str> = recovered.structs.iter().map(|(other, _)| other.as_str()).filter(|other| *other != name).collect();
        if !others.is_empty() {
            write!(out, "; kept with it under the names they have: {}", others.join(", "))?;
        }
    } else {
        write!(out, "{name} is now {new}")?;
    }
    if let Some(joined) = edits.name_struct(name, new)? {
        let added: Vec<String> = joined.after.fields().iter().filter(|(offset, _)| !joined.before.fields().contains_key(offset)).map(|(&offset, field)| format!("+{offset:#x} {}", field_name(offset, field))).collect();
        out = format!("{name} joins {new}: ");
        out += &if added.is_empty() { "adds no field".to_string() } else { format!("adds {}", added.join(", ")) };
        if joined.after.size() != joined.before.size() {
            write!(out, "; {new} grows from {:#x} to {:#x} bytes", joined.before.size(), joined.after.size())?;
        }
    }
    Ok(out)
}

/// Makes one renaming in `edits`. Says what it did to a struct or a field, which the caller
/// cannot tell from `named`; `typed` is as for [`name_struct`].
fn change(edits: &mut Edits, named: &Named, name: &str, typed: bool) -> Result<Option<String>> {
    Ok(match named {
        Named::Address(addr) => {
            if name.is_empty() {
                edits.names.remove(addr);
            } else {
                edits.names.insert(*addr, name.to_string());
            }
            None
        }
        Named::Local { function, place, .. } => {
            let names = edits.locals.entry(*function).or_default();
            if name.is_empty() {
                names.remove(place);
            } else {
                names.insert(place.clone(), name.to_string());
            }
            if names.is_empty() {
                edits.locals.remove(function);
            }
            None
        }
        Named::Struct { name: old, recovered } => Some(name_struct(edits, old, recovered.as_ref(), name, typed)?),
        Named::Field { name: owner, recovered, field } => {
            if let Some(recovered) = recovered {
                edits.adopt(recovered);
            }
            edits.name_field(owner, field, name)?;
            Some(if name.is_empty() { format!("{owner}.{field} has its first name again") } else { format!("{owner}.{field} is now {name}") })
        }
    })
}

pub fn rename(binary: &mut Binary, args: Rename) -> Result<String> {
    let mut namings = args.names;
    match args.name {
        Some(name) => namings.push(Naming { addr: args.addr, function: args.function, var: args.var, name }),
        None => ensure!(args.addr.is_none() && args.function.is_none(), "`rename` needs `name` with `addr` or `function`"),
    }
    ensure!(!namings.is_empty(), "`rename` needs `addr` and `name`, or `names`");
    let mut changes = Vec::new();
    for naming in &namings {
        let name = naming.name.trim();
        ensure!(!name.chars().any(char::is_control), "a name cannot contain control characters");
        let target = match (&naming.addr, &naming.function) {
            (Some(addr), None) => addr.trim().to_string(),
            (None, Some(function)) => format!("{:#x}", resolve_function(binary, function)?),
            _ => bail!("`rename` needs either `addr` or `function` with `name`"),
        };
        let named = match &naming.var {
            Some(var) => local(binary, &target, var.trim(), name)?,
            None => match struct_target(binary, &target)? {
                Some(named) => named,
                None => {
                    let addr = addr_arg(&target)?;
                    nameable(binary, addr)?;
                    // Two functions under one name could not be told apart where a name is asked for.
                    if let Some(other) = binary.program.functions().find(|function| function.addr != addr && function.name.as_deref() == Some(name)) {
                        bail!("{:#x} is already called `{name}`", other.addr);
                    }
                    Named::Address(addr)
                }
            },
        };
        let typed = matches!(named, Named::Struct { .. }) && !name.is_empty() && !binary.edits.structs.contains_key(name) && binary.type_layout(name).is_ok();
        changes.push((named, name.to_string(), typed));
    }
    // Struct changes depend on each other and may be refused, so none is saved unless all apply.
    let said = binary.edit(|edits| changes.iter().map(|(named, name, typed)| change(edits, named, name, *typed)).collect::<Result<Vec<_>>>())?;
    let mut out = String::new();
    for ((named, name, _), said) in changes.iter().zip(said) {
        match (named, name.as_str(), said) {
            (_, _, Some(said)) => writeln!(out, "{said}")?,
            (Named::Address(addr), "", _) => writeln!(out, "{addr:#x} has the name the analysis gives it again: {}", describe(binary, *addr))?,
            (Named::Address(addr), name, _) => writeln!(out, "{addr:#x} is now {name}")?,
            (Named::Local { function, was, .. }, "", _) => writeln!(out, "{was} in {} has the name the decompiler gives it again", binary.program.label(*function))?,
            (Named::Local { function, was, .. }, name, _) => writeln!(out, "{was} in {} is now {name}", binary.program.label(*function))?,
            (Named::Struct { .. } | Named::Field { .. }, _, None) => unreachable!("struct changes say what they did"),
        }
    }
    writeln!(out, "saved; later answers use the new names")?;
    Ok(out)
}

options! {
    pub struct Comment {
        addr: String = schema::addr("Any address in the image"),
        text: String = json!({ "type": "string", "description": "The note; empty to remove." }),
    }
}

pub fn comment(binary: &mut Binary, args: Comment) -> Result<String> {
    let addr = addr_arg(&args.addr)?;
    ensure!(binary.program.image.section_at(addr).is_some(), "{addr:#x} is not in any section of the file");
    let text = args.text.trim().replace('\n', " ");
    // A comment reaches the decompiler as a C string, which cannot hold a NUL.
    ensure!(!text.contains('\0'), "a comment cannot contain a NUL character");
    binary.edit(|edits| {
        if text.is_empty() {
            edits.comments.remove(&addr);
        } else {
            edits.comments.insert(addr, text.clone());
        }
        Ok(())
    })?;
    Ok(if text.is_empty() { format!("comment at {addr:#x} removed\n") } else { format!("comment at {addr:#x} saved; `function`, `disassemble` and `decompile` show it\n") })
}

options! {
    pub struct Declare {
        code: Option<String> = json!({ "type": "string", "description": "One or more C declarations." }),
        addr: Option<String> = schema::addr("A data address"),
        r#type: Option<String> = json!({ "type": "string", "description": "A type name the decompiler knows; empty to remove." }),
    }
}

pub fn declare(binary: &mut Binary, args: Declare) -> Result<String> {
    match (args.code, args.addr, args.r#type) {
        (Some(code), None, None) => {
            let code = code.trim().to_string();
            ensure!(!code.is_empty(), "`code` is empty");
            // The engine takes a prototype by the function's name, and would give it to any one
            // of the functions that share it, or to an import before a function of the program.
            for name in recore_decomp::isolate::declared_functions(std::slice::from_ref(&code)) {
                if binary.program.names_function(name) {
                    let entry = binary.program.function_named(name).context("give the one meant a name of its own with `rename` first")?;
                    let shared = binary.program.analysis.imports.iter().any(|import| import.name == name) && !binary.program.function(entry).is_some_and(|function| function.thunk);
                    ensure!(!shared, "`{name}` names an import and the function at {entry:#x}: give the function a name of its own with `rename` first");
                }
            }
            binary.check_declaration(&code).context("the decompiler does not take this declaration")?;
            binary.edit(|edits| {
                // Declared again, a struct or prototype replaces what was said before.
                edits.declarations.retain(|earlier| *earlier != code);
                edits.declarations.push(code.clone());
                Ok(())
            })?;
            Ok("declared and saved; the decompiler is starting again with it\n".into())
        }
        (None, Some(addr), Some(kind)) => {
            let addr = addr_arg(&addr)?;
            ensure!(binary.program.image.section_at(addr).is_some_and(|section| !section.executable), "{addr:#x} is not data; a function gets its type from an `extern` declaration in `code`");
            let kind = kind.trim().to_string();
            if kind.is_empty() {
                binary.edit(|edits| Ok(edits.types.remove(&addr)))?;
                return Ok(format!("{addr:#x} has no declared type any more\n"));
            }
            let layout = binary.type_layout(&kind).with_context(|| format!("the decompiler knows no type `{kind}`; declare it with `code` first"))?;
            binary.edit(|edits| Ok(edits.types.insert(addr, kind.clone())))?;
            Ok(format!("{addr:#x} is now a {}saved; the decompiler is starting again with it\n", layout.lines().next().map_or_else(String::new, |line| format!("{line}\n"))))
        }
        _ => bail!("`declare` needs either `code`, or `addr` and `type`"),
    }
}

options! {
    pub struct Type {
        name: Option<String> = json!({ "type": "string", "description": "A type name: declared, built in, a struct the decompiler recovered such as `S_401a20_RDI`, or one kept with `rename`." }),
    }
}

pub fn type_(binary: &mut Binary, args: Type) -> Result<String> {
    if let Some(name) = args.name {
        let name = name.trim();
        let layout = match binary.type_layout(name) {
            // A recovered struct the decompiler process has not met yet: its function says it.
            Err(_) if auto_function(name).is_some() => {
                binary.recovered(name)?;
                binary.type_layout(name)
            }
            layout => layout,
        };
        let mut out = layout.with_context(|| format!("the decompiler knows no type `{name}`"))?;
        for (function, slot) in holders(&binary.edits, name) {
            writeln!(out, "{} is passed it in {slot}", binary.program.label(function))?;
        }
        return Ok(out);
    }
    let mut out = String::new();
    writeln!(out, "{} declarations made with `declare`:", binary.edits.declarations.len())?;
    for declaration in &binary.edits.declarations {
        writeln!(out, "{declaration}\n")?;
    }
    writeln!(out, "{} data addresses with a declared type:", binary.edits.types.len())?;
    for (addr, kind) in &binary.edits.types {
        writeln!(out, "{addr:#x} {kind}")?;
    }
    writeln!(out, "{} structs kept with `rename`:", binary.edits.structs.len())?;
    for (name, layout) in &binary.edits.structs {
        let held: Vec<String> = holders(&binary.edits, name).map(|(function, slot)| format!("{} in {slot}", binary.program.label(function))).collect();
        let held = if held.is_empty() { String::new() } else { format!(", passed to {}", held.join(", ")) };
        writeln!(out, "{name}, {:#x} bytes, {} fields{held}", layout.size(), layout.fields().len())?;
    }
    writeln!(out, "Give `name` to see the layout of one type, declared, kept or built in.")?;
    Ok(out)
}

/// The functions passed a pointer to the kept struct `name`, each with the slot.
fn holders<'a>(edits: &'a Edits, name: &'a str) -> impl Iterator<Item = (u64, &'a Slot)> {
    edits.holders.iter().flat_map(move |(&function, slots)| slots.iter().filter(move |(_, held)| *held == name).map(move |(slot, _)| (function, slot)))
}

options! {
    pub struct Symbols {
        pattern: Option<String> = schema::pattern("name"),
        from: Option<usize> = schema::from(),
        limit: Option<usize> = schema::limit(),
    }
}

/// Every address that has a name, whoever gave it: the file, the analysis, or an edit.
pub fn symbols(binary: &mut Binary, args: Symbols) -> Result<String> {
    let pattern = args.pattern.as_deref().map(Pattern::new);
    let program = &binary.program;
    let mut rows: Vec<(u64, &str, String)> = Vec::new();
    for function in program.functions() {
        if let Some(name) = &function.name {
            let kind = if binary.edits.names.contains_key(&function.addr) { "function, renamed" } else if function.thunk { "thunk" } else { "function" };
            rows.push((function.addr, kind, name.clone()));
        }
    }
    rows.extend(program.analysis.imports.iter().map(|import| (import.slot, "import slot", import.name.clone())));
    rows.extend(program.analysis.classes.iter().map(|class| (class.vtable, "vtable", format!("{}::vftable", class.name))));
    rows.extend(binary.edits.globals(&program.analysis).into_iter().map(|(addr, name, kind)| (addr, if kind.is_some() { "data, typed" } else { "data, named" }, name)));
    // A name the file carries for something that is not a function: a variable, a place in the
    // code, or in an IL2CPP build a usage slot its metadata names.
    let kind = |addr: u64| match &program.image.il2cpp {
        Some(il2cpp) if il2cpp.is_usage(addr) => "IL2CPP usage slot",
        _ if program.image.is_code(addr) => "label",
        _ => "data",
    };
    rows.extend(program.image.symbol_names.iter().filter(|(addr, _)| program.function(**addr).is_none() && !binary.edits.names.contains_key(addr)).map(|(&addr, name)| (addr, kind(addr), name.clone())));
    rows.retain(|(_, _, name)| matches(name, pattern.as_ref()));
    rows.sort();
    let (listed, cut) = tools::rows(&rows, Page::new(args.from, args.limit)?, ANSWER, |out, (addr, kind, name)| Ok(writeln!(out, "{addr:#x} {kind}: {name}")?))?;
    Ok(format!("{} names{cut}\n{listed}", rows.len()))
}
