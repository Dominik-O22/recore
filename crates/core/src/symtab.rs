//! Names from the symbol table an ELF file keeps when it is not stripped, `.symtab`, and the sizes
//! that it and `.dynsym` give variables.
//!
//! The names only label addresses. A function that the table gives a size starts where the code
//! bears that out, and takes no size from it, so a file that lies has wrong names and, wherever
//! the code shows better, the same functions. In a Go program the sizes hold: its linker gives one
//! to every function, and its functions have no frames that would say where they end. A name that
//! `.dynsym` gives an address stays, so an exported function is called the same whether the file is
//! stripped or not.

use std::ops::Range;

use object::{Object, ObjectSection, ObjectSymbol, SymbolKind, SymbolSection};

use crate::image::{Image, Machine};
use crate::relocatable::is_padding;
use crate::{FxHashMap, phase};

/// The longest name taken. The longest in the Debian builds recore is measured on has 1,561
/// bytes, and any number of symbols can share one of a hostile file's.
const LONGEST: usize = 4096;

/// Which symbol names an address that several have, the least first: one with a type before a
/// label of hand-written code or a linker script, one with a size before one that only marks a
/// place, one other files see before a local one, the one with the fewest underscores before it
/// (`write` before `__write`), and then the first in the table.
type Rank = (bool, bool, bool, usize, usize);

/// Names the addresses of `image` that it has no name for yet from the `.symtab` of `file`, and
/// takes what it says are functions.
pub(crate) fn name(file: &object::File, image: &mut Image) {
    let _phase = phase::scope("load/symtab");
    // Of the sections that are loaded. Any other holds no address, whatever its symbols say.
    let mut sections: Vec<Range<u64>> = Vec::new();
    for section in file.sections().filter(|section| section.address() != 0) {
        sections.resize(sections.len().max(section.index().0 + 1), 0..0);
        sections[section.index().0] = section.address()..section.address().saturating_add(section.size());
    }
    let mut best: FxHashMap<u64, (Rank, &[u8])> = FxHashMap::default();
    for (index, symbol) in file.symbols().enumerate() {
        // Not a section, a file, or thread-local storage, whose value is no address.
        let typed = match symbol.kind() {
            SymbolKind::Text | SymbolKind::Data => true,
            SymbolKind::Unknown => false,
            _ => continue,
        };
        // Not an import, a constant, or a mark at the end of a section, where another may start.
        let SymbolSection::Section(section) = symbol.section() else { continue };
        let mut addr = symbol.address();
        if !sections.get(section.0).is_some_and(|loaded| loaded.contains(&addr)) {
            continue;
        }
        let Some(name) = symbol.name_bytes().ok().and_then(|name| plain(name, typed)) else { continue };
        // The low bit of a function's address says that it is Thumb code.
        if image.machine == Machine::Arm && image.is_code(addr & !1) {
            addr &= !1;
        }
        if symbol.kind() == SymbolKind::Text && symbol.size() > 0 {
            image.claimed_functions.push((addr, addr.saturating_add(symbol.size())));
        }
        if image.symbol_names.contains_key(&addr) {
            continue;
        }
        let underscores = name.iter().take_while(|&&byte| byte == b'_').count();
        let rank = (!typed, symbol.size() == 0, symbol.is_local(), underscores, index);
        best.entry(addr).and_modify(|held| *held = (*held).min((rank, name))).or_insert((rank, name));
    }
    image.symbol_names.extend(best.into_iter().map(|(addr, (_, name))| (addr, String::from_utf8_lossy(name).into_owned())));
    if image.is_go() {
        image.symbol_extents.extend(&image.claimed_functions);
    }
}

/// The bytes that each variable takes: by `.dynsym`, or by the symbol of `.symtab` that [`name`] took
/// its name from.
pub(crate) fn variable_sizes(file: &object::File, image: &Image) -> FxHashMap<u64, u64> {
    let names_it = |symbol: &object::Symbol| {
        let held = image.symbol_names.get(&symbol.address());
        held.is_some_and(|held| symbol.name_bytes().ok().and_then(|name| plain(name, true)) == Some(held.as_bytes()))
    };
    let exported = file.dynamic_symbols().filter(ObjectSymbol::is_definition);
    let sized = exported.chain(file.symbols().filter(names_it)).filter(|symbol| symbol.kind() == SymbolKind::Data && symbol.size() > 0);
    sized.map(|symbol| (symbol.address(), symbol.size())).collect()
}

/// The name a symbol gives what it stands at, or `None` where that is no name for it: a mapping
/// symbol, a label the compiler made up (`.LC5`), the linker's mark at an end of a section
/// (`__stop_alloc_tags`), where other data can lie, the unlikely part of a function that the
/// compiler moved away (`f.cold`), and the padding before a kernel's function.
fn plain(name: &[u8], typed: bool) -> Option<&[u8]> {
    if !typed && is_mark(name) || name.len() > LONGEST || is_padding(name) {
        return None;
    }
    // The version of an exported symbol, as in `f@@V2`.
    let name = memchr::memchr(b'@', name).filter(|&at| name[at..].starts_with(b"@@")).map_or(name, |at| &name[..at]);
    let mut dots = memchr::memchr_iter(b'.', name);
    let is_cold = dots.any(|at| name[at..].strip_prefix(b".cold").is_some_and(|rest| rest.is_empty() || rest[0] == b'.'));
    (!name.is_empty() && !is_cold).then_some(name)
}

/// Whether the name of a symbol without a type is such a label or mark, or a mapping symbol: `$x`,
/// `$d.12`, or with the prefix the Linux kernel gives the symbols of code it links twice, `__pi_$x`.
fn is_mark(name: &[u8]) -> bool {
    if [&b".L"[..], b"__start_", b"__stop_"].iter().any(|prefix| name.starts_with(prefix)) {
        return true;
    }
    let Some(at) = memchr::memrchr(b'$', name) else { return false };
    matches!(name[at + 1..], [b'a' | b'd' | b't' | b'x'] | [b'a' | b'd' | b't' | b'x', b'.', ..])
}

#[cfg(test)]
mod tests {
    use object::write::{Object, Symbol, SymbolSection};
    use object::{Architecture, BinaryFormat, Endianness, SectionKind, SymbolFlags, SymbolKind, SymbolScope, elf};

    use super::*;

    const TEXT: u64 = 0x40_1000;
    const DATA: u64 = 0x40_2000;

    fn symbol(name: &str, value: u64, size: u64, kind: SymbolKind) -> Symbol {
        let section = SymbolSection::Undefined;
        Symbol { name: name.into(), value, size, kind, scope: SymbolScope::Compilation, weak: false, section, flags: SymbolFlags::None }
    }

    fn function(name: &str, value: u64) -> Symbol {
        symbol(name, value, 4, SymbolKind::Text)
    }

    fn global(symbol: Symbol) -> Symbol {
        Symbol { scope: SymbolScope::Dynamic, ..symbol }
    }

    /// A linked ELF file with 16 bytes of code at [`TEXT`], 16 of data at [`DATA`] and `symbols`,
    /// each in the section its address is nearest to, or in none where it is below both.
    fn linked(architecture: Architecture, symbols: Vec<Symbol>) -> Vec<u8> {
        let mut object = Object::new(BinaryFormat::Elf, architecture, Endianness::Little);
        let sections = [(TEXT, ".text", SectionKind::Text), (DATA, ".data", SectionKind::Data)].map(|(addr, name, kind)| {
            let id = object.add_section(Vec::new(), name.into(), kind);
            object.append_section_data(id, &[0; 16], 1);
            (addr, id)
        });
        for symbol in symbols {
            let section = sections.iter().rev().find(|&&(addr, _)| addr <= symbol.value).map_or(SymbolSection::Absolute, |&(_, id)| SymbolSection::Section(id));
            object.add_symbol(Symbol { section, ..symbol });
        }
        let mut file = object.write().unwrap();
        // The writer makes files to be linked, whose sections have no address yet.
        file[16..18].copy_from_slice(&elf::ET_EXEC.0.to_le_bytes());
        let word = |file: &[u8], at: usize, size: usize| file[at..at + size].iter().rev().fold(0, |word, &byte| word << 8 | usize::from(byte));
        let (table, entry, field, size) = if architecture == Architecture::Arm { (word(&file, 0x20, 4), 40, 12, 4) } else { (word(&file, 0x28, 8), 64, 16, 8) };
        for (index, (addr, _)) in sections.iter().enumerate() {
            let at = table + entry * (index + 1) + field;
            file[at..at + size].copy_from_slice(&addr.to_le_bytes()[..size]);
        }
        file
    }

    fn names(architecture: Architecture, symbols: Vec<Symbol>) -> Vec<(u64, String)> {
        let mut names: Vec<_> = Image::parse("linked".into(), linked(architecture, symbols)).unwrap().symbol_names.into_iter().collect();
        names.sort();
        names
    }

    fn name_of(symbols: Vec<Symbol>) -> String {
        let names = names(Architecture::X86_64, symbols);
        assert_eq!(names.len(), 1, "{names:?}");
        names[0].1.clone()
    }

    #[test]
    fn of_the_symbols_at_an_address_the_one_that_says_most_names_it() {
        let label = symbol("__text_start", TEXT, 0, SymbolKind::Label);
        assert_eq!(name_of(vec![global(label), function("helper", TEXT)]), "helper");
        assert_eq!(name_of(vec![function("local", TEXT), global(function("exported", TEXT))]), "exported");
        assert_eq!(name_of(vec![global(function("__write", TEXT)), Symbol { weak: true, ..global(function("write", TEXT)) }]), "write");
        assert_eq!(name_of(vec![function("first", TEXT), function("second", TEXT)]), "first");
        assert_eq!(name_of(vec![global(function("read@@V2", TEXT))]), "read");
    }

    #[test]
    fn a_symbol_that_is_no_name_for_its_address_names_nothing() {
        let label = |name| symbol(name, TEXT, 0, SymbolKind::Label);
        let nameless = [label("$x"), label("$d.12"), label("__pi_$x.3"), label(".LC59"), label("__stop_alloc_tags"), function("f.cold", TEXT), function("f.cold.7", TEXT), function("__pfx_f", TEXT), function("", TEXT), function(&"a".repeat(LONGEST + 1), TEXT)];
        for symbol in nameless {
            assert_eq!(names(Architecture::X86_64, vec![symbol]), []);
        }
        // Outside its section, at its end, in none, and an offset into thread-local storage.
        assert_eq!(names(Architecture::X86_64, vec![function("f", DATA + 0x100), function("g", u64::MAX), global(symbol("_etext", TEXT + 16, 0, SymbolKind::Label)), function("h", 0x10)]), []);
        assert_eq!(names(Architecture::X86_64, vec![symbol("tls", DATA, 4, SymbolKind::Tls)]), []);
        // Swift's names start as a mapping symbol's do, and a clone is a function like any other.
        for name in ["$s4main5helloyyF", "f.part.0", "__cfi_slowpath"] {
            assert_eq!(name_of(vec![function(name, TEXT)]), name);
        }
    }

    #[test]
    fn data_is_named_and_a_thumb_function_at_the_address_of_its_code() {
        let symbols = vec![function("thumb", TEXT + 5), symbol("table", DATA + 1, 2, SymbolKind::Data)];
        assert_eq!(names(Architecture::Arm, symbols), [(TEXT + 4, "thumb".into()), (DATA + 1, "table".into())]);
    }

    #[test]
    fn a_name_the_image_has_stays() {
        let data = linked(Architecture::X86_64, vec![global(function("other", TEXT))]);
        let mut image = Image::parse("linked".into(), data.clone()).unwrap();
        image.symbol_names.insert(TEXT, "exported".into());
        name(&object::File::parse(&*data).unwrap(), &mut image);
        assert_eq!(image.symbol_names[&TEXT], "exported");
    }

    /// Go's linker puts this into the data of each program.
    const GO_RECORD: &[u8] = b"\xff Go buildinf:\x08\x02";

    /// Code that no path reaches after a return opens a function, but in a Go program not inside one
    /// whose symbol has a size.
    #[test]
    fn a_go_function_ends_where_its_symbol_says() {
        let data = linked(Architecture::X86_64, vec![symbol("main.main", TEXT, 32, SymbolKind::Text)]);
        let starts = |data_section: &[u8]| {
            let mut image = Image::parse("linked".into(), data.clone()).unwrap();
            image.sections[0].data = [[0xc3; 1].as_slice(), &[0xcc; 15], &[0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3], &[0xcc; 8]].concat();
            image.sections[1].data = data_section.to_vec();
            name(&object::File::parse(&*data).unwrap(), &mut image);
            crate::analyze(&image).functions.iter().map(|function| function.addr).collect::<Vec<_>>()
        };
        assert_eq!(starts(b""), [TEXT, TEXT + 16]);
        assert_eq!(starts(GO_RECORD), [TEXT]);
    }

    /// Code that one function jumps to and that never returns is a cold part of it, but in a Go
    /// program a function of its own.
    #[test]
    fn a_go_function_is_no_part_of_the_one_that_jumps_to_it() {
        let data = linked(Architecture::X86_64, vec![symbol("runtime.sigpanic", TEXT, 4, SymbolKind::Text), symbol("runtime.sigpanic0", TEXT + 16, 7, SymbolKind::Text)]);
        let part_of = |data_section: &[u8]| {
            let mut image = Image::parse("linked".into(), data.clone()).unwrap();
            image.sections[0].data = [[0x31, 0xc0, 0x0f, 0x0b].as_slice(), &[0xcc; 12], &[0x31, 0xc0, 0xe9, 0xe9, 0xff, 0xff, 0xff], &[0xcc; 9]].concat();
            image.sections[1].data = data_section.to_vec();
            image.entry = 0;
            name(&object::File::parse(&*data).unwrap(), &mut image);
            crate::analyze(&image).functions.iter().map(|function| (function.addr, function.fragment_of)).collect::<Vec<_>>()
        };
        assert_eq!(part_of(b""), [(TEXT, Some(TEXT + 16)), (TEXT + 16, None)]);
        assert_eq!(part_of(GO_RECORD), [(TEXT, None), (TEXT + 16, None)]);
    }
}
