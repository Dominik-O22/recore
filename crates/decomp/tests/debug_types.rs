//! Types from debug information, read from the two small programs built from `data/types.c`:
//! an ELF that carries DWARF, and a PE with a PDB next to it; and from the C++ of `data/classes.cpp`.

use std::path::{Path, PathBuf};

use recore::report::CallTarget;
use recore_decomp::Session;
use recore_decomp::types::{self, Base, Importer, Type};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name)
}

/// The C of `function` in the fixture `name`, decompiled with its debug information, and the
/// engine's layout of the struct `layout`.
fn decompiled(name: &str, function: &str, layout: &str) -> (String, String) {
    let path = fixture(name);
    let image = recore::Image::load(&path).unwrap();
    let analysis = recore::analyze(&image);
    let debug = types::load(&path, &image).expect("the fixture has debug information");
    let mut session = Session::from_image(&image, &analysis).unwrap();
    session.add_strings(&image, &analysis).unwrap();
    let mut importer = Importer::new(&debug, Default::default());
    importer.globals(&mut session);
    let described = debug.functions.iter().find(|found| found.name == function).map(|found| found.addr);
    let addr = described.or_else(|| image.symbol_names.iter().find(|named| named.1 == function).map(|named| *named.0)).expect("the function is in the file");
    let called = analysis.calls.iter().filter_map(|call| if let CallTarget::Function(to) = call.target { Some(to) } else { None });
    importer.functions(&mut session, std::iter::once(addr).chain(called));
    (session.decompile(addr).unwrap().c_text, session.type_layout(layout).unwrap())
}

const SHAPE: &str = "struct shape, 32 bytes, alignment 8
  +0x0 color tint (4 bytes)
  +0x4 number size (4 bytes)
  +0x10 node * points (8 bytes)
  +0x18 int4 (*area)(shape *, int4) (8 bytes)
";

/// C names the members of an unnamed struct as those of the struct around it. `type` says where
/// each is, and an unnamed struct that is itself meant keeps the whole path to it.
#[test]
fn a_member_of_an_unnamed_struct_is_named_without_it() {
    let (c_text, layout) = decompiled("unnamed.elf", "sums", "request");
    assert!(c_text.contains("return request->id + request->second;"), "{c_text}");
    assert!(layout.contains("\n    +0x10 anon_union_"), "{layout}");
    assert!(layout.contains("\n        +0x14 int4 second (4 bytes)\n"), "{layout}");
    let (c_text, _) = decompiled("unnamed.elf", "passes", "request");
    assert!(c_text.contains("(&(request->anon_8).anon_8,request->id)"), "{c_text}");
    // A bitfield, written and read.
    let (c_text, _) = decompiled("unnamed.elf", "sets", "flags");
    assert!(c_text.contains("  flags->state = 9;\n"), "{c_text}");
    assert!(c_text.contains("->kind;\n") && !c_text.contains(").kind"), "{c_text}");
    // One of a struct in a union, whose pointer is read as one to the struct.
    let (c_text, _) = decompiled("unnamed.elf", "marks", "packet");
    assert!(c_text.contains("  packet->sent = 1;\n") && c_text.contains("packet->type"), "{c_text}");
}

/// Malformed debug information can hold an unnamed union in itself, which is left out, or the same
/// one twice at each of forty levels, which is more members than there is time to list.
#[test]
fn unnamed_members_without_end_are_followed_so_far() {
    let path = fixture("unnamed.elf");
    let image = recore::Image::load(&path).unwrap();
    let analysis = recore::analyze(&image);
    let sums = types::load(&path, &image).unwrap().functions.into_iter().find(|function| function.name == "sums").unwrap();
    let mut debug = types::Types::new(8);
    let int = debug.add(Type::Base { base: Base::Int, size: 4 });
    let field = |name: &str, offset, kind| types::Field { name: name.to_string(), offset, kind, bits: None };
    let (itself, _) = debug.named(types::Named::Union, "anon_union_self", 16);
    debug.set_fields(itself, vec![field("anon_0", 0, itself), field("z", 12, int)]);
    let (mut inner, _) = debug.named(types::Named::Union, "anon_union_inner", 16);
    debug.set_fields(inner, vec![field("z", 12, int)]);
    let holds = |name: &str, kind| (name.to_string(), vec![field("id", 0, int), field("anon_8", 8, kind)]);
    let endless = holds("endless", itself);
    for level in 0..40 {
        let (outer, _) = debug.named(types::Named::Union, &format!("anon_union_{level}"), 16);
        debug.set_fields(outer, vec![field("anon_0", 0, inner), field("anon_0", 0, inner)]);
        inner = outer;
    }
    let ends = ["  +0x0 int4 id (4 bytes)\n", "  ... the members of unnamed structs and unions go on\n"];
    for ((name, fields), end) in [endless, holds("doubled", inner)].into_iter().zip(ends) {
        let (holder, _) = debug.named(types::Named::Struct, &name, 24);
        debug.set_fields(holder, fields);
        let pointer = debug.add(Type::Pointer(holder));
        let prototype = types::Prototype { returns: int, params: vec![("held".to_string(), pointer)], variadic: false, convention: None };
        let prototype = debug.add(Type::Function(prototype));
        debug.functions = vec![types::Function { prototype, ..sums.clone() }];
        let mut session = Session::from_image(&image, &analysis).unwrap();
        let mut importer = Importer::new(&debug, Default::default());
        importer.functions(&mut session, [sums.addr]);
        assert!(session.decompile(sums.addr).unwrap().c_text.contains("held->id"));
        let layout = session.type_layout(&name).unwrap();
        assert!(layout.starts_with(&format!("struct {name}, 24 bytes")) && layout.lines().count() < 3000, "{layout}");
        assert!(layout.ends_with(end), "{layout}");
    }
}

#[test]
fn a_parameter_keeps_the_name_of_its_typedef() {
    let path = fixture("types.elf");
    let image = recore::Image::load(&path).unwrap();
    let analysis = recore::analyze(&image);
    let mut debug = types::load(&path, &image).unwrap();
    let total = debug.functions.iter().find(|function| function.name == "total").unwrap().clone();
    let Type::Function(mut prototype) = debug.get(total.prototype).clone() else { panic!("not a function type") };
    let (amount, _) = debug.named(types::Named::Typedef, "amount_t", 4);
    debug.set_target(amount, prototype.params[1].1);
    prototype.params[1].1 = amount;
    let prototype = debug.add(Type::Function(prototype));
    debug.functions = vec![types::Function { prototype, ..total }];
    let mut session = Session::from_image(&image, &analysis).unwrap();
    Importer::new(&debug, Default::default()).functions(&mut session, [total.addr]);
    let c_text = session.decompile(total.addr).unwrap().c_text;
    assert!(c_text.contains("(node *list,amount_t scale)"), "{c_text}");
}

#[test]
fn dwarf_gives_fields_their_names() {
    let (c_text, layout) = decompiled("types.elf", "draw", "shape");
    assert!(c_text.contains("(shape *shape)\n"), "{c_text}");
    // A bitfield, a call through a typed function pointer, and an enum field.
    assert!(c_text.contains("if (shape->visible == 0)"), "{c_text}");
    assert!(c_text.contains("(*shape->area)(shape,3)"), "{c_text}");
    assert!(c_text.contains("shape->tint"), "{c_text}");
    assert_eq!(layout, SHAPE);
}

#[test]
fn a_pdb_gives_fields_their_names() {
    let (c_text, layout) = decompiled("types.exe", "draw", "shape");
    assert!(c_text.contains("(shape *shape)\n"), "{c_text}");
    assert!(c_text.contains("if (shape->visible == 0)"), "{c_text}");
    assert!(c_text.contains("(*shape->area)(shape,3)"), "{c_text}");
    assert_eq!(layout, SHAPE);
}

#[test]
fn both_readers_find_the_same_program() {
    for name in ["types.elf", "types.exe"] {
        let path = fixture(name);
        let image = recore::Image::load(&path).unwrap();
        let debug = types::load(&path, &image).unwrap();
        let mut functions: Vec<&str> = debug.functions.iter().map(|function| function.name.as_str()).collect();
        functions.sort_unstable();
        assert_eq!(functions, ["draw", "start", "total"], "{name}");
        let globals: Vec<&str> = debug.globals.iter().map(|global| global.name.as_str()).collect();
        assert_eq!(globals, ["head"], "{name}");
        let total = debug.functions.iter().find(|function| function.name == "total").unwrap();
        let Type::Function(prototype) = debug.get(total.prototype) else { panic!("{name}: not a function type") };
        let params: Vec<&str> = prototype.params.iter().map(|param| param.0.as_str()).collect();
        assert_eq!(params, ["list", "scale"], "{name}");
        let Type::Pointer(node) = debug.get(prototype.params[0].1) else { panic!("{name}: not a pointer") };
        let Type::Composite { name: node_name, size, fields, .. } = debug.get(*node) else { panic!("{name}: not a struct") };
        let fields: Vec<(&str, u64)> = fields.iter().map(|field| (field.name.as_str(), field.offset)).collect();
        assert_eq!((node_name.as_str(), *size, fields), ("node", 16, vec![("value", 0), ("next", 8)]), "{name}");
    }
}

/// A session is not given a type until something needs it, and naming it is such a need.
#[test]
fn a_type_is_given_when_it_is_named() {
    let path = fixture("types.elf");
    let image = recore::Image::load(&path).unwrap();
    let analysis = recore::analyze(&image);
    let debug = types::load(&path, &image).unwrap();
    let mut session = Session::from_image(&image, &analysis).unwrap();
    let mut importer = Importer::new(&debug, Default::default());
    assert!(session.type_layout("number").is_err());
    importer.mentioned(&mut session, "struct holder { number count; };");
    assert_eq!(session.type_layout("number").unwrap(), "union number, 4 bytes, alignment 4\n  +0x0 int4 whole (4 bytes)\n  +0x0 float4 real (4 bytes)\n");
}

#[test]
fn debug_information_is_found_in_the_binary_and_next_to_it() {
    let path = fixture("types.elf");
    let image = recore::Image::load(&path).unwrap();
    assert_eq!(types::debug_file(&path, &image), Some(path.clone()));
    let path = fixture("types.exe");
    let image = recore::Image::load(&path).unwrap();
    assert_eq!(types::debug_file(&path, &image), Some(fixture("types.pdb")));
}

/// C++ passes a class with a destructor by pointer and returns it through one the caller
/// passes first, and on x86-64 does not pass a class with nothing in it at all.
#[test]
fn cpp_prototypes_are_as_the_machine_code_takes_them() {
    let path = fixture("classes.elf");
    let image = recore::Image::load(&path).unwrap();
    let analysis = recore::analyze(&image);
    let debug = types::load(&path, &image).unwrap();
    let mut session = Session::from_image(&image, &analysis).unwrap();
    let mut importer = Importer::new(&debug, Default::default());
    let mut signature = |name: &str| {
        let addr = debug.functions.iter().find(|function| function.name == name).unwrap().addr;
        importer.functions(&mut session, [addr]);
        let function = session.decompile(addr).unwrap();
        let params: Vec<String> = function.params.iter().map(|param| param.type_name.clone()).collect();
        (function.return_type, params)
    };
    assert_eq!(signature("measure"), ("int8".to_string(), vec!["Buffer *".to_string(), "int8".to_string()]));
    assert_eq!(signature("make"), ("Buffer *".to_string(), vec!["Buffer *".to_string(), "int8".to_string()]));
    assert_eq!(signature("Buffer::~Buffer"), ("void".to_string(), vec!["Buffer *".to_string()]));
}

/// Where each parameter arrives, read from the DWARF locations: `total(struct node *list, int
/// scale)` takes `list` in RDI and `scale` in ESI, DWARF registers 5 and 4.
#[test]
fn dwarf_locates_each_parameter_where_the_function_is_entered() {
    let path = fixture("types.elf");
    let image = recore::Image::load(&path).unwrap();
    let located = recore_decomp::dwarf::located(&path, image.machine, &[]).unwrap();
    let total = located.types.functions.iter().find(|found| found.name == "total").unwrap().addr;
    let params: Vec<(&str, Option<recore_decomp::dwarf::Entry>)> = located.functions[&total].params.iter().map(|param| (param.name.as_str(), param.entry)).collect();
    use recore_decomp::dwarf::Entry::Register;
    assert_eq!(params, [("list", Some(Register(5))), ("scale", Some(Register(4)))]);
}

/// DWARF encodes `float _Complex` as a base type of its own. It is two floats in eight bytes,
/// which no integer or float of that size describes.
#[test]
fn a_complex_number_is_bytes_and_no_integer() {
    let path = fixture("complex.elf");
    let debug = types::load(&path, &recore::Image::load(&path).unwrap()).expect("the fixture has debug information");
    let twice = debug.functions.iter().find(|found| found.name == "twice").expect("the function is described");
    let Type::Function(prototype) = debug.get(twice.prototype) else { panic!("twice has no prototype") };
    assert_eq!(debug.get(prototype.params[0].1), &Type::Base { base: Base::Unknown, size: 8 });
}

/// `bool` is the engine's own, so a typedef of that name is the type it stands for. Left out, it
/// would move every parameter after it a register down.
#[test]
fn a_typedef_called_as_a_type_of_the_engine_is_what_it_stands_for() {
    let path = fixture("boolean.elf");
    let debug = types::load(&path, &recore::Image::load(&path).unwrap()).expect("the fixture has debug information");
    let pick = debug.functions.iter().find(|found| found.name == "pick").expect("the function is described");
    let Type::Function(prototype) = debug.get(pick.prototype) else { panic!("pick has no prototype") };
    assert_eq!(debug.get(prototype.params[0].1), &Type::Base { base: Base::Bool, size: 1 });
}

/// Go describes each interface as a typedef of a typedef of the same name. Taken for one type, that
/// stood for itself, and reading it never ended.
#[test]
fn a_typedef_of_one_with_its_name_is_what_that_stands_for() {
    let path = fixture("again.elf");
    let debug = types::load(&path, &recore::Image::load(&path).unwrap()).expect("the fixture has debug information");
    let state = debug.globals.iter().find(|global| global.name == "state").expect("the variable is described");
    let Type::Composite { fields, .. } = debug.get(state.kind) else { panic!("state is no struct") };
    let last = fields[1].kind;
    assert!(matches!(debug.get(last), Type::Typedef { name, .. } if name == "error"));
    let Type::Composite { fields, .. } = debug.get(debug.untypedef(last)) else { panic!("error is no struct") };
    assert_eq!(fields.iter().map(|field| field.name.as_str()).collect::<Vec<_>>(), ["table", "data"]);
}

/// The debug information of `again.elf` with `bytes` written at `offset` of its `.debug_info`.
fn altered(name: &str, offset: usize, bytes: &[u8]) -> types::Types {
    use object::{Object, ObjectSection};
    let mut data = std::fs::read(fixture("again.elf")).unwrap();
    let start = object::File::parse(&*data).unwrap().section_by_name(".debug_info").unwrap().file_range().unwrap().0 as usize + offset;
    data[start..start + bytes.len()].copy_from_slice(bytes);
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, data).unwrap();
    recore_decomp::dwarf::types(&path, recore::image::Machine::X86_64).unwrap()
}

/// Before Go passed anything in registers its functions took all from the stack, which no prototype
/// says. Its compiler did not name the register convention then.
#[test]
fn an_old_go_program_gives_types_and_variables_and_no_prototypes() {
    const LANGUAGE: usize = 0x11;
    let debug = altered("again-go", LANGUAGE, &[gimli::DW_LANG_Go.0 as u8]);
    assert!(debug.functions.is_empty());
    assert!(matches!(debug.get(debug.globals[0].kind), Type::Composite { name, .. } if name == "state"));
}

/// A string takes two registers of Go's convention and a slice three, several results are one
/// struct, and a function value is called through the closure it points to.
#[test]
fn a_go_function_takes_and_returns_what_its_source_says() {
    let c_of = |function: &str| decompiled("regabi.elf", function, "int8").0;
    let pick = c_of("main.pick");
    assert!(pick.starts_with("\n(string, bool) ") && pick.contains("([]string xs,int8 i)"), "{pick}");
    assert!(pick.contains(".r0.len = xs.array[i].len;"), "{pick}");
    let first = c_of("main.first");
    assert!(first.starts_with("\nstring ") && first.contains("([]string xs)"), "{first}");
    // A string constant ends where its length says, and the next one follows it.
    assert!(first.contains("return \"none\";"), "{first}");
    let name = c_of("main.name");
    assert!(name.contains("p->str = \"some\";"), "{name}");
    let apply = c_of("main.apply");
    assert!(apply.starts_with("\nint8 ") && apply.contains("(**f)(x)"), "{apply}");
    // An array of two is returned on the stack, which no prototype can say. The number is still in
    // the register Go puts it in.
    let table = c_of("main.table");
    assert!(!table.contains("[2]") && table.contains("param_1") && !table.contains("in_RAX"), "{table}");
    // Nothing says what new memory holds, but a string is stored there with its length.
    let boxed = c_of("main.boxed");
    assert!(boxed.contains(" = \"some\";"), "{boxed}");
    // The bytes of the number beside a 3 would read `XWV`.
    assert!(!boxed.contains("XWV"), "{boxed}");
    // A method of an interface is called through a table, as Go's own function with two results.
    let reads = c_of("main.reads");
    assert!(reads.contains("(r.data,n)") && !reads.contains("RBX"), "{reads}");
    // X15 is always zero.
    let clear = c_of("main.clear");
    assert!(clear.contains("->len = 0;"), "{clear}");
    // Each copy of a generic function has a type called `.param0`, and each its own.
    let (int, string) = (c_of("main.both[int]"), c_of("main.both[string]"));
    assert!(int.starts_with("\n(int, int) ") && int.contains("(int8 x)"), "{int}");
    assert!(string.starts_with("\n(string, int) ") && string.contains("(string x)"), "{string}");
    // The routine that makes room for a pointer the collector is told of keeps `p` and `v`.
    let keep = c_of("main.keep");
    assert!(keep.contains("= v;") && keep.contains("[1] = *p;") && keep.contains("  *p = v;"), "{keep}");
    // Of a function in assembly, the debug information says only where it is.
    let same = c_of("main.same");
    assert!(same.contains("(a,b,n)"), "{same}");
    // A struct may end in padding, and a function called through a value may take and return one.
    let pads = c_of("main.pads");
    assert!(pads.contains("p->n = v.n;") && pads.contains("p->b = v.b;"), "{pads}");
    let calls = c_of("main.calls");
    assert!(calls.contains(".b = v.b;") && calls.contains("(**f)(") && calls.contains(".r0;"), "{calls}");
    let imaginary = c_of("main.imaginary");
    assert!(imaginary.contains("return c.imag;"), "{imaginary}");
    // Past the registers, two bytes lie side by side on the stack.
    let packed = c_of("main.packed");
    assert!(packed.contains("return x + y;") || packed.contains("return y + x;"), "{packed}");
}

/// What only looks like a string is none, and what is not called as Go's functions are has no
/// prototype that says it is.
#[test]
fn a_go_program_shows_no_string_or_prototype_it_does_not_have() {
    let c_of = |function: &str| decompiled("regabi.elf", function, "int8").0;
    // The bytes of an address, which would read `A!@`.
    let boxes = c_of("main.boxes");
    assert!(boxes.contains("p->data = ") && !boxes.contains('"'), "{boxes}");
    // Its argument is on the stack.
    let wrapped = c_of("main.wrapped.abi0");
    assert!(!wrapped.contains("int8 n"), "{wrapped}");
    // Assembly that calls C through a pointer, with its first two arguments the other way round.
    let random = c_of("runtime.vgetrandom1");
    assert!(random.contains(")(param_2,param_1,param_3)"), "{random}");
    // The number after a string of C is not its length.
    let reports = c_of("reports");
    assert!(reports.contains("\"the disk is nearly full\""), "{reports}");
}

/// No compiler writes these, but a file can hold them: the type of `*table` is made `const` itself,
/// and then `iface` a typedef of `error`, which is one of `iface`.
#[test]
fn a_type_that_is_part_of_itself_is_read_to_an_end() {
    const CONST: (usize, u32) = (0x63, 0x62);
    const IFACE: (usize, u32) = (0x70, 0x74);
    for (name, (offset, target)) in [("again-const", CONST), ("again-iface", IFACE)] {
        let debug = altered(name, offset, &target.to_le_bytes());
        assert_eq!(debug.globals[0].name, "state");
    }
}

#[test]
fn a_register_holds_every_variable_that_points_to_a_struct_from_it() {
    let holding = recore_decomp::dwarf::held(&fixture("held.o"), recore::image::Machine::Aarch64).unwrap();
    let start = holding.functions[0].start;
    let struct_name = |id| match holding.types.get(id) {
        Type::Composite { name, .. } => name.as_str(),
        _ => panic!("not a struct"),
    };
    let at = |offset: u64| -> Vec<(u16, i64, &str, &str)> {
        let mut found: Vec<_> = holding.held.iter().filter(|held| held.code.contains(&(start + offset))).map(|held| (held.register, held.offset, held.name.as_str(), struct_name(held.to))).collect();
        found.sort();
        found
    };
    // Entered, the pointer to the member is all there is.
    assert_eq!(at(0), [(0, 0, "at", "entry")]);
    // Neither a pointer to a number nor what a register held on entry is among them.
    assert_eq!(at(0x18), [(19, 0, "at", "entry"), (19, 0, "from", "owner"), (19, 0, "owner", "owner")]);
    assert_eq!(at(0x2c), []);
    // `node` is in no register itself: `link`, its member, is 8 bytes past it.
    assert_eq!(at(0x34), [(0, -8, "node", "node"), (0, 0, "link", "entry")]);
}

/// A function in several pieces has no `DW_AT_low_pc`, only the list of them. It is scored by its
/// entry like any other, and the piece moved away is no function.
#[test]
fn a_split_function_is_listed_by_its_entry() {
    for name in ["split.so", "split-cold-first.so"] {
        let debug = recore_decomp::dwarf::DebugInfo::load(&fixture(name)).unwrap();
        let addr = |name: &str| *debug.symbols.iter().find(|(_, found)| *found == name).unwrap().0;
        let functions: Vec<(u64, usize, bool)> = debug.functions.iter().map(|(&addr, function)| (addr, function.params, function.split)).collect();
        assert_eq!(functions, [(addr("whole"), 1, false), (addr("split"), 2, true)], "{name}");
        assert_eq!(debug.pieces.iter().copied().collect::<Vec<_>>(), [addr("split.cold"), addr("whole"), addr("split")], "{name}");
        let image = recore::Image::load(&fixture(name)).unwrap();
        let typed: Vec<(u64, String)> = types::load(&fixture(name), &image).unwrap().functions.iter().map(|function| (function.addr, function.name.clone())).collect();
        assert!(typed.contains(&(addr("split"), "split".into())), "{name}: {typed:x?}");
    }
}
