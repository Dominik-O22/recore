//! What a session says the C names at each load and store, over hand-assembled arm64 code.

use recore_decomp::members::Access;
use recore_decomp::types::{Base, Field, Named, Type, Types, Writer};
use recore_decomp::{Section, Session, Target, vendored_spec_dir};

/// `struct list_head { list_head *next, *prev; }`, `struct path { uint8 mnt, dentry; }` and
/// `struct file { uint8 mode; path f_path; list_head list; }`, and `struct flags { uint4 low:3,
/// high:5; uint4 count; uint4 late:3; }` and `struct cpu { uint1 comm[16]; uint4 pid; }`.
fn opened(words: &[u32], prototype: &str) -> Session {
    let mut types = Types::new(8);
    let number = types.add(Type::Base { base: Base::Uint, size: 8 });
    let field = |name: &str, offset, kind| Field { name: name.into(), offset, kind, bits: None };
    let list = types.named(Named::Struct, "list_head", 16).0;
    let entry = types.add(Type::Pointer(list));
    types.set_fields(list, vec![field("next", 0, entry), field("prev", 8, entry)]);
    let path = types.named(Named::Struct, "path", 16).0;
    types.set_fields(path, vec![field("mnt", 0, number), field("dentry", 8, number)]);
    let file = types.named(Named::Struct, "file", 0x28).0;
    types.set_fields(file, vec![field("mode", 0, number), field("f_path", 8, path), field("list", 0x18, list)]);
    let word = types.add(Type::Base { base: Base::Uint, size: 4 });
    let flags = types.named(Named::Struct, "flags", 12).0;
    let bits = |name: &str, offset, low, width| Field { name: name.into(), offset, kind: word, bits: Some((low, width)) };
    types.set_fields(flags, vec![bits("low", 0, 0, 3), bits("high", 0, 3, 5), field("count", 4, word), bits("late", 8, 0, 3)]);
    let byte = types.add(Type::Base { base: Base::Uint, size: 1 });
    let comm = types.add(Type::Array { element: byte, count: 16 });
    let cpu = types.named(Named::Struct, "cpu", 20).0;
    types.set_fields(cpu, vec![field("comm", 0, comm), field("pid", 16, word)]);
    let mut writer = Writer::new(&types);
    writer.named(cpu);
    writer.named(file);
    writer.named(flags);

    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::Aarch64, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
    session.name_function(0x1000, "f").unwrap();
    assert_eq!(session.add_types(&writer.take().unwrap()).unwrap(), Vec::<String>::new());
    session.declare(prototype).unwrap();
    session
}

/// What the C of the code `words` names.
fn session(words: &[u32], prototype: &str) -> Vec<Access> {
    let mut session = opened(words, prototype);
    assert_eq!(session.decompile(0x1000).unwrap().members, []);
    session.keep_members(true);
    session.decompile(0x1000).unwrap().members
}

/// An access as `<address> [index ]<member>: <struct>+<offset> ...`.
fn spelled(access: &Access) -> String {
    let structs: Vec<String> = access.structs.iter().map(|within| format!("{}+{}", within.name, within.offset)).collect();
    format!("{:#x} {}{}: {}", access.at, if access.stepped { "index " } else { "" }, access.member, structs.join(" "))
}

#[test]
fn each_load_says_the_member_and_the_structs_around_it() {
    let words = [
        0xf940_0808, // ldr x8, [x0, #0x10]
        0xa941_a809, // ldp x9, x10, [x0, #0x18]
        0xf85f_002b, // ldur x11, [x1, #-0x10]
        0x8b09_0100, // add x0, x8, x9
        0x8b0a_0000, // add x0, x0, x10
        0x8b0b_0000, // add x0, x0, x11
        0xd65f_03c0, // ret
    ];
    let accesses = session(&words, "extern uint8 f(file *owner, list_head *entry);");
    let said: Vec<String> = accesses.iter().map(spelled).collect();
    // The second value of a pair comes second, and what lies before `entry` is no member of it.
    assert_eq!(said, ["0x1000 dentry: file+16 path+8", "0x1004 next: file+24 list_head+0", "0x1004 prev: file+32 list_head+8", "0x1008 : "]);
}

#[test]
fn a_run_time_index_says_that_it_steps() {
    let words = [
        0x8b01_1008, // add x8, x0, x1, lsl #4
        0xf940_0500, // ldr x0, [x8, #0x8]
        0xd65f_03c0, // ret
    ];
    let accesses = session(&words, "extern list_head * f(list_head *entries, uint8 at);");
    assert_eq!(accesses.iter().map(spelled).collect::<Vec<_>>(), ["0x1004 index prev: list_head+8"]);
}

/// A kernel keeps in `tpidr_el1` how far a processor's own data is from where the program has it.
/// Taken for an index, it would be one into the array before `pid`.
#[test]
fn the_offset_of_a_processors_own_data_is_no_index() {
    let words = [
        0xd538_d088, // mrs x8, tpidr_el1
        0x8b00_0108, // add x8, x8, x0
        0xb940_1100, // ldr w0, [x8, #0x10]
        0xd65f_03c0, // ret
    ];
    let c_text = opened(&words, "extern uint4 f(cpu *data);").decompile(0x1000).unwrap().c_text;
    assert!(c_text.contains("&data->pid") && !c_text.contains("comm"), "{c_text}");
}

#[test]
fn the_load_left_of_a_pair_says_which_it_is() {
    let words = [
        0xa941_8009, // ldp x9, x0, [x0, #0x18]
        0xd65f_03c0, // ret
    ];
    let accesses = session(&words, "extern uint8 f(file *owner);");
    assert_eq!(accesses.iter().map(|access| (access.member.as_str(), access.part)).collect::<Vec<_>>(), [("prev", Some(1))]);
}

#[test]
fn an_offset_from_a_number_names_nothing() {
    let words = [
        0xf940_0800, // ldr x0, [x0, #0x10]
        0xd65f_03c0, // ret
    ];
    assert_eq!(session(&words, "extern uint8 f(uint8 owner);").iter().map(spelled).collect::<Vec<_>>(), ["0x1000 : "]);
}

#[test]
fn a_bitfield_goes_by_the_name_the_c_prints() {
    let words = [
        0xb940_0808, // ldr w8, [x0, #0x8]
        0x1200_0908, // and w8, w8, #0x7
        0xb940_0009, // ldr w9, [x0]
        0x5303_1d29, // ubfx w9, w9, #3, #5
        0xb940_1c2a, // ldr w10, [x1, #0x1c]
        0x0b09_0100, // add w0, w8, w9
        0x0b0a_0000, // add w0, w0, w10
        0xd65f_03c0, // ret
    ];
    let accesses = session(&words, "extern uint4 f(flags *owner, flags *other);");
    assert_eq!(accesses.iter().map(spelled).collect::<Vec<_>>(), ["0x1000 late: flags+8", "0x1008 high: flags+0", "0x1010 : "]);
}

#[test]
fn a_store_to_a_bitfield_and_the_load_of_its_other_bits_go_by_its_name() {
    let words = [
        0xb940_0808, // ldr w8, [x0, #0x8]
        0x3300_0828, // bfxil w8, w1, #0, #3
        0xb900_0808, // str w8, [x0, #0x8]
        0xd65f_03c0, // ret
    ];
    let accesses = session(&words, "extern void f(flags *owner, uint4 value);");
    assert!(accesses.iter().any(|access| access.store));
    for access in &accesses {
        assert!(spelled(access).ends_with(" late: flags+8"), "{access:?}");
    }
}
