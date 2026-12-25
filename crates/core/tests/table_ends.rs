//! A jump table whose index has no bounds check ends where the next address the code forms
//! begins. Read further, it leads to addresses inside other instructions.

use recore::image::{Format, Image, Machine, Section};

const TEXT: u64 = 0x1000;
const TABLES: u64 = 0x2000;

/// The offset of `to` from the end of an instruction whose last four bytes it is.
fn offset(code: &mut Vec<u8>, to: u64) {
    code.extend((to as i32 - (TEXT as usize + code.len() + 4) as i32).to_le_bytes());
}

/// `lea rdx, [rip+table]; movslq rax, [rdx+rdi*4]; add rax, rdx; jmp rax`, 16 bytes long.
fn dispatch(code: &mut Vec<u8>, table: u64) {
    code.extend([0x48, 0x8d, 0x15]);
    offset(code, table);
    code.extend([0x48, 0x63, 0x04, 0xba, 0x48, 0x01, 0xd0, 0xff, 0xe0]);
}

/// `mov eax, value; ret`, 6 bytes long.
fn give(code: &mut Vec<u8>, value: u8) {
    code.extend([0xb8, value, 0, 0, 0, 0xc3]);
}

/// Four tables of two cases, back to back. The first one's first case reads the second, whose
/// first case reads the fourth. Another function reads the third.
fn program(after: &[u8]) -> Image {
    let mut code = Vec::new();
    dispatch(&mut code, TABLES); // 0x1000
    dispatch(&mut code, TABLES + 8); // 0x1010
    give(&mut code, 1); // 0x1020
    dispatch(&mut code, TABLES + 24); // 0x1026
    give(&mut code, 2); // 0x1036
    give(&mut code, 3); // 0x103c
    give(&mut code, 4); // 0x1042
    code.resize(0x50, 0xcc);
    dispatch(&mut code, TABLES + 16); // 0x1050
    give(&mut code, 5); // 0x1060
    give(&mut code, 6); // 0x1066
    code.resize(0x70, 0xcc);
    code.extend(after); // 0x1070
    let cases = [[0x1010, 0x1020], [0x1026, 0x1036], [0x1060, 0x1066], [0x103c, 0x1042]];
    image(code, &cases, vec![0x1050, 0x1070])
}

/// The code, and after it the tables of two cases each, back to back.
fn image(code: Vec<u8>, cases: &[[u64; 2]], exports: Vec<u64>) -> Image {
    let tables = cases.iter().zip((TABLES..).step_by(8)).flat_map(|(cases, table)| cases.iter().flat_map(move |case| (*case as i32 - table as i32).to_le_bytes()));
    let text = Section { name: ".text".into(), addr: TEXT, data: code, file_offset: None, executable: true, writable: false };
    let rodata = Section { name: ".rodata".into(), addr: TABLES, data: tables.collect(), file_offset: None, executable: false, writable: false };
    let mut image = Image::bare("tables".into(), Format::Elf, Machine::X86_64, TEXT, vec![text, rodata]);
    image.exports = exports;
    image
}

fn jump_tables(image: &Image) -> Vec<(u64, Vec<u64>)> {
    recore::analyze(image).jump_tables.into_iter().map(|table| (table.jump, table.targets)).collect()
}

fn all() -> Vec<(u64, Vec<u64>)> {
    vec![
        (0x100e, vec![0x1010, 0x1020]),
        (0x101e, vec![0x1026, 0x1036]),
        (0x1034, vec![0x103c, 0x1042]),
        (0x105e, vec![0x1060, 0x1066]),
    ]
}

/// Read past its end, the first table leads into the dispatch through the second, and the second
/// into the one through the fourth, each past the instruction that says where the table is.
#[test]
fn a_table_that_only_another_table_leads_to_ends_too() {
    assert_eq!(jump_tables(&program(&[0xc3])), all());
}

/// The bytes of a `lea` inside a constant point into the middle of the first table.
#[test]
fn bytes_that_only_look_like_an_address_cut_no_table() {
    let mut constant = vec![0x48, 0xb8, 0x48, 0x8d, 0x15]; // movabs rax, ...
    constant.extend((TABLES as i32 + 4 - 0x1079).to_le_bytes());
    constant.extend([0x00, 0xc3]);
    assert_eq!(jump_tables(&program(&constant)), all());
}

/// The bytes of a `lea` inside a constant hide the first table's second case, the only code that
/// reads the second table. The third table's cases, read as the second's, lead into a constant.
#[test]
fn a_table_that_a_wrong_guess_hid_ends_too() {
    let mut code = vec![0x48, 0x8d, 0x0d]; // 0x1000: lea rcx, [rip+second]
    offset(&mut code, TABLES + 8);
    dispatch(&mut code, TABLES); // 0x1007
    give(&mut code, 1); // 0x1017
    code.extend([0x48, 0x63, 0x04, 0xb1, 0x48, 0x01, 0xc8, 0xff, 0xe0]); // 0x101d: jump through rcx
    code.resize(0x4a, 0xcc);
    give(&mut code, 2); // 0x104a
    give(&mut code, 3); // 0x1050
    code.resize(0x80, 0xcc);
    dispatch(&mut code, TABLES + 16); // 0x1080
    code.extend([0x48, 0xb8, 0x48, 0x8d, 0x05, 0x00, 0x0f, 0x00, 0x00, 0xc3]); // 0x1090: movabs rax, ...
    give(&mut code, 4); // 0x109a
    give(&mut code, 5); // 0x10a0
    code.resize(0xc0, 0xcc);
    code.extend([0x48, 0xb8, 0x48, 0x8d, 0x15]); // 0x10c0: movabs rax, ...
    offset(&mut code, TABLES + 4);
    code.extend([0x00, 0xc3]);
    let cases = [[0x1017, 0x101d], [0x104a, 0x1050], [0x109a, 0x10a0]];
    let analysis = recore::analyze(&image(code, &cases, vec![0x1080, 0x10c0]));
    let in_constants: Vec<_> = analysis.data_refs.iter().filter(|reference| (0x1090..0x109a).contains(&reference.from)).map(|reference| (reference.from, reference.to)).collect();
    assert_eq!(in_constants, []);
    assert_eq!(analysis.jump_tables.iter().map(|table| table.jump).collect::<Vec<_>>(), [0x1015, 0x1024, 0x108e]);
}
