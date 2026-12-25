//! A program that keeps its symbol table, `fixtures/named.c`: its functions and data have the
//! names `nm` prints, and those that nothing calls are found by their symbols.

use std::path::Path;

use recore::Image;
use recore::image::{Format, Machine, Section};
use recore::program::Program;

fn load() -> Image {
    Image::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/named-x86_64")).unwrap()
}

#[test]
fn an_unstripped_program_has_the_names_of_its_symbol_table() {
    let image = load();
    assert_eq!(image.symbol_names[&0x403038], "counter");
    let analysis = recore::analyze(&image);
    let named: Vec<(u64, &str)> = analysis.functions.iter().map(|function| (function.addr, function.name.as_deref().unwrap_or_default())).collect();
    assert_eq!(named, [(0x401000, "helper"), (0x401015, "visible"), (0x40101b, "_start"), (0x401048, "helper"), (0x401058, "second"), (0x401077, "tally_reads"), (0x401087, "tally_writes")]);

    let program = Program::new(image, analysis);
    assert_eq!(program.function_named("second").unwrap(), 0x401058);
    let error = program.function_named("helper").unwrap_err().to_string();
    assert!(error.starts_with("`helper` names 2 functions: 0x401000(helper) 0x401048(helper);"), "{error}");
}

type Starts = Vec<(u64, Vec<(u64, u64)>)>;

fn starts(image: &Image) -> Starts {
    recore::analyze(image).functions.iter().map(|function| (function.addr, function.ranges.clone())).collect()
}

/// A symbol without a size starts nothing, and one that lies about where a function starts, put
/// at every byte inside each function in turn, splits none.
#[test]
fn a_symbol_table_that_lies_splits_no_function() {
    let mut image = load();
    let honest = starts(&image);
    image.symbol_names.insert(0x401003, "inside".into());
    assert_eq!(starts(&image), honest);
    let claims = image.claimed_functions.clone();
    for (start, end) in honest.iter().flat_map(|(_, ranges)| ranges) {
        for lie in start + 1..*end {
            image.claimed_functions = [&claims[..], &[(lie, *end)]].concat();
            assert_eq!(starts(&image), honest, "{lie:#x}");
        }
    }
}

/// The functions found in `code`, whose first byte is the entry, with `claims` in the symbol table.
fn found(code: &[u8], claims: &[(u64, u64)]) -> Vec<u64> {
    const BASE: u64 = 0x401000;
    let text = Section { name: ".text".into(), addr: BASE, data: code.to_vec(), file_offset: None, executable: true, writable: false };
    let mut image = Image::bare("claims".into(), Format::Elf, Machine::X86_64, BASE, vec![text]);
    image.claimed_functions = claims.iter().map(|&(start, end)| (BASE + start, BASE + end)).collect();
    recore::analyze(&image).functions.iter().map(|function| function.addr - BASE).collect()
}

#[test]
fn what_leads_to_the_code_tells_a_function_from_a_block() {
    // Nothing leads to the code after the return.
    let apart = [0x31, 0xc0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3];
    assert_eq!(found(&apart, &[(3, 9)]), [0, 3]);
    // test edi, edi; je 7; xor eax, eax; ret; mov eax, 1; ret
    let block = [0x85, 0xff, 0x74, 3, 0x31, 0xc0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3];
    assert_eq!(found(&block, &[(7, 13)]), [0]);
    // je 7; je 8; xor eax, eax; ret; ret; ret: the second is a block once the first is one.
    let blocks = [0x74, 5, 0x74, 4, 0x31, 0xc0, 0xc3, 0xc3, 0xc3];
    assert_eq!(found(&blocks, &[(7, 8), (8, 9)]), [0]);
    // xor eax, eax; jmp 8, past padding: a tail call. No compiler jumps to its own next block.
    let tail_call = [0x31, 0xc0, 0xeb, 4, 0xcc, 0xcc, 0xcc, 0xcc, 0xb8, 1, 0, 0, 0, 0xc3];
    assert_eq!(found(&tail_call, &[(8, 14)]), [0, 8]);
    // Go marks where its code ends with a function symbol at padding.
    let mark = [0x31, 0xc0, 0xc3, 0xcc, 0xcc, 0xcc];
    assert_eq!(found(&mark, &[(4, 5)]), [0]);
}
