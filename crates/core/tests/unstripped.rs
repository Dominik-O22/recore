//! A program that keeps its symbol table, `fixtures/named.c`: its functions and data have the
//! names `nm` prints, and the functions found are the ones found without them.

use std::path::Path;

use recore::Image;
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
    assert_eq!(named, [(0x401000, "helper"), (0x401015, "visible"), (0x40101b, "_start"), (0x401048, "helper"), (0x401058, "second")]);

    let program = Program::new(image, analysis);
    assert_eq!(program.function_named("second").unwrap(), 0x401058);
    let error = program.function_named("helper").unwrap_err().to_string();
    assert!(error.starts_with("`helper` names 2 functions: 0x401000(helper) 0x401048(helper);"), "{error}");
}

/// A symbol inside a function, or at data, starts none.
#[test]
fn names_start_no_function() {
    let starts = |image: &Image| recore::analyze(image).functions.iter().map(|function| (function.addr, function.ranges.clone())).collect::<Vec<_>>();
    let mut image = load();
    let named = starts(&image);
    image.symbol_names.insert(0x401003, "inside".into());
    assert_eq!(starts(&image), named);
    image.symbol_names.clear();
    assert_eq!(starts(&image), named);
}
