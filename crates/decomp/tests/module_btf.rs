//! A kernel module's functions take what the module's own BTF says of them. The fixture is
//! `module-btf.c`, whose BTF goes on from that of a kernel that is not there.

use std::path::{Path, PathBuf};

use recore_decomp::Session;
use recore_decomp::btf;
use recore_decomp::types::{self, Importer};

fn module() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/module-btf.o")
}

fn decompiled(function: &str) -> String {
    let path = module();
    let image = recore::Image::load(&path).unwrap();
    let analysis = recore::analyze(&image);
    let addr = analysis.functions.iter().find(|found| found.name.as_deref() == Some(function)).unwrap().addr;
    let types = types::load(&path, &image).expect("the module has BTF");
    let mut session = Session::from_image(&image, &analysis).unwrap();
    Importer::new(&types, Default::default()).functions(&mut session, [addr]);
    session.decompile(addr).unwrap().c_text
}

#[test]
fn a_modules_function_takes_the_names_and_structs_its_btf_gives() {
    let c_text = decompiled("widget_set");
    // `pdev` is a name the kernel has too, so the module does not hold it. Its type and `int` are
    // the kernel's as well, and the kCFI hash of `widget_probe`, which takes and returns the same
    // types, names them.
    assert!(c_text.contains("(widget *widget,platform_device *param_2,"), "{c_text}");
    assert!(c_text.contains(" level)\n"), "{c_text}");
    assert!(c_text.contains("widget->brightness = level;"), "{c_text}");
}

/// The module has a `device` of its own, and its name is one the kernel has too. The hash of
/// `widget_mode` says it.
#[test]
fn a_struct_whose_name_the_kernel_has_is_named_by_a_hash() {
    let c_text = decompiled("widget_mode");
    assert!(c_text.contains("(device *param_1)"), "{c_text}");
    assert!(c_text.contains("param_1->own_mode"), "{c_text}");
}

#[test]
fn a_value_the_btf_says_is_returned_is() {
    let c_text = decompiled("widget_level");
    assert!(c_text.contains("return level;"), "{c_text}");
}

/// A file is not trusted: whatever one word of the section is, it is read or refused.
#[test]
fn a_damaged_section_is_read_or_refused() {
    use object::{Object, ObjectSection};
    let data = std::fs::read(module()).unwrap();
    let file = object::File::parse(&*data).unwrap();
    let section = file.section_by_name(".BTF").unwrap().data().unwrap();
    let functions = || [(0x1000, "widget_set".to_string())];
    assert_eq!(btf::read_module(section, 8, functions()).unwrap().functions.len(), 1);
    for at in (0..section.len() - 4).step_by(2) {
        for value in [0, 1, 0x7fff_ffff, u32::MAX] {
            let mut damaged = section.to_vec();
            damaged[at..at + 4].copy_from_slice(&value.to_le_bytes());
            let _ = btf::read_module(&damaged, 8, functions());
        }
    }
}
