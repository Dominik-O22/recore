//! A kernel module's functions take what the module's own BTF says of them. The fixture is
//! `module-btf.c`, whose BTF goes on from that of a kernel that is not there.

use std::path::{Path, PathBuf};
use std::process::Command;

use recore_decomp::btf;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data").join(name)
}

fn module() -> PathBuf {
    fixture("module-btf.o")
}

/// What `recore-decompile` prints for the first function of that name.
fn decompiled(function: &str) -> String {
    decompiled_in(&module(), function)
}

fn decompiled_in(module: &Path, function: &str) -> String {
    let analysis = recore::analyze(&recore::Image::load(module).unwrap());
    let addr = analysis.functions.iter().find(|found| found.name.as_deref() == Some(function)).unwrap().addr;
    let output = Command::new(env!("CARGO_BIN_EXE_recore-decompile")).arg("function").arg(module).arg(format!("{addr:#x}")).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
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

/// The module has a `device` and an `rwlock_t` of its own, and their names are ones the kernel has
/// too. The hashes of the functions say them. Two functions are called `state_show`, and both have
/// the hash of its type.
#[test]
fn a_struct_whose_name_the_kernel_has_is_named_by_a_hash() {
    let c_text = decompiled("widget_mode");
    assert!(c_text.contains("(device *param_1)"), "{c_text}");
    assert!(c_text.contains("param_1->own_mode"), "{c_text}");
    let c_text = decompiled("widget_locked");
    assert!(c_text.contains("(rwlock_t *param_1)"), "{c_text}");
    assert!(c_text.contains("param_1->own_count"), "{c_text}");
    let c_text = decompiled("state_show");
    assert!(c_text.contains("kobj_attribute *param_2,char *text)"), "{c_text}");
    assert!(c_text.contains("param_2->own_order"), "{c_text}");
}

/// The enum gives one value two names, and the typedef has a name that only the kernel holds.
#[test]
fn an_enum_and_a_nameless_typedef_print_without_a_warning_or_a_made_up_name() {
    let c_text = decompiled("widget_switch");
    assert!(c_text.contains("widget_state state,") && c_text.contains("WIDGET_ON"), "{c_text}");
    assert!(!c_text.contains("WARNING") && !c_text.contains("anon_"), "{c_text}");
}

/// The function itself reads one bit of the size, and the kernel's function it goes on to all 64.
#[test]
fn a_size_handed_on_to_the_kernel_stays_whole() {
    let c_text = decompiled("widget_free");
    assert!(c_text.contains("gen_pool_free_owner(widget,at,bytes_held,"), "{c_text}");
}

/// A byte or two is all there is of a type only where no function of the module reads more of one,
/// and a bit read does not say how many more there are.
#[test]
fn a_parameter_the_btf_gives_no_size_has_the_bytes_the_code_reads() {
    let c_text = decompiled("widget_request");
    assert!(c_text.contains("(widget *widget,uint1 param_2,uint2 param_3,uint4 param_4,undefined8 at)"), "{c_text}");
}

/// Were the flags a byte for the bit tested, the call would lose the others.
#[test]
fn a_flag_that_is_the_highest_bit_of_a_byte_does_not_make_a_byte_of_the_flags() {
    for module in ["module-btf.o", "module-btf-x86.o"] {
        let c_text = decompiled_in(&fixture(module), "widget_flags");
        assert!(c_text.contains("widget_flag(widget,0x12380);"), "{c_text}");
    }
}

#[test]
fn a_value_the_btf_says_is_returned_is() {
    let c_text = decompiled("widget_level");
    assert!(c_text.contains("return level;"), "{c_text}");
    // The module says no more of its `bool` than that it takes six bytes at most.
    let c_text = decompiled("gauge_ready");
    assert!(c_text.contains("undefined1 gauge_ready("), "{c_text}");
    let c_text = decompiled("gauge_poll");
    assert!(c_text.contains("(*gauge->poll)(gauge)") && !c_text.contains("[6]"), "{c_text}");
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
