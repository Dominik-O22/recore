//! What the C says of the sequences an arm64 kernel inlines everywhere, and of code that only
//! looks like one. The functions are in `data/idioms-arm64.s`.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use recore::program::Program;
use recore_decomp::isolate::{Options, Worker};

/// The lines of the C of `function`, without the blank ones.
fn decompiled(function: &str) -> Vec<String> {
    let binary = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/idioms-arm64.o");
    let program = Program::load(&binary).unwrap();
    let addr = program.analysis.functions.iter().find(|found| found.name.as_deref() == Some(function)).unwrap().addr;
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_recore-decompile"));
        command.arg("worker");
        command
    };
    let (record, c_text) = Worker::new(command, &binary, &Options::default()).decompile(addr, Duration::from_secs(60));
    let c_text = c_text.unwrap_or_else(|| panic!("{:?}", record.message));
    println!("{c_text}");
    c_text.lines().map(str::trim).filter(|line| !line.is_empty()).map(String::from).collect()
}

fn says(c: &[String], text: &str) -> bool {
    c.iter().any(|line| line.contains(text))
}

#[test]
fn an_atomic_operation_is_one_statement_that_says_it_is_atomic() {
    assert_eq!(decompiled("atomic_add")[2..], ["*param_1 = *param_1 + 5; /* atomic with its load */", "return;", "}"]);
}

#[test]
fn an_atomic_exchange_keeps_its_comparison() {
    let c = decompiled("compare_exchange");
    assert!(says(&c, "== param_2) {") && says(&c, "*param_1 = param_3; /* atomic with its load */"), "{c:#?}");
}

#[test]
fn a_global_that_an_atomic_operation_loads_is_read_again() {
    // Another processor may have changed it since the first read, which is what it compares.
    let c = decompiled("add_unless_zero");
    assert_eq!(c.iter().filter(|line| line.starts_with("if (")).count(), 2, "{c:#?}");
}

#[test]
fn a_loop_whose_tries_count_or_a_store_tried_once_keeps_its_text() {
    for function in ["count_tries", "store_once"] {
        assert!(says(&decompiled(function), "ExclusiveMonitorsStatus()"), "{function}");
    }
}

#[test]
fn a_store_to_user_memory_stands_between_two_named_switches() {
    for function in ["store_to_user", "store_to_user_before_5_15"] {
        let c = decompiled(function);
        let body = c.iter().position(|line| line == "{").unwrap() + 1;
        assert_eq!(c[body..], ["uaccess_ttbr0_enable();", "*param_2 = param_1;", "uaccess_ttbr0_disable();", "return 0;", "}"], "{function}");
    }
}

#[test]
fn a_switch_of_one_page_table_keeps_its_text() {
    let c = decompiled("switch_mm");
    assert!(says(&c, "ttbr0_el1 =") && says(&c, "daif ="), "{c:#?}");
}

#[test]
fn a_switch_of_the_page_tables_that_is_not_the_kernels_own_says_what_it_does() {
    for (function, text) in [
        ("store_to_other_task", "param_3"),
        ("store_with_interrupts", "ttbr0_el1 ="),
        ("store_unless_told", "if (param_3 == 0) {"),
        ("store_to_other_field", "+ 2000)"),
        ("store_with_other_kernel_table", "ttbr1_el1 = param_3 &"),
    ] {
        let c = decompiled(function);
        assert!(says(&c, text) && says(&c, "ttbr0_el1 =") && !says(&c, "uaccess_ttbr0_enable"), "{function}: {c:#?}");
    }
    let c = decompiled("store_and_open_other_table");
    assert!(says(&c, "uaccess_ttbr0_enable();") && says(&c, "+ 0x1000;") && !says(&c, "uaccess_ttbr0_disable"), "{c:#?}");
    let c = decompiled("store_unless_other_bit");
    assert!(says(&c, "cpu_hwcaps >> 3 & 1) == 0) {") && says(&c, "uaccess_ttbr0_enable();"), "{c:#?}");
}

#[test]
fn a_shadow_call_stack_leaves_nothing_but_the_program() {
    assert_eq!(decompiled("with_shadow_call_stack")[2..], ["fill();", "return;", "}"]);
}

#[test]
fn a_stack_protector_leaves_nothing_but_the_program() {
    let c = decompiled("with_canary");
    // The buffer ends where the canary was, after four words, and the call takes nothing else.
    assert_eq!(c[2..], ["undefined4 auStack_28 [4];", "fill(auStack_28);", "return auStack_28[0];", "}"]);
}

#[test]
fn what_a_stack_protector_leaves_in_registers_is_no_argument_and_no_result() {
    let c = decompiled("with_gcc_canary");
    assert_eq!(c[2..], ["undefined4 auStack_28 [4];", "fill(auStack_28);", "return auStack_28[0];", "}"]);
    for function in ["returns_nothing", "returns_nothing_either"] {
        assert_eq!(decompiled(function)[0], format!("void {function}(void)"));
    }
}

#[test]
fn a_zero_that_clears_the_canary_is_kept_where_the_function_returns_it() {
    let c = decompiled("returns_the_zero");
    assert!(says(&c, "return param_1 != 0;") && !says(&c, "sp_el0"), "{c:#?}");
}

#[test]
fn a_value_below_the_canary_does_not_take_its_slot_for_an_element() {
    let c = decompiled("value_below_canary");
    assert!(says(&c, "fill(&") && !says(&c, "[2]") && !says(&c, "__stack_chk_fail"), "{c:#?}");
}

#[test]
fn an_array_below_the_canary_ends_there_and_keeps_its_name() {
    let c = decompiled("indexes_buffer");
    assert!(says(&c, "undefined8 auStack_28 [2];") && says(&c, "auStack_28[1] = 0;") && !says(&c, "__stack_chk_fail"), "{c:#?}");
}

#[test]
fn a_check_of_something_else_or_not_before_every_return_keeps_its_text() {
    for function in ["other_slot", "other_source", "one_return_unchecked", "shared_branch"] {
        let c = decompiled(function);
        assert!(says(&c, "if (") && says(&c, "__stack_chk_fail();") && says(&c, "sp_el0"), "{function}: {c:#?}");
    }
    assert!(says(&decompiled("shared_branch"), "param_2 == 5"));
}

#[test]
fn an_overflow_into_the_canary_or_a_read_of_it_is_there_with_the_check() {
    for (function, access) in [("writes_past_buffer", "uStack_18 = uStack_18 & 0xffffffffffffff00;"), ("reads_past_buffer", "*param_1 = ")] {
        let c = decompiled(function);
        assert!(says(&c, access) && !says(&c, "*param_1 = 0;") && says(&c, "__stack_chk_fail();"), "{function}: {c:#?}");
    }
}

#[test]
fn a_canary_that_a_pointer_can_reach_keeps_its_check_and_one_that_ends_a_loop_its_name() {
    for function in ["keeps_address", "writes_past_either"] {
        let c = decompiled(function);
        assert!(says(&c, "if (") && says(&c, "__stack_chk_fail();"), "{function}: {c:#?}");
    }
    let c = decompiled("passes_canary");
    assert!(says(&c, "fill(&iStack_18);") && says(&c, "iStack_18 = *") && says(&c, "__stack_chk_fail();"), "{c:#?}");
    let c = decompiled("ends_at_canary");
    assert!(says(&c, "&uStack_18") && says(&c, "undefined8 uStack_18;") && !says(&c, "__stack_chk_fail"), "{c:#?}");
}
