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
fn what_an_atomic_operation_loads_is_not_compared_as_the_same_text_twice() {
    let c = decompiled("exchange_what_was_read");
    assert!(says(&c, "iVar1 = *param_1;") && says(&c, "if (iVar1 == *param_1) {"), "{c:#?}");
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
    // Where nothing takes the address back, the register is one like any other.
    assert!(says(&decompiled("stores_through_x18"), "*in_x18 = "));
}

#[test]
fn a_check_of_the_stack_canary_is_one_line_and_so_is_its_load() {
    let c = decompiled("with_canary");
    let body = ["undefined4 auStack_28 [4];", "uint8 uStack_18;", "uStack_18 = stack_canary();", "fill(auStack_28);", "stack_canary_check(uStack_18);", "return auStack_28[0];", "}"];
    assert_eq!(c[2..], body);
    for function in ["returns_nothing", "returns_nothing_either"] {
        let c = decompiled(function);
        assert!(c[0] == format!("void {function}(void)") && says(&c, "stack_canary_check(uStack_18);") && !says(&c, "__stack_chk_fail"), "{c:#?}");
    }
    // The register of the slot is no argument of the next call.
    assert!(says(&decompiled("calls_after_check"), "fill(auStack_28[0],0);"));
}

#[test]
fn what_the_failure_of_a_canary_could_read_stays() {
    assert!(says(&decompiled("writes_last"), "auStack_28[0] = 0;"));
}

#[test]
fn a_check_of_a_canary_says_what_it_compares() {
    let c = decompiled("other_slot");
    assert!(says(&c, "uStack_18 = stack_canary();") && says(&c, "stack_canary_check(uStack_20);"), "{c:#?}");
    let c = decompiled("writes_past_buffer");
    assert!(says(&c, "uStack_18 = uStack_18 & 0xffffffffffffff00;") && says(&c, "stack_canary_check(uStack_18);"), "{c:#?}");
    assert!(says(&decompiled("passes_canary"), "fill(&uStack_18);"));
}

#[test]
fn a_buffer_below_the_canary_ends_there() {
    let c = decompiled("indexes_buffer");
    assert!(says(&c, "uint8 auStack_28 [2];") && says(&c, "auStack_28[param_2] = param_1;") && says(&c, "stack_canary_check(uStack_18);"), "{c:#?}");
}

#[test]
fn what_a_check_leaves_is_there_for_what_reads_it() {
    for (function, reads) in [("reads_slot_after", "*param_1 = iStack_18;"), ("reads_flags_after", "return 1;"), ("hands_on", "return (int8)_table;")] {
        let c = decompiled(function);
        assert!(says(&c, reads) && says(&c, "__stack_chk_fail();"), "{c:#?}");
    }
}

#[test]
fn a_check_against_something_else_or_with_another_way_in_keeps_its_text() {
    for function in ["other_source", "shared_branch"] {
        let c = decompiled(function);
        assert!(says(&c, "if (") && says(&c, "__stack_chk_fail();") && says(&c, "sp_el0"), "{function}: {c:#?}");
    }
    assert!(says(&decompiled("shared_branch"), "param_2 == 5"));
}

#[test]
fn the_trap_of_a_warning_goes_on_and_that_of_a_bug_does_not() {
    let c = decompiled("warns");
    let warned = c.iter().position(|line| line == "WARN();").unwrap();
    assert!(says(&c[warned..], "0xffffffea") && says(&c, "*param_1"), "{c:#?}");
    let c = decompiled("stops");
    let after = c.iter().skip_while(|line| *line != "BUG();").skip(1).collect::<Vec<_>>();
    assert_eq!(after, ["}", "return;", "}"], "{c:#?}");
}

#[test]
fn what_the_handler_of_a_trap_could_read_stays() {
    let c = decompiled("warns_between_writes");
    assert!(says(&c, "users = 1;") && says(&c, "users = 2;"), "{c:#?}");
    assert!(says(&decompiled("stops"), "auStack_18[0] = 0;"));
}

#[test]
fn a_failed_check_of_a_calls_type_goes_on_to_the_call() {
    let c = decompiled("calls_checked");
    let failed = c.iter().position(|line| line == "cfi_failure();").unwrap();
    assert!(c[failed - 1].contains("0x3df8f7b9") && c[failed + 1] == "}" && c[failed + 2].starts_with("(*"), "{c:#?}");
}

#[test]
fn a_trap_that_clang_adds_reads_as_its_builtin() {
    let body = ["if (param_1 == 0) {", "__builtin_trap();", "}", "if (param_2 == 0) {", "__builtin_ubsantrap(0x12);", "}", "return;", "}"];
    assert_eq!(decompiled("traps_of_clang")[2..], body);
}

#[test]
fn a_trap_that_may_be_something_else_keeps_its_text() {
    let c = decompiled("traps");
    assert!(says(&c, "SoftwareBreakpoint(0x800,") && !says(&c, "BUG()") && !says(&c, "WARN()"), "{c:#?}");
    assert!(says(&decompiled("checks_no_call"), "SoftwareBreakpoint(0x8228,"));
}

#[test]
fn a_hypercall_takes_its_arguments_and_gives_its_results() {
    let c = decompiled("hypercall");
    let body = ["iVar1 = CallHyperVisor(0,0x1b,0);", "uVar2 = smccc_result(1);", "if (iVar1 == 0) {", "return uVar2;", "}", "return 0xffffffffffffffea;", "}"];
    assert_eq!(c[4..], body);
    let c = decompiled("hypercall_after_scratch");
    assert!(says(&c, "CallHyperVisor(0,0x1b,&param_1->field_0x8->field_0x10);"), "{c:#?}");
}

#[test]
fn a_hypercall_may_read_and_write_a_buffer() {
    let c = decompiled("hypercall_with_buffer");
    assert!(says(&c, "auStack_8[0] = 5;") && says(&c, "return auStack_8[0];"), "{c:#?}");
}

#[test]
fn what_an_atomic_operation_loads_from_a_global_has_a_variable() {
    let c = decompiled("lock_global");
    assert!(says(&c, "iVar1 = users;") && says(&c, "if (iVar1 == 0) {") && says(&c, "wait_for_lock(iVar1,"), "{c:#?}");
}
