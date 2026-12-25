//! Whether a function returns a value, where only the code that calls it shows that it does, and
//! which register it returns a double in.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use recore::image::Format;
use recore::program::Program;
use recore::report::CallTarget;
use recore_decomp::isolate::{Options, Status, Worker, returning_callers};
use recore_decomp::{Callers, Decompiled, Kind, Learned, Others, Section, Session, Shape, Target, vendored_spec_dir};

/// Whether the worker takes the function at 0x1010 of `code`, raw x86-64 code at 0x1000, for one
/// that returns a value. Execution starts at 0x1000.
fn returns_value(name: &str, code: &[u8]) -> bool {
    decompiled_by_worker(name, code).0
}

/// Whether the function at 0x1010 of `code`, raw x86-64 code at 0x1000 where execution starts,
/// returns a value as a worker decompiles it, and its C.
fn decompiled_by_worker(name: &str, code: &[u8]) -> (bool, String) {
    decompiled_with_data(name, code, b"")
}

/// The same with `data` at 0x2000.
fn decompiled_with_data(name: &str, code: &[u8], data: &[u8]) -> (bool, String) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("code.bin"), code).unwrap();
    let mut layout = format!("machine = \"x86-64\"\nentry = [0x1000]\n[[region]]\nfile = \"code.bin\"\noffset = 0\nlength = {}\naddress = 0x1000\nexecutable = true\n", code.len());
    if !data.is_empty() {
        std::fs::write(dir.join("data.bin"), data).unwrap();
        layout += &format!("[[region]]\nfile = \"data.bin\"\noffset = 0\nlength = {}\naddress = 0x2000\nwritable = true\n", data.len());
    }
    std::fs::write(dir.join("image.toml"), layout).unwrap();
    let command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_recore-decompile"));
        command.arg("worker");
        command
    };
    let mut worker = Worker::new(command, &dir.join("image.toml"), &Options::default());
    let program = Program::load(&dir.join("image.toml")).unwrap();
    worker.callers(0x1010, || returning_callers(&program, 0x1010));
    let (record, c_text) = worker.decompile(0x1010, Duration::from_secs(60));
    assert_eq!(record.status, Status::Ok, "{:?}", record.message);
    let c_text = c_text.unwrap_or_default();
    println!("{c_text}");
    (record.returns_value, c_text)
}

/// The code at 0x1000 calls the function at 0x1010, which ends by calling through a pointer and
/// so shows no value returned: `call [rdi]; ret`. `after` is the code after the call.
fn called(after: &[u8]) -> Vec<u8> {
    calling(after, &[0xff, 0x17, 0xc3])
}

/// The code at 0x1000 calls `callee`, at 0x1010, and runs on into `after`.
fn calling(after: &[u8], callee: &[u8]) -> Vec<u8> {
    let mut code = vec![0xe8, 0x0b, 0x00, 0x00, 0x00];
    code.extend(after);
    assert!(code.len() <= 0x10);
    code.resize(0x10, 0xcc);
    code.extend(callee);
    code
}

/// Whether one decompilation of the function at 0x1010 of `code`, raw x86-64 code at 0x1000,
/// returns a value, given the call at 0x1000 as its caller and the functions at `entries`.
fn one_decompilation_returns(code: &[u8], entries: &[u64]) -> bool {
    let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::X86_64Gcc, &[Section { addr: 0x1000, data: code, readonly: true, code: true }]).unwrap();
    for &entry in entries {
        session.add_function(entry, false).unwrap();
    }
    session.callers(0x1010, &Callers { calls: vec![0x1000], others: Others::None });
    let function = session.decompile(0x1010).unwrap();
    println!("{}", function.c_text);
    function.returns_value
}

#[test]
fn a_function_returns_what_a_caller_reads() {
    // add eax, 1; ret
    assert!(returns_value("caller-reads", &called(&[0x83, 0xc0, 0x01, 0xc3])));
}

#[test]
fn one_decompilation_returns_what_a_caller_reads() {
    // add eax, 1; ret: the caller reads the low four bytes.
    let code = called(&[0x83, 0xc0, 0x01, 0xc3]);
    let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::X86_64Gcc, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
    session.callers(0x1010, &Callers { calls: vec![0x1000], others: Others::None });
    let function = session.decompile(0x1010).unwrap();
    assert!(function.returns_value, "{}", function.c_text);
    assert_eq!(function.return_shape.size, 4, "{}", function.c_text);
}

#[test]
fn a_function_with_no_return_left_returns_what_a_caller_reads() {
    // The function at 0x1010 calls through a pointer and runs into bytes that do not decode, so
    // the engine finds no return in it: call [rdi]; then 0xff 0xff.
    let mut code = called(&[0x83, 0xc0, 0x01, 0xc3]);
    code.truncate(0x12);
    code.extend([0xff, 0xff]);
    let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::X86_64Gcc, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
    session.callers(0x1010, &Callers { calls: vec![0x1000], others: Others::None });
    let function = session.decompile(0x1010).unwrap();
    assert!(function.bad_data, "{}", function.c_text);
    assert!(function.returns_value, "{}", function.c_text);
}

#[test]
fn a_caller_that_sets_the_register_first_reads_nothing() {
    // xor eax, eax; ret
    assert!(!returns_value("caller-sets", &called(&[0x31, 0xc0, 0xc3])));
}

#[test]
fn a_function_does_not_vouch_for_itself() {
    // 0x1000 calls 0x1010 and returns. 0x1010 calls itself until edi is 0, storing what each
    // call left in eax: test edi, edi; je ret; dec edi; call 0x1010; mov [rsi], eax; ret.
    let mut code = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3];
    code.resize(0x10, 0xcc);
    code.extend([0x85, 0xff, 0x74, 0x09, 0xff, 0xcf, 0xe8, 0xf5, 0xff, 0xff, 0xff, 0x89, 0x06, 0xc3]);
    assert!(!returns_value("only-itself", &code));
}

#[test]
fn a_function_that_leaves_the_register_as_it_found_it_returns_nothing_whatever_a_caller_reads() {
    // The caller reads eax: add eax, 1; ret. Compilers that see the callee know it leaves eax
    // alone and keep using their own value.
    let after = [0x83, 0xc0, 0x01, 0xc3];
    // mov [rdi], rsi; ret: the callee never names rax.
    assert!(!one_decompilation_returns(&calling(&after, &[0x48, 0x89, 0x37, 0xc3]), &[]));
    // mov [rdi], rax; ret: it reads rax and never writes it.
    assert!(!one_decompilation_returns(&calling(&after, &[0x48, 0x89, 0x07, 0xc3]), &[]));
}

#[test]
fn a_caller_that_pushes_the_register_reads_nothing() {
    // push rax; call [rbx]; pop rcx; ret: the push keeps the stack aligned for the next call.
    assert!(!one_decompilation_returns(&called(&[0x50, 0xff, 0x13, 0x59, 0xc3]), &[]));
}

#[test]
fn a_caller_that_sets_every_bit_or_none_reads_nothing() {
    // or eax, -1; ret
    assert!(!one_decompilation_returns(&called(&[0x83, 0xc8, 0xff, 0xc3]), &[]));
    // and eax, 0; ret
    assert!(!one_decompilation_returns(&called(&[0x83, 0xe0, 0x00, 0xc3]), &[]));
}

#[test]
fn the_function_after_a_call_that_never_comes_back_is_no_caller_reading() {
    // The function at 0x1010 loops forever: jmp $. Right after the call to it at 0x1000 the
    // function at 0x1005 starts, which reads rax: mov rbx, rax; ret.
    let code = calling(&[0x48, 0x89, 0xc3, 0xc3], &[0xeb, 0xfe]);
    assert!(!one_decompilation_returns(&code, &[0x1005]));
    // The same with a nop to pad the function at 0x1006.
    let code = calling(&[0x90, 0x48, 0x89, 0xc3, 0xc3], &[0xeb, 0xfe]);
    assert!(!one_decompilation_returns(&code, &[0x1006]));
}

/// Raw code at 0x1000 with a function at 0x1100 that never returns, `b .` on arm64 and `jmp $`
/// on x86-64, and whether the function at 0x1000 returns a value. `declare` names the callee
/// and gives its prototype.
fn returns_before_a_call_that_never_comes_back(target: Target, function: &[u8], declare: Option<(&str, &str)>) -> bool {
    let mut code = function.to_vec();
    code.resize(0x100, 0);
    code.extend(match target {
        Target::Aarch64 => &[0x00, 0x00, 0x00, 0x14][..],
        _ => &[0xeb, 0xfe][..],
    });
    let mut session = Session::new(&vendored_spec_dir().unwrap(), target, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
    if let Some((name, prototype)) = declare {
        session.name_function(0x1100, name).unwrap();
        session.add_function(0x1100, true).unwrap();
        session.declare(prototype).unwrap();
    } else {
        session.add_function(0x1100, true).unwrap();
    }
    let function = session.decompile(0x1000).unwrap();
    println!("{}", function.c_text);
    function.returns_value
}

fn arm64(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn a_value_loaded_before_the_stack_canary_check_is_returned_on_arm64() {
    // The failing branch of the check calls a function that never returns and takes nothing,
    // which the engine cannot tell from one that takes x0: ldrsw x0, [x1]; ldr x8, [x2];
    // ldr x9, [x3]; cmp x8, x9; b.ne 0x1018; ret; bl 0x1100.
    let code = arm64(&[0xb980_0020, 0xf940_0048, 0xf940_0069, 0xeb09_011f, 0x5400_0041, 0xd65f_03c0, 0x9400_003a]);
    assert!(returns_before_a_call_that_never_comes_back(Target::Aarch64, &code, None));
}

#[test]
fn a_value_loaded_before_the_stack_canary_check_is_returned_on_x86_64() {
    // Only a float is returned in a register that also passes an argument: movsd xmm0, [rsi];
    // mov rcx, [rdx]; cmp rcx, [rdi]; jne 0x100d; ret; call 0x1100.
    let code = [0xf2, 0x0f, 0x10, 0x06, 0x48, 0x8b, 0x0a, 0x48, 0x3b, 0x0f, 0x75, 0x01, 0xc3, 0xe8, 0xee, 0x00, 0x00, 0x00];
    assert!(returns_before_a_call_that_never_comes_back(Target::X86_64Gcc, &code, None));
}

#[test]
fn a_value_passed_to_a_call_that_never_comes_back_is_not_returned() {
    // ldr w0, [x1]; cbnz w2, 0x100c; ret; bl 0x1100: what x0 holds at the return is the
    // argument of `exit` on the other path.
    let code = arm64(&[0xb940_0020, 0x3500_0042, 0xd65f_03c0, 0x9400_003d]);
    assert!(!returns_before_a_call_that_never_comes_back(Target::Aarch64, &code, Some(("exit", "extern void exit(int4 status);"))));
    // A variadic function counts as declared, though the engine still looks for the arguments
    // past `fmt`.
    assert!(!returns_before_a_call_that_never_comes_back(Target::Aarch64, &code, Some(("panic", "extern void panic(char *fmt, ...);"))));
}

/// The function at 0x1000 of `code`, alone.
fn alone(target: Target, code: &[u8]) -> Decompiled {
    let mut session = Session::new(&vendored_spec_dir().unwrap(), target, &[Section { addr: 0x1000, data: code, readonly: true, code: true }]).unwrap();
    session.decompile(0x1000).unwrap()
}

const DOUBLE: Shape = Shape { kind: Kind::Float, size: 8 };

/// `push rax; cvtss2sd xmm0, [rdi+4]; pop rax; ret`: `rax` is pushed to align the stack, and the
/// function comes back with it as it was.
#[test]
fn a_double_is_returned_and_not_the_register_that_was_pushed_to_align_the_stack() {
    let function = alone(Target::X86_64Gcc, &[0x50, 0xf3, 0x0f, 0x5a, 0x47, 0x04, 0x58, 0xc3]);
    assert!(!function.c_text.contains("in_RAX"), "{}", function.c_text);
    assert_eq!(function.return_shape, DOUBLE, "{}", function.c_text);
}

/// `push rax; mov rdi, rsp; call 0x1010; mov rax, [rsp]; pop rcx; ret` pushes `rax` to make room for
/// a value that the function it calls fills in.
#[test]
fn a_value_a_callee_writes_where_the_register_was_pushed_is_returned() {
    let mut code = vec![0x50, 0x48, 0x89, 0xe7, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x04, 0x24, 0x59, 0xc3, 0x90];
    // 0x1010: mov qword [rdi], 5; ret
    code.extend([0x48, 0xc7, 0x07, 0x05, 0x00, 0x00, 0x00, 0xc3]);
    let function = alone(Target::X86_64Gcc, &code);
    assert_eq!(function.return_shape.size, 8, "{}", function.c_text);
}

/// Nothing in these calculates with the value, so only the register says it is a double.
#[test]
fn a_double_that_is_loaded_or_a_constant_is_returned_as_one() {
    // movsd xmm0, [rip+1]; ret; and the constant after it.
    let mut constant = vec![0xf2, 0x0f, 0x10, 0x05, 0x01, 0x00, 0x00, 0x00, 0xc3];
    constant.extend(504f64.to_le_bytes());
    let function = alone(Target::X86_64Gcc, &constant);
    assert!(function.c_text.contains("return 504.0;"), "{}", function.c_text);
    // ldr d0, [x0, #8]; ret, which clears the upper half of q0.
    let function = alone(Target::Aarch64, &arm64(&[0xfd40_0400, 0xd65f_03c0]));
    assert_eq!(function.return_shape, DOUBLE, "{}", function.c_text);
    // vldr d0, [r0, #8]; bx lr, where d0 is s0 and s1.
    let function = alone(Target::Arm, &arm64(&[0xed90_0b02, 0xe12f_ff1e]));
    assert_eq!(function.return_shape, DOUBLE, "{}", function.c_text);
}

/// `mulsd xmm0, xmm0; movsd [rdi], xmm0; ret` also stores what it returns, which its caller
/// shows with `addsd xmm0, xmm0`. One that sets `xmm0` first with `xorps xmm0, xmm0` does not.
#[test]
fn a_double_the_function_also_stores_is_returned_where_a_caller_reads_it() {
    let stores = [0xf2, 0x0f, 0x59, 0xc0, 0xf2, 0x0f, 0x11, 0x07, 0xc3];
    assert!(one_decompilation_returns(&calling(&[0xf2, 0x0f, 0x58, 0xc0, 0xc3], &stores), &[0x1000]));
    assert!(!one_decompilation_returns(&calling(&[0x0f, 0x57, 0xc0, 0xc3], &stores), &[0x1000]));
}

/// Code built with `-fzero-call-used-regs` clears `x1`, and `x0` where it returns nothing.
#[test]
fn a_register_cleared_before_the_return_is_no_half_of_a_result() {
    // str w1, [x0]; mov x0, #0; mov x1, #0; ret
    let function = alone(Target::Aarch64, &arm64(&[0xb900_0001, 0xd280_0000, 0xd280_0001, 0xd65f_03c0]));
    assert!(!function.returns_value, "{}", function.c_text);
    // stp x29, x30, [sp, #-16]!; mov x0, #0; mov x1, #0; ldp x29, x30, [sp], #16; ret, which has
    // nothing else to do than to return them
    let function = alone(Target::Aarch64, &arm64(&[0xa9bf_7bfd, 0xd280_0000, 0xd280_0001, 0xa8c1_7bfd, 0xd65f_03c0]));
    assert_eq!(function.return_shape.size, 16, "{}", function.c_text);
    // ldr x0, [x0]; mov x1, #0; ret
    let function = alone(Target::Aarch64, &arm64(&[0xf940_0000, 0xd280_0001, 0xd65f_03c0]));
    assert_eq!(function.return_shape.size, 8, "{}", function.c_text);
    // str w2, [x0]; mov x1, #0; mov w0, #0; ret, as gcc has it where it checks the stack canary in x1
    let function = alone(Target::Aarch64, &arm64(&[0xb900_0002, 0xd280_0001, 0x5280_0000, 0xd65f_03c0]));
    assert!(function.c_text.contains("return 0;"), "{}", function.c_text);
    // Clears x1 on one path, and passes on the result of the function at 0x1020 on the other:
    // stp x29, x30, [sp, #-16]!; cbz w0, 0x1010; bl 0x1020; b 0x1018; ldr x0, [x1]; mov x1, #0;
    // ldp x29, x30, [sp], #16; ret; and ldr x0, [x0]; ret
    let code = [0xa9bf_7bfd, 0x3400_0060, 0x9400_0006, 0x1400_0003, 0xf940_0020, 0xd280_0001, 0xa8c1_7bfd, 0xd65f_03c0, 0xf940_0000, 0xd65f_03c0];
    let function = alone(Target::Aarch64, &arm64(&code));
    assert_eq!(function.return_shape.size, 8, "{}", function.c_text);
}

/// `mov [rdi], esi; xor eax, eax; xor edx, edx; ret` returns zero to a caller that goes on with
/// `add ebx, eax`, and nothing to one that goes on with `xor eax, eax`.
#[test]
fn a_function_that_clears_both_result_registers_returns_zero_where_a_caller_reads_it() {
    let clears = [0x89, 0x37, 0x31, 0xc0, 0x31, 0xd2, 0xc3];
    assert!(one_decompilation_returns(&calling(&[0x01, 0xc3, 0xc3], &clears), &[0x1000]));
    assert!(!one_decompilation_returns(&calling(&[0x31, 0xc0, 0xc3], &clears), &[0x1000]));
}

/// A write to `eax` clears the upper half of `rax`, so `mov eax, 1; ret` returns four bytes, and
/// `mov rax, rdi; ret` eight. So does `mov eax, 0x1000; ret`, where that is an address of the
/// program, be it one of its uninitialized variables or the end of them.
#[test]
fn a_function_that_sets_the_lower_half_of_the_result_register_returns_that() {
    let function = alone(Target::X86_64Gcc, &[0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3]);
    assert_eq!(function.return_shape.size, 4, "{}", function.c_text);
    let copy: &[u8] = &[0x48, 0x89, 0xf8, 0xc3];
    let address: &[u8] = &[0xb8, 0x00, 0x10, 0x00, 0x00, 0xc3];
    for code in [copy, address] {
        let function = alone(Target::X86_64Gcc, code);
        assert_eq!(function.return_shape.size, 8, "{}", function.c_text);
    }
    for address in [0x2000u32, 0x3000] {
        let code = [&[0xb8][..], &address.to_le_bytes(), &[0xc3]].concat();
        let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::X86_64Gcc, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
        session.zero_filled(0x2000, 0x3000);
        let function = session.decompile(0x1000).unwrap();
        assert_eq!(function.return_shape.size, 8, "{}", function.c_text);
    }
}

/// The function at 0x1010 clears `edx` and `xmm0` after its call, as code built with
/// `-fzero-call-used-regs` does. It leaves `eax`, so it returns what the call did and not 0.0:
/// `lea rax, [rsp+8]; push rax; call [rdi]; xor edx, edx; pxor xmm0, xmm0; pop rbx; ret`.
#[test]
fn the_register_left_when_the_others_are_cleared_holds_the_result() {
    let kept = [0x48, 0x8d, 0x44, 0x24, 0x08, 0x50, 0xff, 0x17, 0x31, 0xd2, 0x66, 0x0f, 0xef, 0xc0, 0x5b, 0xc3];
    let (returns, c_text) = decompiled_by_worker("clears-float", &calling(&[0x31, 0xc0, 0xc3], &kept));
    assert!(returns && !c_text.contains("return 0.0"), "{c_text}");
}

/// `cmp qword [rax], 0; je 0x101a; mov rax, [rax]; nop; ret` returns its argument or what that
/// points to in Go, which passes the first argument in `rax`. No C function does.
#[test]
fn a_go_function_may_return_its_first_argument() {
    let code = calling(&[0xc3], &[0x48, 0x83, 0x38, 0x00, 0x74, 0x04, 0x48, 0x8b, 0x00, 0xc3, 0xc3]);
    let (returns, c_text) = decompiled_with_data("go", &code, b"\xff Go buildinf:\x08\x02");
    assert!(returns, "{c_text}");
    let (returns, c_text) = decompiled_with_data("not-go", &code, b" \xff Go buildinf:\x08\x02");
    assert!(!returns, "{c_text}");
}

/// The function at 0x1010 jumps to `xor ecx, ecx; cmp [rdi], 0; sete cl; mov eax, ecx; ret` at
/// 0x1020. The value comes back in `eax`, whatever register it was copied from.
#[test]
fn a_function_that_jumps_to_one_that_copies_its_result_returns_the_call() {
    // call 0x1010; call 0x1020; ret
    let mut code = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xe8, 0x16, 0x00, 0x00, 0x00, 0xc3];
    code.resize(0x10, 0xcc);
    code.extend([0xeb, 0x0e]);
    code.resize(0x20, 0xcc);
    code.extend([0x31, 0xc9, 0x83, 0x3f, 0x00, 0x0f, 0x94, 0xc1, 0x89, 0xc8, 0xc3]);
    let (_, c_text) = decompiled_by_worker("jumps-to-copy", &code);
    assert!(c_text.contains("bVar1 = (bool)func_0x00001020(param_1);\n  return bVar1;"), "{c_text}");
}

#[test]
fn a_function_that_jumps_to_another_on_one_path_alone_returns_nothing() {
    // cmp dword [rdi], 0; je ret; jmp 0x1020; ret. The function at 0x1020 returns a value: mov eax,
    // [rdi]; ret. On the other path rax is what the caller left there.
    let mut code = calling(&[0xc3], &[0x83, 0x3f, 0x00, 0x74, 0x02, 0xeb, 0x09, 0xc3]);
    code.resize(0x20, 0xcc);
    code.extend([0x8b, 0x07, 0xc3]);
    let (returns, c_text) = decompiled_by_worker("jumps-on-one-path", &code);
    assert!(!returns, "{c_text}");
}

/// Whether the function at 0x1010, `inc dword [rdi]; jmp 0x1020`, returns a value where the one at
/// 0x1020 has the given prototype: before its callers are given, and once the one at 0x1000 is,
/// which goes on with `after`.
fn passing_on(declaration: &str, after: &[u8], others: Others) -> (bool, bool) {
    ending_in(Target::X86_64Gcc, declaration, &[0xff, 0x07, 0xeb, 0x0c], 0x1012, &calling(after, &[]), others)
}

/// The same of the function `code` at 0x1010, which jumps to 0x1020 at `jump` and is called at
/// 0x1000 by `caller`.
fn ending_in(target: Target, declaration: &str, code: &[u8], jump: u64, caller: &[u8], others: Others) -> (bool, bool) {
    assert!(caller.len() <= 0x10 && code.len() <= 0x10);
    let mut image = caller.to_vec();
    image.resize(0x10, 0xcc);
    image.extend(code);
    image.resize(0x20, 0xcc);
    image.extend(if matches!(target, Target::Aarch64) { arm64(&[0xb940_0000, 0xd65f_03c0]) } else { vec![0x8b, 0x07, 0xc3] });
    let mut session = Session::new(&vendored_spec_dir().unwrap(), target, &[Section { addr: 0x1000, data: &image, readonly: true, code: true }]).unwrap();
    let name = declaration.split(['(', '*', ' ']).rfind(|word| ["callee", "printf", "asprintf"].contains(word)).unwrap();
    session.name_function(0x1020, name).unwrap();
    session.add_function(0x1020, false).unwrap();
    session.declare(declaration).unwrap();
    session.override_tail_call(0x1010, jump).unwrap();
    session.learn(Learned::first(0x1020), false).unwrap();
    session.see(&[Learned::first(0x1020)]);
    assert!(session.returns_like(0x1010, CallTarget::Function(0x1020)));
    let alone = session.decompile(0x1010).unwrap();
    println!("{}", alone.c_text);
    session.callers(0x1010, &Callers { calls: vec![0x1000], others });
    session.returns_like(0x1010, CallTarget::Function(0x1020));
    let function = session.decompile(0x1010).unwrap();
    println!("{}", function.c_text);
    (alone.returns_value, function.returns_value)
}

const INT: &str = "extern int4 callee(int4 *at);";
const PRINTS: &str = "extern int4 printf(char *format, ...);";
/// `add eax, 1; ret`
const READS: [u8; 4] = [0x83, 0xc0, 0x01, 0xc3];
/// `xor eax, eax; ret`
const CLEARS: [u8; 3] = [0x31, 0xc0, 0xc3];

#[test]
fn a_function_that_passes_on_an_int_returns_nothing_where_no_caller_reads_it() {
    assert_eq!(passing_on(INT, &READS, Others::None), (true, true));
    assert_eq!(passing_on(INT, &CLEARS, Others::None), (true, false));
    // jmp over an int3 to the read, and a branch that skips it: test ecx, ecx; je.
    assert_eq!(passing_on(INT, &[&[0xeb, 0x01, 0xcc][..], &READS].concat(), Others::None), (true, true));
    assert_eq!(passing_on(INT, &[&[0x85, 0xc9, 0x74, 0x04][..], &READS, &CLEARS].concat(), Others::None), (true, true));
    // Neither side of a branch reads it.
    assert_eq!(passing_on(INT, &[&[0x85, 0xc9, 0x74, 0x03][..], &CLEARS, &CLEARS].concat(), Others::None), (true, false));
    // A pointer is what a function is called for.
    assert_eq!(passing_on("extern char *callee(int4 *at);", &CLEARS, Others::None), (true, true));
}

#[test]
fn a_function_that_passes_on_an_int_returns_it_where_a_caller_may_read_it() {
    // cmp rcx, [rdx]; jne past the end; add rsp, 24; ret: the caller checks its stack canary and may
    // return the result.
    let checks = [0x48, 0x3b, 0x0a, 0x75, 0x05, 0x48, 0x83, 0xc4, 0x18, 0xc3];
    assert_eq!(passing_on(INT, &checks, Others::None), (true, true));
    // There are callers that were not given.
    assert_eq!(passing_on(INT, &CLEARS, Others::Unseen), (true, true));
}

#[test]
fn a_function_the_caller_calls_next_may_leave_the_result_or_take_it() {
    // call 0x100e; add eax, 1; ret, and at 0x100e a ret: GCC keeps a value in a register that a
    // function of the same file leaves alone.
    let keeps = [&[0xe8, 0x04, 0, 0, 0][..], &READS, &[0xc3]].concat();
    assert_eq!(passing_on(INT, &keeps, Others::None), (true, true));
    // The same with the xor in place of the add.
    assert_eq!(passing_on(INT, &[&[0xe8, 0x03, 0, 0, 0][..], &CLEARS, &[0xc3]].concat(), Others::None), (true, false));
    // call 0x1020, which writes eax.
    assert_eq!(passing_on(INT, &[&[0xe8, 0x16, 0, 0, 0][..], &READS].concat(), Others::None), (true, false));
    // At 0x100d mov [rdi], eax; ret: GCC passes arguments of such functions in eax on 32-bit x86.
    assert_eq!(passing_on(INT, &[&[0xe8, 0x03, 0, 0, 0][..], &CLEARS, &[0x89, 0x07, 0xc3]].concat(), Others::None), (true, true));
    // xchg ecx, eax; xor eax, eax; ret: the result goes on in ecx.
    assert_eq!(passing_on(INT, &[&[0x91][..], &CLEARS].concat(), Others::None), (true, true));
    // At 0x100d push rax; pop rax; ret: a function may save the register and restore it.
    assert_eq!(passing_on(INT, &[&[0xe8, 0x03, 0, 0, 0][..], &CLEARS, &[0x50, 0x58, 0xc3]].concat(), Others::None), (true, true));
    // At 0x100d jmp [rdi]: a switch, or a function that jumps on, but no import.
    assert_eq!(passing_on(INT, &[&[0xe8, 0x03, 0, 0, 0][..], &CLEARS, &[0xff, 0x27]].concat(), Others::None), (true, true));
    // syscall, which takes its number in eax.
    assert_eq!(passing_on(INT, &[&[0x0f, 0x05][..], &CLEARS].concat(), Others::None), (true, true));
}

#[test]
fn a_caller_that_overwrites_a_part_of_the_result_may_return_the_rest() {
    // xor al, al; ret, as `result & ~0xff` compiles to.
    assert_eq!(passing_on(INT, &[0x30, 0xc0, 0xc3], Others::None), (true, true));
    assert_eq!(passing_on(INT, &[&[0x30, 0xc0][..], &CLEARS].concat(), Others::None), (true, false));
}

#[test]
fn a_function_that_passes_on_the_count_printf_gives_returns_nothing_unless_a_caller_may_read_it() {
    assert_eq!(passing_on(PRINTS, &CLEARS, Others::Unseen), (true, false));
    assert_eq!(passing_on(PRINTS, &READS, Others::Unseen), (true, true));
    // add rsp, 24; ret
    assert_eq!(passing_on(PRINTS, &[0x48, 0x83, 0xc4, 0x18, 0xc3], Others::None), (true, true));
}

#[test]
fn only_a_function_that_prints_gives_a_count_no_one_returns() {
    // Some call to it was not given, and may read the count.
    assert_eq!(passing_on(PRINTS, &CLEARS, Others::Seen), (true, true));
    // asprintf says whether it worked.
    assert_eq!(passing_on("extern int4 asprintf(char **out, char *format, ...);", &CLEARS, Others::Unseen), (true, true));
}

#[test]
fn a_function_that_returns_a_constant_on_one_path_returns_the_int_on_the_other() {
    // dec esi; je over the jump; jmp 0x1020; xor eax, eax; ret
    let code = [0xff, 0xce, 0x74, 0x02, 0xeb, 0x0a, 0x31, 0xc0, 0xc3];
    assert_eq!(ending_in(Target::X86_64Gcc, INT, &code, 0x1014, &calling(&CLEARS, &[]), Others::None), (true, true));
}

/// `cmp dword [rdi], 0; je ret; jmp 0x1020; ret`
const ON_ONE_PATH: [u8; 8] = [0x83, 0x3f, 0x00, 0x74, 0x02, 0xeb, 0x09, 0xc3];

#[test]
fn a_function_returns_what_a_caller_reads_though_one_path_returns_nothing() {
    // C lets a function return nothing on a path whose result its caller leaves alone.
    let passes_on = |after: &[u8]| ending_in(Target::X86_64Gcc, INT, &ON_ONE_PATH, 0x1015, &calling(after, &[]), Others::Unseen);
    assert_eq!(passes_on(&CLEARS), (true, false));
    assert_eq!(passes_on(&READS), (true, true));
    // test ecx, ecx; je past the read.
    assert_eq!(passes_on(&[&[0x85, 0xc9, 0x74, 0x04][..], &READS, &[0xc3]].concat()), (true, true));
    // add rsp, 24; ret: the caller may return it.
    assert_eq!(passes_on(&[0x48, 0x83, 0xc4, 0x18, 0xc3]), (true, true));
    // Some call to it was not given, as one of its own is not.
    assert_eq!(ending_in(Target::X86_64Gcc, INT, &ON_ONE_PATH, 0x1015, &calling(&CLEARS, &[]), Others::Seen), (true, true));
}

#[test]
fn on_arm64_a_result_may_be_the_argument_of_the_next_call() {
    // ldr w1, [x0]; b 0x1020
    let code = arm64(&[0xb940_0001, 0x1400_0003]);
    let passes_on = |caller: &[u32]| ending_in(Target::Aarch64, INT, &code, 0x1014, &arm64(caller), Others::None);
    // bl 0x1010; mov w0, #0; ret
    assert_eq!(passes_on(&[0x9400_0004, 0x5280_0000, 0xd65f_03c0]), (true, false));
    // bl 0x1010; bl 0x1020; ret
    assert_eq!(passes_on(&[0x9400_0004, 0x9400_0007, 0xd65f_03c0]), (true, true));
    // bl 0x1010; svc #0; mov w0, #0; ret
    assert_eq!(passes_on(&[0x9400_0004, 0xd400_0001, 0x5280_0000, 0xd65f_03c0]), (true, true));
}

#[test]
fn on_arm64_the_register_as_entered_is_the_first_argument_which_a_function_may_return() {
    // cbz w1, 0x1018; b 0x1020; ret
    let code = arm64(&[0x3400_0041, 0x1400_0003, 0xd65f_03c0]);
    let passes_on = |caller: &[u32]| ending_in(Target::Aarch64, INT, &code, 0x1014, &arm64(caller), Others::None);
    // bl 0x1010; ret, and with a mov w0, #0 between them.
    assert_eq!(passes_on(&[0x9400_0004, 0xd65f_03c0]), (true, true));
    assert_eq!(passes_on(&[0x9400_0004, 0x5280_0000, 0xd65f_03c0]), (true, false));
}

/// What [`returning_callers`] finds of the function at 0x1010 of `code`, raw x86-64 code at 0x1000
/// where execution starts.
fn found_callers(name: &str, code: &[u8]) -> Callers {
    found_callers_in(name, code, |_| ())
}

/// The same of a program that `change` changed.
fn found_callers_in(name: &str, code: &[u8], change: impl FnOnce(&mut Program)) -> Callers {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("code.bin"), code).unwrap();
    std::fs::write(dir.join("image.toml"), format!("machine = \"x86-64\"\nentry = [0x1000]\n[[region]]\nfile = \"code.bin\"\noffset = 0\nlength = {}\naddress = 0x1000\nexecutable = true\n", code.len())).unwrap();
    let mut program = Program::load(&dir.join("image.toml")).unwrap();
    // An image that records the pointers in its data, none of them to this function.
    program.image.relative_targets = vec![(0x3000, 0x1000)];
    change(&mut program);
    returning_callers(&Program::new(program.image, program.analysis), 0x1010)
}

#[test]
fn the_callers_of_a_function_are_all_found_or_said_not_to_be() {
    // call 0x1010; ret, and at 0x1010 a ret.
    let one = calling(&[0xc3], &[0xc3]);
    assert_eq!(found_callers("one-caller", &one), Callers { calls: vec![0x1000], others: Others::None });
    // call 0x1020; ret. The function at 0x1020 jumps to 0x1010, so its caller gets the result.
    let mut tail = vec![0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3];
    tail.resize(0x10, 0xcc);
    tail.push(0xc3);
    tail.resize(0x20, 0xcc);
    tail.extend([0xeb, 0xee]);
    assert_eq!(found_callers("tail-caller", &tail), Callers { calls: vec![0x1000], others: Others::None });
    // One that calls itself: test edi, edi; je ret; dec edi; call 0x1010; ret.
    let itself = calling(&[0xc3], &[0x85, 0xff, 0x74, 0x07, 0xff, 0xcf, 0xe8, 0xf5, 0xff, 0xff, 0xff, 0xc3]);
    assert_eq!(found_callers("calls-itself", &itself), Callers { calls: vec![0x1000], others: Others::Seen });
    // jmp 0x1020, where 33 calls to 0x1010 follow each other.
    let mut many = vec![0xeb, 0x1e];
    many.resize(0x10, 0xcc);
    many.push(0xc3);
    many.resize(0x20, 0xcc);
    for call in 0..33i32 {
        many.push(0xe8);
        many.extend((0x1010 - (0x1020 + 5 * call + 5)).to_le_bytes());
    }
    many.push(0xc3);
    assert_eq!(found_callers("many-callers", &many).others, Others::Seen);
    // A call that is said never to come back may, where a breakpoint follows it.
    let stops = found_callers_in("stops-after", &one, |program| program.analysis.calls[0].noreturn = true);
    assert_eq!(stops, Callers { calls: vec![], others: Others::Seen });
}

#[test]
fn a_function_that_other_code_can_reach_has_callers_not_seen() {
    // call 0x1010; ret, and at 0x1010 a ret.
    let code = calling(&[0xc3], &[0xc3]);
    let others = |name: &str, change: fn(&mut Program)| found_callers_in(name, &code, change).others;
    assert_eq!(others("exported", |program| program.image.exports.push(0x1010)), Others::Unseen);
    assert_eq!(others("address-in-data", |program| program.image.relative_targets.push((0x3008, 0x1010))), Others::Unseen);
    // An executable linked for one address records no pointers but the resolvers of its ifuncs.
    assert_eq!(others("linked-in-place", |program| program.image.format = Format::Elf), Others::Unseen);
    assert_eq!(others("kernel", |program| program.image.kernel_image = true), Others::Unseen);
}

#[test]
fn a_library_may_call_its_own_function_as_an_import() {
    // call 0x1010; ret, and at 0x1010 a ret.
    let code = calling(&[0xc3], &[0xc3]);
    let called = |name: &str, own: u64| {
        found_callers_in(name, &code, |program| {
            program.image.exports.push(0x1010);
            program.image.own_slots = vec![(own, 0x4000)];
            program.analysis.calls[0].target = CallTarget::Import(0x4000);
        })
    };
    assert_eq!(called("own-slot", 0x1010), Callers { calls: vec![0x1000], others: Others::Unseen });
    assert_eq!(called("other-slot", 0x1000), Callers { calls: vec![], others: Others::Unseen });
}
