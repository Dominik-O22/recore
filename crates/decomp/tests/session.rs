//! Sessions over hand-assembled code, so the tests need no corpus binary.

use recore_decomp::facts::SwitchCall;
use recore_decomp::{Facts, Kind, Learned, Section, Session, Target, vendored_spec_dir};

fn session(code: &[u8]) -> Session {
    Session::new(&vendored_spec_dir().unwrap(), Target::X86_64Gcc, &[Section { addr: 0x1000, data: code, readonly: true, code: true }]).unwrap()
}

#[test]
fn recovers_register_parameters() {
    // lea eax, [rdi+rsi]; ret
    let function = session(&[0x8d, 0x04, 0x37, 0xc3]).decompile(0x1000).unwrap();
    assert_eq!(function.param_count(), 2);
    assert!(function.returns_value);
    assert!(function.c_text.contains("param_1 + param_2"), "{}", function.c_text);
}

#[test]
fn lists_the_globals_a_function_uses_and_not_one_whose_address_it_takes() {
    // mov rax, [0x2000]; mov eax, [rax]; lea rdx, [0x2020]; mov [0x2010], rdx; ret
    let code = [0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0x8b, 0x00, 0x48, 0x8d, 0x15, 0x10, 0x10, 0x00, 0x00, 0x48, 0x89, 0x15, 0xf9, 0x0f, 0x00, 0x00, 0xc3];
    let sections = [Section { addr: 0x1000, data: &code, readonly: true, code: true }, Section { addr: 0x2000, data: &[0; 0x40], readonly: false, code: false }];
    let function = Session::new(&vendored_spec_dir().unwrap(), Target::X86_64Gcc, &sections).unwrap().decompile(0x1000).unwrap();
    let globals: Vec<(u64, Kind, u32)> = function.globals.iter().map(|&(addr, shape)| (addr, shape.kind, shape.size)).collect();
    // The one it reads through is a pointer, and the one it stores an address in is 8 bytes.
    assert_eq!(globals.iter().map(|&(addr, _, size)| (addr, size)).collect::<Vec<_>>(), [(0x2000, 8), (0x2010, 8)], "{}", function.c_text);
    assert_eq!(globals[0].1, Kind::Pointer, "{}", function.c_text);
}

#[test]
fn noreturn_callee_ends_flow() {
    // 0x1000: call 0x1008; then bytes that are not code. 0x1008: ret.
    let code = [0xe8, 0x03, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xc3];
    assert!(session(&code).decompile(0x1000).unwrap().bad_data);

    let mut informed = session(&code);
    informed.add_function(0x1008, true).unwrap();
    assert!(!informed.decompile(0x1000).unwrap().bad_data);
}

#[test]
fn a_prototype_by_the_engines_name_reaches_a_function_it_has_not_looked_at() {
    // 0x1000: mov eax, edi; ret
    let mut session = session(&[0x89, 0xf8, 0xc3]);
    session.add_function(0x1000, false).unwrap();
    session.declare("extern int4 func_0x00001000(int4 count);").unwrap();
    let function = session.decompile(0x1000).unwrap();
    assert!(function.c_text.contains("int4 func_0x00001000(int4 count)"), "{}", function.c_text);
}

#[test]
fn of_two_functions_with_one_name_a_prototype_goes_to_the_first_by_address() {
    // 0x1000 and 0x1010: mov eax, edi; ret
    let mut code = vec![0x89, 0xf8, 0xc3];
    code.resize(0x10, 0x90);
    code.extend([0x89, 0xf8, 0xc3]);
    let mut session = session(&code);
    session.name_function(0x1000, "init").unwrap();
    session.name_function(0x1010, "init").unwrap();
    // The second is looked at first.
    session.decompile(0x1010).unwrap();
    session.declare("extern int4 init(int4 count);").unwrap();
    let first = session.decompile(0x1000).unwrap();
    assert!(first.c_text.contains("int4 init(int4 count)"), "{}", first.c_text);
}

#[test]
fn flow_stops_at_another_function() {
    // 0x1000: call 0x1010, then fall through into 0x1005: mov eax, 7; ret. 0x1010: ret.
    let mut code = vec![0xe8, 0x0b, 0x00, 0x00, 0x00, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3];
    code.resize(0x10, 0x90);
    code.push(0xc3);
    assert!(!session(&code).decompile(0x1000).unwrap().bad_data);

    let mut informed = session(&code);
    informed.add_function(0x1005, false).unwrap();
    assert!(informed.decompile(0x1000).unwrap().bad_data);
    assert!(!informed.decompile(0x1005).unwrap().bad_data);
}

#[test]
fn flow_passes_an_entry_inside_the_functions_own_range() {
    // 0x1000: mov eax, 1. 0x1005: add eax, 2; ret. Both addresses are declared functions, and
    // the first one's extent covers the second, as when two functions share an exit.
    let code = [0xb8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x02, 0xc3];
    let declared = Facts { functions: vec![(0x1000, false), (0x1005, false)], ..Facts::default() };
    let mut hidden = session(&code);
    hidden.add_functions(&declared).unwrap();
    assert!(hidden.decompile(0x1000).unwrap().bad_data);

    let mut allowed = session(&code);
    allowed.add_functions(&Facts { own_entries: vec![(0x1000, 0x1005)], ..declared }).unwrap();
    let function = allowed.decompile(0x1000).unwrap();
    assert!(!function.bad_data);
    assert!(function.c_text.contains("return 3"), "{}", function.c_text);
}

#[test]
fn every_builtin_prototype_parses() {
    use recore_decomp::prototypes::{self, Platform};
    for (target, platform) in [(Target::X86Windows, Platform::Windows), (Target::X86_64Windows, Platform::Windows), (Target::X86_64Gcc, Platform::Linux), (Target::X86Gcc, Platform::Linux)] {
        let mut session = Session::new(&vendored_spec_dir().unwrap(), target, &[Section { addr: 0x1000, data: &[0xc3], readonly: true, code: true }]).unwrap();
        for (index, name) in prototypes::known().enumerate() {
            session.add_import(0x2000 + 8 * index as u64, name, false).unwrap();
        }
        // The archives are left out here: a failure in the tables written by hand is an error.
        prototypes::declare(&mut session, target, platform, prototypes::known()).unwrap();
    }
}

#[test]
fn stdcall_callee_cleanup_gives_stack_parameters() {
    // 32-bit: mov eax, [esp+4]; add eax, [esp+8]; ret 8
    let code = [0x8b, 0x44, 0x24, 0x04, 0x03, 0x44, 0x24, 0x08, 0xc2, 0x08, 0x00];
    let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::X86Windows, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
    let function = session.decompile(0x1000).unwrap();
    let storage: Vec<&str> = function.params.iter().map(|p| p.storage.as_str()).collect();
    assert_eq!(storage, ["stack:0x4", "stack:0x8"]);
    assert!(function.c_text.contains("param_1 + param_2"), "{}", function.c_text);
}

/// A callee that reads one of its two arguments still pops both, with `RET 8`, and the caller's
/// stack is where the callee left it.
#[test]
fn a_callee_takes_every_argument_it_pops() {
    use recore::image::{Format, Machine};
    #[rustfmt::skip]
    let code = [
        // 0x1000: sub esp, 8; mov dword [esp+4], 0x2a; push 0; push 7; call 0x1020;
        // mov eax, [esp+4]; add esp, 8; ret
        0x83, 0xec, 0x08, 0xc7, 0x44, 0x24, 0x04, 0x2a, 0x00, 0x00, 0x00, 0x6a, 0x00, 0x6a, 0x07,
        0xe8, 0x0c, 0x00, 0x00, 0x00, 0x8b, 0x44, 0x24, 0x04, 0x83, 0xc4, 0x08, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc,
        // 0x1020: mov eax, [esp+4]; ret 8
        0x8b, 0x44, 0x24, 0x04, 0xc2, 0x08, 0x00,
    ];
    let section = recore::image::Section { name: ".text".into(), addr: 0x1000, data: code.to_vec(), file_offset: None, executable: true, writable: false };
    let image = recore::Image::bare("test".into(), Format::Pe, Machine::X86, 0x1000, vec![section]);
    let analysis = recore::analyze(&image);
    let mut session = Session::from_image(&image, &analysis).unwrap();
    session.add_functions(&Facts::derive(&image, &analysis)).unwrap();

    let callee = session.decompile(0x1020).unwrap();
    let storage: Vec<&str> = callee.params.iter().map(|p| p.storage.as_str()).collect();
    assert_eq!(storage, ["stack:0x4", "stack:0x8"], "{}", callee.c_text);
    // The local the caller set before the call, not the argument it pushed.
    let caller = session.decompile(0x1000).unwrap();
    assert!(caller.c_text.contains("return 0x2a;"), "{}", caller.c_text);
}

/// A fastcall callee that only stores the register it is passed still takes it, and its caller
/// passes it.
#[test]
fn a_fastcall_callee_takes_the_registers_it_stores() {
    use recore::image::{Format, Machine};
    #[rustfmt::skip]
    let code = [
        0xb9, 0x2a, 0x00, 0x00, 0x00,              // 0x1000  mov ecx, 0x2a
        0xe8, 0x16, 0x00, 0x00, 0x00,              // 0x1005  call 0x1020
        0xba, 0x07, 0x00, 0x00, 0x00,              // 0x100a  mov edx, 7
        0xe8, 0x17, 0x00, 0x00, 0x00,              // 0x100f  call 0x102b
        0xc3,                                      // 0x1014  ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0x89, 0x0d, 0x00, 0x20, 0x00, 0x00,        // 0x1020  mov [0x2000], ecx
        0xc3,                                      // 0x1026  ret
        0xcc, 0xcc, 0xcc, 0xcc,
        0x89, 0x15, 0x04, 0x20, 0x00, 0x00,        // 0x102b  mov [0x2004], edx
        0xc3,                                      // 0x1031  ret
    ];
    let text = recore::image::Section { name: ".text".into(), addr: 0x1000, data: code.to_vec(), file_offset: None, executable: true, writable: false };
    let data = recore::image::Section { name: ".data".into(), addr: 0x2000, data: vec![0; 8], file_offset: None, executable: false, writable: true };
    let image = recore::Image::bare("test".into(), Format::Pe, Machine::X86, 0x1000, vec![text, data]);
    let analysis = recore::analyze(&image);
    let mut session = Session::from_image(&image, &analysis).unwrap();
    session.add_functions(&Facts::derive(&image, &analysis)).unwrap();
    session.keep_prototypes(true);

    for (callee, register) in [(0x1020, "ECX"), (0x102b, "EDX")] {
        let function = session.learn(Learned::first(callee), false).unwrap();
        let storage: Vec<&str> = function.params.iter().map(|p| p.storage.as_str()).collect();
        assert_eq!(storage.last(), Some(&register), "{}", function.c_text);
    }
    session.see(&[Learned::first(0x1020), Learned::first(0x102b)]);
    let caller = session.decompile(0x1000).unwrap();
    assert!(caller.c_text.contains("(0x2a);") && caller.c_text.contains(",7);"), "{}", caller.c_text);
}

/// A function that hands the register it is passed on to its callee takes it where it may know that
/// callee, and not only because it was learned.
#[test]
fn a_function_takes_the_register_it_hands_on_once_its_callee_is_known() {
    use recore::image::{Format, Machine};
    #[rustfmt::skip]
    let code = [
        0xe8, 0x1b, 0x00, 0x00, 0x00,  // 0x1000  call 0x1020
        0xc3,                          // 0x1005  ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0x8d, 0x41, 0x01,              // 0x1020  lea eax, [ecx+1]
        0xc3,                          // 0x1023  ret
    ];
    let section = recore::image::Section { name: ".text".into(), addr: 0x1000, data: code.to_vec(), file_offset: None, executable: true, writable: false };
    let image = recore::Image::bare("test".into(), Format::Pe, Machine::X86, 0x1000, vec![section]);
    let analysis = recore::analyze(&image);
    let mut session = Session::from_image(&image, &analysis).unwrap();
    session.add_functions(&Facts::derive(&image, &analysis)).unwrap();
    session.keep_prototypes(true);

    let before = session.decompile(0x1000).unwrap();
    assert!(before.params.is_empty(), "{}", before.c_text);
    session.learn(Learned::first(0x1020), false).unwrap();
    assert_eq!(session.decompile(0x1000).unwrap().c_text, before.c_text);
    session.see(&[Learned::first(0x1020)]);
    let function = session.decompile(0x1000).unwrap();
    let storage: Vec<&str> = function.params.iter().map(|p| p.storage.as_str()).collect();
    assert_eq!(storage, ["ECX"], "{}", function.c_text);
}

/// MSVC's `cos` loads its argument with a call and comes back from it into the routine that
/// `_CIcos` calls, which returns for both: it calls that routine and returns.
#[test]
fn a_function_that_comes_back_from_a_call_into_the_next_one_calls_it() {
    use recore::image::{Format, Machine};
    #[rustfmt::skip]
    let code = [
        0xe8, 0x0b, 0x00, 0x00, 0x00,  // 0x1000  call 0x1010
        0xe8, 0x0f, 0x00, 0x00, 0x00,  // 0x1005  call 0x1019
        0xc3,                          // 0x100a  ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0x8d, 0x54, 0x24, 0x04,        // 0x1010  lea edx, [esp+4]
        0xe8, 0x07, 0x00, 0x00, 0x00,  // 0x1014  call 0x1020
        0xd9, 0xff,                    // 0x1019  fcos
        0xc3,                          // 0x101b  ret
        0xcc, 0xcc, 0xcc, 0xcc,
        0xdd, 0x02,                    // 0x1020  fld qword [edx]
        0xc3,                          // 0x1022  ret
    ];
    let section = recore::image::Section { name: ".text".into(), addr: 0x1000, data: code.to_vec(), file_offset: None, executable: true, writable: false };
    let image = recore::Image::bare("test".into(), Format::Pe, Machine::X86, 0x1000, vec![section]);
    let analysis = recore::analyze(&image);
    let noreturn: Vec<u64> = analysis.functions.iter().filter(|function| function.noreturn).map(|function| function.addr).collect();
    assert_eq!(noreturn, [0u64; 0]);
    let mut session = Session::from_image(&image, &analysis).unwrap();
    session.add_functions(&Facts::derive(&image, &analysis)).unwrap();

    let cos = session.decompile(0x1010).unwrap();
    assert!(!cos.bad_data && cos.c_text.contains("func_0x00001019();\n  return;"), "{}", cos.c_text);
}

/// The engine's C parser accepts the exported prototypes of every archive, bar a few.
#[test]
fn archive_prototypes_parse() {
    use recore_decomp::prototypes::Platform;
    for (target, platform) in [(Target::X86Windows, Platform::Windows), (Target::X86_64Gcc, Platform::Linux), (Target::Aarch64, Platform::MacOs), (Target::Aarch64, Platform::LinuxKernel(None)), (Target::X86_64Gcc, Platform::LinuxKernel(None))] {
        let mut session = Session::new(&vendored_spec_dir().unwrap(), target, &[Section { addr: 0x1000, data: &[0xc3], readonly: true, code: true }]).unwrap();
        recore_decomp::prototypes::declare(&mut session, target, platform, std::iter::empty()).unwrap();
        let declarations: Vec<(&str, String)> = recore_decomp::prototypes::archive_declarations(target, platform).collect();
        let mut rejected = Vec::new();
        for (index, (name, declaration)) in declarations.iter().enumerate() {
            session.add_import(0x10_0000 + 4 * index as u64, name, false).unwrap();
            if let Err(error) = session.declare(declaration) {
                rejected.push(format!("{declaration}: {error}"));
            }
        }
        assert!(rejected.len() * 200 < declarations.len(), "{platform:?}: {} of {} rejected, such as {:?}", rejected.len(), declarations.len(), &rejected[..rejected.len().min(5)]);
    }
}

/// A kernel module's import takes the prototype of the kernel's export of that name, and a
/// program's import of the same name takes none: it calls a library, not the kernel.
#[test]
fn a_kernel_module_imports_take_the_kernels_prototypes() {
    use recore::image::{Format, Machine};
    // call [rip+0xffa] (the slot at 0x2000); ret
    let code = [0xff, 0x15, 0xfa, 0x0f, 0x00, 0x00, 0xc3];
    let decompile = |kernel_module: bool| {
        let text = recore::image::Section { name: ".text".into(), addr: 0x1000, data: code.to_vec(), file_offset: None, executable: true, writable: false };
        let got = recore::image::Section { name: ".got".into(), addr: 0x2000, data: vec![0; 8], file_offset: None, executable: false, writable: true };
        let mut image = recore::Image { kernel_module, ..recore::Image::bare("test".into(), Format::Elf, Machine::X86_64, 0x1000, vec![text, got]) };
        image.import_slots.insert(0x2000, "memdup_user".into());
        let analysis = recore::analyze(&image);
        Session::from_image(&image, &analysis).unwrap().decompile(0x1000).unwrap()
    };
    let module = decompile(true);
    let types: Vec<&str> = module.params.iter().map(|param| param.type_name.as_str()).collect();
    assert_eq!(types, ["void *", "size_t"], "{}", module.c_text);
    assert!(module.c_text.contains("memdup_user(param_1,param_2)"), "{}", module.c_text);
    let program = decompile(false);
    assert!(program.params.is_empty() && program.c_text.contains("memdup_user();"), "{}", program.c_text);
}

/// A module's import takes the prototype of the kernel its `vermagic` names: `can_put_echo_skb`
/// gained its fourth parameter after 5.10.
#[test]
fn a_kernel_module_imports_take_the_prototypes_of_its_own_kernel() {
    use recore::image::{Format, Machine};
    // call [rip+0xffa] (the slot at 0x2000); ret
    let code = [0xff, 0x15, 0xfa, 0x0f, 0x00, 0x00, 0xc3];
    let parameters = |modinfo: &str| {
        let section = |name: &str, addr, data| recore::image::Section { name: name.into(), addr, data, file_offset: None, executable: name == ".text", writable: false };
        let sections = vec![section(".text", 0x1000, code.to_vec()), section(".got", 0x2000, vec![0; 8]), section(".modinfo", 0x3000, modinfo.into())];
        let mut image = recore::Image { kernel_module: true, ..recore::Image::bare("test".into(), Format::Elf, Machine::X86_64, 0x1000, sections) };
        image.import_slots.insert(0x2000, "can_put_echo_skb".into());
        let analysis = recore::analyze(&image);
        Session::from_image(&image, &analysis).unwrap().decompile(0x1000).unwrap().params.len()
    };
    let modules = ["license=GPL\0vermagic=5.10.198-android13-4 SMP preempt\0", "vermagic=5.15.178 SMP\0", "vermagic=6.12.107+deb13-amd64 SMP\0", "license=GPL\0"];
    assert_eq!(modules.map(parameters), [3, 4, 4, 4]);
}

/// A Linux import takes its arguments from the C library archive: `long` is as wide as the
/// target makes it, and a function no table written by hand lists still gets its three.
#[test]
fn elf_imports_take_archive_prototypes() {
    use recore_decomp::prototypes::Platform;
    // mov edi, 3; call [rip+0xff5] (the slot at 0x2000); ret
    let code = [0xbf, 0x03, 0x00, 0x00, 0x00, 0xff, 0x15, 0xf5, 0x0f, 0x00, 0x00, 0xc3];
    let mut session = session(&code);
    session.add_import(0x2000, "lseek", false).unwrap();
    recore_decomp::prototypes::declare(&mut session, Target::X86_64Gcc, Platform::Linux, ["lseek"].into_iter()).unwrap();
    let function = session.decompile(0x1000).unwrap();
    let types: Vec<&str> = function.params.iter().map(|param| param.type_name.as_str()).collect();
    // The first register is taken by the constant, and kept as a parameter to hold its place.
    assert_eq!(types, ["undefined8", "long", "int4"], "{}", function.c_text);
    assert!(function.c_text.contains("lseek(/*__fd*/3,/*__offset*/param_2,/*__whence*/param_3)"), "{}", function.c_text);
    assert_eq!(session.type_layout("long").unwrap().lines().next(), Some("typedef long, 8 bytes, alignment 8"));
}

#[test]
fn lists_instructions_with_their_pcode() {
    // lea eax, [rdi+rsi]; ret; then a byte that starts no instruction in 64-bit mode.
    let listing = session(&[0x8d, 0x04, 0x37, 0xc3, 0x06]).listing(0x1000, 0x1005, true).unwrap();
    let lines: Vec<(u64, u64, &str)> = listing.iter().map(|i| (i.addr, i.len, i.text.as_str())).collect();
    assert_eq!(lines, [(0x1000, 3, "LEA EAX,[RDI + RSI*0x1]"), (0x1003, 1, "RET"), (0x1004, 1, "(bad)")]);
    assert_eq!(listing[1].pcode, ["RIP = LOAD ram, RSP", "RSP = INT_ADD RSP, 0x8", "RETURN RIP"]);
}

#[test]
fn data_flow_links_the_return_value_to_the_parameters() {
    use recore_decomp::flow::Kind;
    // lea eax, [rdi+rsi]; ret
    let mut session = session(&[0x8d, 0x04, 0x37, 0xc3]);
    session.keep_flow(true);
    let flow = session.decompile(0x1000).unwrap().flow.unwrap();
    let returned = flow.ops.iter().find(|op| op.code == "RETURN").unwrap().inputs[0];
    // The sum is copied into the return register.
    let copy = flow.definition(returned).unwrap();
    assert_eq!(copy.code, "COPY");
    let sum = flow.definition(copy.inputs[0]).unwrap();
    assert_eq!(sum.code, "INT_ADD");
    let parameters: Vec<usize> = sum.inputs.iter().map(|id| match &flow.values[id].kind {
        Kind::Param { index, .. } => *index,
        other => panic!("{other:?}"),
    }).collect();
    assert_eq!(parameters, [0, 1]);
}

#[test]
fn data_flow_keeps_its_numbers_past_a_value_inside_a_register() {
    use recore_decomp::flow::Kind;
    // mov rax, rdi; mov al, 1; add rax, rsi; ret
    let code = [0x48, 0x89, 0xf8, 0xb0, 0x01, 0x48, 0x01, 0xf0, 0xc3];
    let mut session = session(&code);
    session.keep_flow(true);
    let flow = session.decompile(0x1000).unwrap().flow.unwrap();
    // The bytes of rax that `mov al` leaves alone are a value at an offset into the register.
    assert!(flow.values.values().any(|value| value.kind == Kind::Temp("RAX+1".to_string())), "{flow:?}");
    assert!(flow.ops.iter().all(|op| (0x1000..0x1000 + code.len() as u64).contains(&op.addr)), "{:?}", flow.ops);
}

#[test]
fn a_function_that_jumps_to_another_returns_what_that_one_returns() {
    use recore::report::CallTarget;
    // 0x1000: jmp 0x1010. 0x1010: mov eax, 7; ret.
    let mut code = vec![0xe9, 0x0b, 0x00, 0x00, 0x00];
    code.resize(0x10, 0x90);
    code.extend([0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3]);
    let mut session = session(&code);
    session.add_functions(&Facts { functions: vec![(0x1000, false), (0x1010, false)], tail_calls: vec![(0x1000, 0x1000)], ..Facts::default() }).unwrap();
    // The engine sees a call and then a return, and does not hand the one's result to the other.
    assert!(!session.decompile(0x1000).unwrap().returns_value);
    // Nothing is known of the callee until it has been learned.
    session.see(&[Learned::first(0x1010)]);
    assert!(!session.returns_like(0x1000, CallTarget::Function(0x1010)));
    assert!(session.learn(Learned::first(0x1010), false).unwrap().returns_value);
    assert!(session.returns_like(0x1000, CallTarget::Function(0x1010)));
    let function = session.decompile(0x1000).unwrap();
    assert!(function.returns_value);
    assert!(function.c_text.contains("= func_0x00001010();"), "{}", function.c_text);
}

/// 8051 code at `addr`, which is `bank << 16 | address`.
fn session_8051(code: &[u8], addr: u64) -> Session {
    Session::new(&vendored_spec_dir().unwrap(), Target::I8051, &[Section { addr, data: code, readonly: true, code: true }]).unwrap()
}

#[test]
fn an_8051_jump_stays_in_the_bank_of_its_instruction() {
    // In bank 2: LCALL 0x9000; AJMP 0x8123; SJMP -2
    let listing = session_8051(&[0x12, 0x90, 0x00, 0x01, 0x23, 0x80, 0xfe], 0x02_8000).listing(0x02_8000, 0x02_8007, false).unwrap();
    let text: Vec<&str> = listing.iter().map(|instruction| instruction.text.as_str()).collect();
    assert_eq!(text, ["LCALL 0x29000", "AJMP 0x28023", "SJMP 0x28005"]);
}

#[test]
fn every_8051_opcode_is_as_long_as_recore_decodes_it() {
    for opcode in 0..=255u8 {
        let code = [opcode, 0x00, 0x00];
        let listed = &session_8051(&code, 0).listing(0, 1, false).unwrap()[0];
        let decoded = recore::i8051::decode(&code, 0).next().unwrap();
        let expected = if decoded.insn.is_some() { u64::from(decoded.len) } else { 1 };
        assert_eq!((listed.len, listed.text == "(bad)"), (expected, decoded.insn.is_none()), "opcode {opcode:#04x}: {}", listed.text);
    }
}

/// 8051 code in pieces, each at its `bank << 16 | address`.
fn banked_session(pieces: &[(u64, &[u8])]) -> Session {
    let sections: Vec<Section> = pieces.iter().map(|&(addr, data)| Section { addr, data, readonly: true, code: true }).collect();
    Session::new(&vendored_spec_dir().unwrap(), Target::I8051, &sections).unwrap()
}

#[test]
fn a_call_from_a_bank_reaches_shared_code_and_what_a_trampoline_stands_for() {
    // Shared by every bank: 0x0100: RET, and at 0x0200 a trampoline entry, which is never run:
    // MOV DPTR, #0x9000; LJMP 0x0300.
    let mut shared = vec![0x00; 0x100];
    shared.push(0x22);
    shared.resize(0x200, 0x00);
    shared.extend([0x90, 0x90, 0x00, 0x02, 0x03, 0x00]);
    // Bank 1, 0x8000: LCALL 0x0100; LCALL 0x0200; RET. Bank 2, 0x9000: RET.
    let mut session = banked_session(&[(0, &shared), (0x01_8000, &[0x12, 0x01, 0x00, 0x12, 0x02, 0x00, 0x22]), (0x02_9000, &[0x22])]);
    session.mirror(0x01_0000, 0x4000, 0);
    session.redirect(0x0200, 0x02_9000);
    session.name_function(0x0100, "shared").unwrap();
    session.name_function(0x02_9000, "far").unwrap();
    let function = session.decompile(0x01_8000).unwrap();
    assert!(function.c_text.contains("shared();\n  far();"), "{}", function.c_text);
}

#[test]
fn a_branch_stops_at_another_8051_function() {
    // 0x0000: MOV A, R7; JZ 0x0004; RET. 0x0004: MOV R7, #7; RET.
    let code = [0xef, 0x60, 0x01, 0x22, 0x7f, 0x07, 0x22];
    assert!(!banked_session(&[(0, &code)]).decompile(0).unwrap().bad_data);

    let mut informed = banked_session(&[(0, &code)]);
    informed.add_function(0x0004, false).unwrap();
    assert!(informed.decompile(0).unwrap().bad_data);
    assert!(!informed.decompile(0x0004).unwrap().bad_data);
}

#[test]
fn a_call_to_a_switch_routine_is_a_switch_over_its_table() {
    // MOV A, R7; LCALL 0x0100, then four bytes that are a table and no code. The cases, at
    // 0x0008 and 0x000B: MOV R7, #1; RET and MOV R7, #2; RET.
    let mut code = vec![0xef, 0x12, 0x01, 0x00, 0xa5, 0xa5, 0xa5, 0xa5, 0x7f, 0x01, 0x22, 0x7f, 0x02, 0x22];
    code.resize(0x100, 0x00);
    code.push(0x22);
    let mut session = banked_session(&[(0, &code)]);
    session.add_functions(&Facts { functions: vec![(0, false), (0x100, false)], switch_calls: vec![SwitchCall { call: 0x0001, selector: c"ACC", cases: None }], ..Facts::default() }).unwrap();
    session.override_jump_table(0, 0x0001, &[0x0008, 0x000b]).unwrap();
    let function = session.decompile(0).unwrap();
    assert!(!function.bad_data, "{}", function.c_text);
    let c: String = function.c_text.split_whitespace().collect::<Vec<_>>().join(" ");
    // The engine labels the cases of a table it is handed by where they are.
    assert!(c.contains("switch(param_1) { case 8: return 1; case 0xb: return 2; }"), "{}", function.c_text);
}

#[test]
fn a_call_returns_past_the_data_its_routine_reads() {
    // LCALL 0x0100; four bytes that are no code; MOV R7, #5; RET.
    let mut code = vec![0x12, 0x01, 0x00, 0xa5, 0xa5, 0xa5, 0xa5, 0x7f, 0x05, 0x22];
    code.resize(0x100, 0x00);
    code.push(0x22);
    let mut session = banked_session(&[(0, &code)]);
    session.add_functions(&Facts { functions: vec![(0, false)], names: vec![(0x100, "store".into())], data_after_calls: vec![(0, 4)], ..Facts::default() }).unwrap();
    let function = session.decompile(0).unwrap();
    assert!(!function.bad_data, "{}", function.c_text);
    assert!(function.c_text.contains("store();\n  return 5;"), "{}", function.c_text);
}

#[test]
fn memory_outside_the_code_is_named_in_its_own_address_space() {
    use recore::i8051::{IDATA, SFR, XDATA};
    // MOV DPTR, #0x1234; MOVX A, @DPTR; ADD A, 0x30; ADD A, 0xC1; MOV R7, A; RET
    let code = [0x90, 0x12, 0x34, 0xe0, 0x25, 0x30, 0x25, 0xc1, 0xff, 0x22];
    let mut session = banked_session(&[(0, &code)]);
    session.add_global(XDATA + 0x1234, "reading", None).unwrap();
    session.add_global(IDATA + 0x30, "offset", None).unwrap();
    session.add_global(SFR + 0xc1, "port", None).unwrap();
    let function = session.decompile(0).unwrap();
    // A register is read once, into a variable, since reading it may change it.
    assert!(function.c_text.contains("= port;") && function.c_text.contains("return reading + offset + "), "{}", function.c_text);
}

#[test]
fn an_8051_function_that_runs_into_the_next_one_calls_it() {
    // 0x0000: MOV R7, #1, and then the function at 0x0002: MOV A, R7; MOV R6, A; RET.
    let mut session = banked_session(&[(0, &[0x7f, 0x01, 0xef, 0xfe, 0x22])]);
    session.name_function(0x0002, "next").unwrap();
    let function = session.decompile(0).unwrap();
    assert!(!function.bad_data, "{}", function.c_text);
    assert!(function.c_text.contains("next(1);\n  return;"), "{}", function.c_text);
}

#[test]
fn an_8051_register_copied_by_its_address_keeps_its_value() {
    // MOV 0x05, 0x07 (R5 from R7, by their addresses); MOV A, R5; INC A; MOV R7, A; RET
    let function = banked_session(&[(0, &[0x85, 0x07, 0x05, 0xed, 0x04, 0xff, 0x22])]).decompile(0).unwrap();
    assert!(function.c_text.contains("return param_1 + '\\x01';"), "{}", function.c_text);
}

#[test]
fn an_8051_table_is_read_in_the_bank_of_the_code_that_reads_it() {
    // In bank 2: MOV DPTR, #0x9000; MOV A, R7; MOVC A, @A+DPTR; MOV R7, A; RET
    let function = session_8051(&[0x90, 0x90, 0x00, 0xef, 0x93, 0xff, 0x22], 0x02_8000).decompile(0x02_8000).unwrap();
    assert!(function.c_text.contains("+ 0x29000)"), "{}", function.c_text);
}

/// A session over `code` at 0x1000, which may call the import `name` through its slot at 0x2000
/// and read the global at 0x2004.
fn session_calling_import(name: &str, code: &[u8]) -> Session {
    use recore::image::{Format, Machine};
    let text = recore::image::Section { name: ".text".into(), addr: 0x1000, data: code.to_vec(), file_offset: None, executable: true, writable: false };
    let data = recore::image::Section { name: ".data".into(), addr: 0x2000, data: vec![0; 8], file_offset: None, executable: false, writable: true };
    let mut image = recore::Image::bare("test".into(), Format::Pe, Machine::X86, 0x1000, vec![text, data]);
    image.import_slots.insert(0x2000, name.into());
    let analysis = recore::analyze(&image);
    let mut session = Session::from_image(&image, &analysis).unwrap();
    session.add_functions(&Facts::derive(&image, &analysis)).unwrap();
    session
}

/// The C of the function at 0x1000 in `code`, which may call the import `name`.
fn decompile_calling_import(name: &str, code: &[u8]) -> String {
    session_calling_import(name, code).decompile(0x1000).unwrap().c_text
}

/// MSVC calls an import it calls more than once through a register it loads from the slot. Each
/// call pops the argument pushed for it, so the local read after them is the one the function
/// set and not an argument.
#[test]
fn a_stdcall_import_called_through_a_register_pops_its_arguments() {
    #[rustfmt::skip]
    let code = [
        0x83, 0xec, 0x08,                                // 0x1000  sub esp, 8
        0xc7, 0x44, 0x24, 0x04, 0x2a, 0x00, 0x00, 0x00,  // 0x1003  mov dword [esp+4], 0x2a
        0x8b, 0x35, 0x00, 0x20, 0x00, 0x00,              // 0x100b  mov esi, [0x2000]
        0x6a, 0x00,                                      // 0x1011  push 0
        0xff, 0xd6,                                      // 0x1013  call esi
        0x6a, 0x01,                                      // 0x1015  push 1
        0xff, 0xd6,                                      // 0x1017  call esi
        0x8b, 0x44, 0x24, 0x04,                          // 0x1019  mov eax, [esp+4]
        0x83, 0xc4, 0x08,                                // 0x101d  add esp, 8
        0xc3,                                            // 0x1020  ret
    ];
    let c = decompile_calling_import("LockWindowUpdate", &code);
    assert!(c.contains("LockWindowUpdate((void *)0x0);") && c.contains("LockWindowUpdate((void *)0x1);"), "{c}");
    assert!(c.contains("return 0x2a;"), "{c}");
}

/// Two arguments pushed for an import, which pops them, and a local read after the call.
#[rustfmt::skip]
const TWO_ARGUMENTS: [u8; 29] = [
    0x83, 0xec, 0x08,                                // 0x1000  sub esp, 8
    0xc7, 0x44, 0x24, 0x04, 0x2a, 0x00, 0x00, 0x00,  // 0x1003  mov dword [esp+4], 0x2a
    0x6a, 0x02,                                      // 0x100b  push 2
    0x6a, 0x01,                                      // 0x100d  push 1
    0xff, 0x15, 0x00, 0x20, 0x00, 0x00,              // 0x100f  call [0x2000]
    0x8b, 0x44, 0x24, 0x04,                          // 0x1015  mov eax, [esp+4]
    0x83, 0xc4, 0x08,                                // 0x1019  add esp, 8
    0xc3,                                            // 0x101c  ret
];

/// A stdcall export's decorated name ends in the bytes of arguments it pops, as `@8`.
#[test]
fn a_decorated_stdcall_import_pops_the_bytes_its_name_gives() {
    let c = decompile_calling_import("_AIL_set_sample_volume@8", &TWO_ARGUMENTS);
    assert!(c.contains("_AIL_set_sample_volume@8(1,2);"), "{c}");
    assert!(c.contains("return 0x2a;"), "{c}");
}

/// DirectX's entry points are undecorated, so they take a prototype of their own.
#[test]
fn a_directx_entry_point_pops_its_arguments() {
    let c = decompile_calling_import("DirectDrawEnumerateA", &TWO_ARGUMENTS);
    assert!(c.contains("DirectDrawEnumerateA((void *)0x1,(void *)0x2);"), "{c}");
    assert!(c.contains("return 0x2a;"), "{c}");
}

/// A runtime import that the tables declare with no convention is cdecl: the caller cleans up its
/// arguments. On 32-bit Windows the engine's default convention is stdcall's, which would have the
/// callee pop them as well.
#[test]
fn an_import_declared_without_a_convention_leaves_its_arguments_to_the_caller() {
    #[rustfmt::skip]
    let code = [
        0x83, 0xec, 0x08,                                // 0x1000  sub esp, 8
        0xc7, 0x44, 0x24, 0x04, 0x2a, 0x00, 0x00, 0x00,  // 0x1003  mov dword [esp+4], 0x2a
        0x6a, 0x04,                                      // 0x100b  push 4
        0xff, 0x15, 0x00, 0x20, 0x00, 0x00,              // 0x100d  call [0x2000]
        0x83, 0xc4, 0x04,                                // 0x1013  add esp, 4
        0x8b, 0x44, 0x24, 0x04,                          // 0x1016  mov eax, [esp+4]
        0x83, 0xc4, 0x08,                                // 0x101a  add esp, 8
        0xc3,                                            // 0x101d  ret
    ];
    let c = decompile_calling_import("_Znwj", &code);
    assert!(c.contains("return 0x2a;"), "{c}");
}

/// A function that masks its argument to a byte before it passes it on as a word takes a byte,
/// even where the callee's word is locked by its prototype. Its caller, which sets only the low
/// byte of the register it pushes, then passes that byte and nothing in other registers.
#[test]
fn a_byte_masked_into_a_locked_word_stays_a_byte() {
    #[rustfmt::skip]
    let code = [
        0xb2, 0x7f,                          // 0x1000  mov dl, 0x7f
        0x52,                                // 0x1002  push edx
        0xe8, 0x18, 0x00, 0x00, 0x00,        // 0x1003  call 0x1020
        0x83, 0xc4, 0x04,                    // 0x1008  add esp, 4
        0xc3,                                // 0x100b  ret
        0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc,
        0xcc, 0xcc, 0xcc, 0xcc,
        0x8b, 0x44, 0x24, 0x04,              // 0x1020  mov eax, [esp+4]
        0x8b, 0x0d, 0x04, 0x20, 0x00, 0x00,  // 0x1024  mov ecx, [0x2004]
        0x25, 0xff, 0x00, 0x00, 0x00,        // 0x102a  and eax, 0xff
        0x50,                                // 0x102f  push eax
        0x51,                                // 0x1030  push ecx
        0xff, 0x15, 0x00, 0x20, 0x00, 0x00,  // 0x1031  call [0x2000]
        0xc3,                                // 0x1037  ret
    ];
    let mut session = session_calling_import("_AIL_set_digital_master_volume@8", &code);
    session.keep_prototypes(true);

    let callee = session.learn(Learned::first(0x1020), true).unwrap();
    session.see(&[Learned::first(0x1020)]);
    let types: Vec<&str> = callee.params.iter().map(|param| param.type_name.as_str()).collect();
    assert!(types.len() == 1 && types[0].ends_with('1'), "{}", callee.c_text);
    // The import gets the byte itself, widened, and nothing masks it again.
    let call = callee.c_text.lines().find(|line| line.contains("_AIL_set_digital_master_volume@8(")).unwrap_or_else(|| panic!("{}", callee.c_text));
    assert!(call.contains("param_1") && !call.contains("0xff"), "{}", callee.c_text);
    let caller = session.decompile(0x1000).unwrap();
    assert!(caller.params.is_empty() && caller.c_text.contains("func_0x00001020(0x7f);"), "{}", caller.c_text);
}

#[test]
fn sessions_on_several_threads_parse_c_at_once() {
    // The engine's C parser keeps its state in globals. Declaring, adding a typed global and
    // describing a type on different sessions at once must each still parse their own text.
    let ready = std::sync::Barrier::new(6);
    std::thread::scope(|scope| {
        for thread in 0..6 {
            let ready = &ready;
            scope.spawn(move || {
                let sections = [Section { addr: 0x1000, data: &[0xc3], readonly: true, code: true }, Section { addr: 0x2000, data: &[0; 0x100], readonly: false, code: false }];
                let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::X86_64Gcc, &sections).unwrap();
                session.declare(&format!("struct s_{thread} {{ int4 a; int8 b_{thread}; }};")).unwrap();
                ready.wait();
                for round in 0..20000u64 {
                    // Each thread keeps to one entry point, so the three run against each other.
                    match thread % 3 {
                        0 => session.declare(&format!("struct t_{round} {{ int4 a; int8 b_{thread}; }};")).unwrap(),
                        1 => session.add_global(0x2000 + round % 0x20 * 8, &format!("g_{round}"), Some(&format!("s_{thread} *"))).unwrap(),
                        _ => {
                            let layout = session.type_layout(&format!("s_{thread} *")).unwrap();
                            assert!(layout.contains(&format!("s_{thread}")), "{layout}");
                        }
                    }
                }
            });
        }
    });
}

/// A typedef of a function type, as a kernel's `proc_handler` is, and a struct that points to
/// one, which the engine takes whole.
#[test]
fn a_struct_takes_a_pointer_to_a_typedef_of_a_function_type() {
    use recore_decomp::types::{Base, Field, Named, Prototype, Type, Types, Writer};
    let mut types = Types::new(8);
    let int = types.add(Type::Base { base: Base::Int, size: 4 });
    let function = types.add(Type::Function(Prototype { returns: int, params: vec![("a".into(), int)], variadic: false, convention: None }));
    let handler = types.named(Named::Typedef, "handler_t", 0).0;
    types.set_target(handler, function);
    let pointer = types.add(Type::Pointer(handler));
    let holder = types.named(Named::Struct, "holder", 8).0;
    types.set_fields(holder, vec![Field { name: "handle".into(), offset: 0, kind: pointer, bits: None }]);
    let mut writer = Writer::new(&types);
    writer.named(holder);
    let mut session = session(&[0xc3]);
    assert_eq!(session.add_types(&writer.take().unwrap()).unwrap(), Vec::<String>::new());
    assert!(session.type_layout("holder").unwrap().contains("handle"), "{}", session.type_layout("holder").unwrap());
}

/// The engine splits a store of two array elements at the struct their address is in. One that
/// is only named, as a kCFI hash's prototype names it, has no fields to split at, and dividing
/// by its size, 0, killed the process.
#[test]
fn a_store_into_a_struct_of_no_size_is_split_where_it_points() {
    #[rustfmt::skip]
    let words: [u32; 7] = [
        0xb40000c0, 0xf9400000, // cbz x0, exit; ldr x0, [x0]
        0x53027c21, 0xb9000001, // lsr w1, w1, #2; str w1, [x0]
        0xd2c00048, 0xf9000808, // mov x8, #0x200000000; str x8, [x0, #16]
        0xd65f03c0, // exit: ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::Aarch64, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
    session.name_function(0x1000, "f").unwrap();
    let rejected = session.add_types(r#"<typegrp><type name="device" id="0x1234" metatype="struct" size="0" incomplete="true"/></typegrp>"#).unwrap();
    assert!(rejected.is_empty(), "{rejected:?}");
    session.declare("extern device *f(device *owner, uint4 count);").unwrap();
    let c_text = session.decompile(0x1000).unwrap().c_text;
    assert!(c_text.contains("+ 0x10))[0] = 0;") && c_text.contains("+ 0x10))[1] = 2;"), "{c_text}");
}

/// The C of the arm64 function `words`, at 0x1000, once `declarations` are in. It has the types
/// `struct item { int8 a, b; }`, `struct table { item head; item rows[4]; }`, `fetch_t`, a
/// function type, `struct ops { fetch_t *fetch, *store; }`, `struct flags { uint1 low:3, high:5; }`,
/// `struct packet { packet *next; int8 length; flags bits; }`, `union slot { item whole; ops other; }`
/// and `struct frame { slot *base, *top, spare; }`; `struct cell { int8 a, b; }`,
/// `struct both { int8 a, b; }`, `union value { int8 number; item *at; }`,
/// `struct tail { uint1 rest[]; }` and `struct tailed { int8 a, b; tail tail; }`. The table also
/// has the types `cell[4]` and `tailed[2]`, and `struct holder { both one; both more[4]; }`, which
/// the session is not given.
fn stepping(words: &[u32], functions: &[(u64, &str)], declarations: &[&str]) -> String {
    use recore_decomp::types::{Base, Field, Named, Prototype, Type, Types, Writer};
    let mut types = Types::new(8);
    let number = types.add(Type::Base { base: Base::Int, size: 8 });
    let byte = types.add(Type::Base { base: Base::Uint, size: 1 });
    let field = |name: &str, offset, kind| Field { name: name.into(), offset, kind, bits: None };
    let item = types.named(Named::Struct, "item", 16).0;
    types.set_fields(item, vec![field("a", 0, number), field("b", 8, number)]);
    let rows = types.add(Type::Array { element: item, count: 4 });
    let table = types.named(Named::Struct, "table", 80).0;
    types.set_fields(table, vec![field("head", 0, item), field("rows", 16, rows)]);
    let function = types.add(Type::Function(Prototype { returns: number, params: vec![("a".into(), number)], variadic: false, convention: None }));
    let fetch = types.named(Named::Typedef, "fetch_t", 0).0;
    types.set_target(fetch, function);
    let fetch = types.add(Type::Pointer(fetch));
    let ops = types.named(Named::Struct, "ops", 16).0;
    types.set_fields(ops, vec![field("fetch", 0, fetch), field("store", 8, fetch)]);
    let bits = |name: &str, low, width| Field { name: name.into(), offset: 0, kind: byte, bits: Some((low, width)) };
    let flags = types.named(Named::Struct, "flags", 1).0;
    types.set_fields(flags, vec![bits("low", 0, 3), bits("high", 3, 5)]);
    let packet = types.named(Named::Struct, "packet", 24).0;
    let next = types.add(Type::Pointer(packet));
    types.set_fields(packet, vec![field("next", 0, next), field("length", 8, number), field("bits", 16, flags)]);
    let slot = types.named(Named::Union, "slot", 16).0;
    types.set_fields(slot, vec![field("whole", 0, item), field("other", 0, ops)]);
    let base = types.add(Type::Pointer(slot));
    let frame = types.named(Named::Struct, "frame", 32).0;
    types.set_fields(frame, vec![field("base", 0, base), field("top", 8, base), field("spare", 16, slot)]);
    let cell = types.named(Named::Struct, "cell", 16).0;
    types.set_fields(cell, vec![field("a", 0, number), field("b", 8, number)]);
    types.add(Type::Array { element: cell, count: 4 });
    let both = types.named(Named::Struct, "both", 16).0;
    types.set_fields(both, vec![field("a", 0, number), field("b", 8, number)]);
    let more = types.add(Type::Array { element: both, count: 4 });
    let holder = types.named(Named::Struct, "holder", 80).0;
    types.set_fields(holder, vec![field("one", 0, both), field("more", 16, more)]);
    let value = types.named(Named::Union, "value", 8).0;
    let at = types.add(Type::Pointer(item));
    types.set_fields(value, vec![field("number", 0, number), field("at", 0, at)]);
    let tail = types.named(Named::Struct, "tail", 0).0;
    let rest = types.add(Type::Array { element: byte, count: 0 });
    types.set_fields(tail, vec![field("rest", 0, rest)]);
    let tailed = types.named(Named::Struct, "tailed", 16).0;
    types.set_fields(tailed, vec![field("a", 0, number), field("b", 8, number), field("tail", 16, tail)]);
    types.add(Type::Array { element: tailed, count: 2 });
    let mut writer = Writer::new(&types);
    for id in [table, ops, packet, frame, cell, both, value, tailed] {
        writer.named(id);
    }
    let mut code = vec![0u8; 0x300];
    for (at, word) in words.iter().enumerate() {
        code[at * 4..][..4].copy_from_slice(&word.to_le_bytes());
    }
    for (addr, _) in functions {
        code[(addr - 0x1000) as usize..][..4].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    }
    let mut session = Session::new(&vendored_spec_dir().unwrap(), Target::Aarch64, &[Section { addr: 0x1000, data: &code, readonly: true, code: true }]).unwrap();
    session.name_function(0x1000, "f").unwrap();
    for (addr, name) in functions {
        session.name_function(*addr, name).unwrap();
    }
    assert_eq!(session.add_types(&writer.take().unwrap()).unwrap(), Vec::<String>::new());
    for declaration in declarations {
        session.declare(declaration).unwrap();
    }
    session.decompile(0x1000).unwrap().c_text
}

/// A pointer to a struct is often to the first member of a larger one, and `p[6].a` would name a
/// member that is not there.
#[test]
fn a_constant_step_out_of_a_struct_is_bytes_and_names_no_member() {
    // ldr x0, [x0, #0x60]; ret: a member of what `first` is the start of
    let c_text = stepping(&[0xf940_3000, 0xd65f_03c0], &[], &["extern int8 f(item *first);"]);
    assert!(c_text.contains("*(int8 *)((int8)first + 0x60)"), "{c_text}");
    // ldur x0, [x0, #-8]; ret: a member of what `inner` is in
    let c_text = stepping(&[0xf85f_8000, 0xd65f_03c0], &[], &["extern int8 f(item *inner);"]);
    assert!(c_text.contains("*(int8 *)((int8)inner + -8)"), "{c_text}");
}

#[test]
fn an_array_of_structs_keeps_its_index() {
    // ldr x0, [x0, #0x28]; ret: inside a member that is an array
    let c_text = stepping(&[0xf940_1400, 0xd65f_03c0], &[], &["extern int8 f(table *owner);"]);
    assert!(c_text.contains("owner->rows[1].b"), "{c_text}");
    // add x8, x0, x1, lsl #4; ldr x0, [x8, #0x18]; ret: past an element known only at run time
    let c_text = stepping(&[0x8b01_1008, 0xf940_0d00, 0xd65f_03c0], &[], &["extern int8 f(item *items, int8 at);"]);
    assert!(c_text.contains("items[at + 1].b"), "{c_text}");
}

/// What only arrays hold is an element of one behind any pointer to it. The array need not have
/// been given to the session, whose C would otherwise depend on what it decompiled before.
#[test]
fn a_step_off_what_only_arrays_hold_keeps_its_index() {
    // ldr x0, [x0, #0x28]; ret
    let after = |declaration: &str| stepping(&[0xf940_1400, 0xd65f_03c0], &[], &[declaration]);
    // ldur x0, [x0, #-8]; ret
    let before = |declaration: &str| stepping(&[0xf85f_8000, 0xd65f_03c0], &[], &[declaration]);
    let c_text = after("extern int8 f(cell *top);");
    assert!(c_text.contains("top[2].b"), "{c_text}");
    let c_text = before("extern int8 f(cell *top);");
    assert!(c_text.contains("top[-1].b"), "{c_text}");
    // A stack of unions is allocated, and no type shows the array.
    let c_text = before("extern int8 f(value *top);");
    assert!(c_text.contains("top[-1].number"), "{c_text}");
    // One that is a member as well can be reached from there.
    let c_text = after("extern int8 f(both *top);");
    assert!(c_text.contains("*(int8 *)((int8)top + 0x28)"), "{c_text}");
    // What follows a struct that holds an open array is what that array holds.
    let c_text = after("extern int8 f(tailed *top);");
    assert!(c_text.contains("*(int8 *)((int8)top + 0x28)"), "{c_text}");
}

/// `p - table` is how a program gets an element's index, and the table's address is no step.
#[test]
fn the_address_of_a_table_taken_from_a_pointer_is_no_index() {
    // mov x8, #0x4028; sub x0, x0, x8; asr x0, x0, #4; ret
    let words = [0xd288_0508, 0xcb08_0000, 0x9344_fc00, 0xd65f_03c0];
    let c_text = stepping(&words, &[], &["extern int8 f(cell *at);"]);
    assert!(c_text.contains("(int8)at + -0x4028 >> 4"), "{c_text}");
}

/// The load and the store share the operation that computes their address, which is freed once.
#[test]
fn two_members_stored_back_where_they_were_loaded_are_split() {
    // add x8, x0, #16; ldr w9, [x8]; strh w1, [x8, #4]; str w9, [x8]; ret
    let words = [0x9100_4008, 0xb940_0109, 0x7900_0901, 0xb900_0109, 0xd65f_03c0];
    let declarations = ["struct outer { int8 x; int8 y; int2 a; int2 b; int2 c; int2 d; };", "extern void f(outer *owner, int8 v);"];
    let c_text = stepping(&words, &[], &declarations);
    assert!(c_text.contains("owner->a = ") && c_text.contains("owner->b = "), "{c_text}");
}

/// A loop that comes back with the pointer a whole struct further walks an array.
#[test]
fn a_loop_over_structs_steps_by_one() {
    #[rustfmt::skip]
    let words = [
        0xaa00_03e8, 0xaa1f_03e0, // mov x8, x0; mov x0, xzr
        0xf940_0509, 0x8b09_0000, // loop: ldr x9, [x8, #8]; add x0, x0, x9
        0x9100_4108, 0xeb01_011f, // add x8, x8, #16; cmp x8, x1
        0x54ff_ff81, 0xd65f_03c0, // b.ne loop; ret
    ];
    let c_text = stepping(&words, &[], &["extern int8 f(item *items, item *end);"]);
    assert!(c_text.contains("->b;") && c_text.contains("items = items + 1;"), "{c_text}");
}

/// The engine takes a pointer to a union for one to the member that is read through it, here
/// `whole`. The step is over the union all the same.
#[test]
fn a_step_over_a_union_keeps_its_index() {
    #[rustfmt::skip]
    let words = [
        0xa9bf_7bfd, 0xf940_0008, // stp x29, x30, [sp, #-16]!; ldr x8, [x0]
        0xf940_0101, 0x9100_4100, // ldr x1, [x8]; add x0, x8, #16
        0x9400_003c,              // bl 0x1100
        0xa8c1_7bfd, 0xd65f_03c0, // ldp x29, x30, [sp], #16; ret
    ];
    let c_text = stepping(&words, &[(0x1100, "use")], &["extern int8 f(frame *owner);", "extern int8 use(slot *at, int8 first);"]);
    assert!(c_text.contains("use(owner->base + 1,(owner->base->whole).a)"), "{c_text}");
}

/// The engine folds the read of a bitfield, and the way to it, into the field's name. Where the
/// bitfield is in a struct inside another, the way to the inner struct is printed, and without the
/// cast from `void *` it needs the function failed.
#[test]
fn a_bitfield_of_an_inner_struct_is_read_through_a_cast() {
    #[rustfmt::skip]
    let words = [
        0xa9bf_7bfd, 0xb500_0040, // stp x29, x30, [sp, #-16]!; cbnz x0, have
        0x9400_003e,              // bl 0x1100
        0x3940_4008, 0x5303_1d00, // have: ldrb w8, [x0, #0x10]; ubfx w0, w8, #3, #5
        0xa8c1_7bfd, 0xd65f_03c0, // ldp x29, x30, [sp], #16; ret
    ];
    let c_text = stepping(&words, &[(0x1100, "get")], &["extern uint4 f(void *any);", "extern packet *get(void);"]);
    assert!(c_text.contains(".high") && c_text.contains("(packet *)"), "{c_text}");
}

/// A stack slot that holds an `item *` and then what `use` takes for an `ops`: its type changes
/// from a pointer to a struct to a pointer to a function while the engine works on it.
#[test]
fn a_member_of_what_turns_out_to_be_a_function_pointer_is_bytes() {
    #[rustfmt::skip]
    let words = [
        0xd100_c3ff, 0xa902_4ffe, // sub sp, sp, #48; stp x30, x19, [sp, #32]
        0x9100_23e0, 0x9400_003d, // add x0, sp, #8; bl 0x1100
        0xf940_07e8, 0xf940_0513, // ldr x8, [sp, #8]; ldr x19, [x8, #8]
        0x9100_23e0, 0x9400_0079, // add x0, sp, #8; bl 0x1200
        0xaa13_03e0, 0xa942_4ffe, // mov x0, x19; ldp x30, x19, [sp, #32]
        0x9100_c3ff, 0xd65f_03c0, // add sp, sp, #48; ret
    ];
    let c_text = stepping(&words, &[(0x1100, "get"), (0x1200, "use")], &["extern int8 f(void);", "extern void get(item **out);", "extern void use(ops *with);"]);
    assert!(c_text.contains("+ 8)"), "{c_text}");
}

/// Two unsigned numbers converted to `double`, each by its sign as gcc does it, with the second
/// sign tested on both sides of the first. The engine makes one cast of each conversion, which
/// leaves two empty blocks on the sides of the second test.
#[test]
fn two_unsigned_numbers_are_converted_to_doubles_and_divided() {
    #[rustfmt::skip]
    let code = [
        0x48, 0x89, 0xf1, 0x48, 0x89, 0xfa,                   // mov rcx, rsi; mov rdx, rdi
        0x48, 0x85, 0xc9, 0x74, 0x31,                         // test rcx, rcx; je 0x103c
        0x48, 0x39, 0xd1, 0x72, 0x2c,                         // cmp rcx, rdx; jb 0x103c
        0x48, 0x85, 0xd2, 0x78, 0x2c,                         // test rdx, rdx; js 0x1041
        0x66, 0x0f, 0xef, 0xc0, 0xf2, 0x48, 0x0f, 0x2a, 0xc2, // pxor xmm0, xmm0; cvtsi2sd xmm0, rdx
        0x48, 0x85, 0xc9, 0x78, 0x3c,                         // test rcx, rcx; js 0x105f
        0x66, 0x0f, 0xef, 0xc9, 0xf2, 0x48, 0x0f, 0x2a, 0xc9, // pxor xmm1, xmm1; cvtsi2sd xmm1, rcx
        0xf2, 0x0f, 0x5e, 0xc1, 0xf2, 0x41, 0x0f, 0x11, 0x00, // divsd xmm0, xmm1; movsd [r8], xmm0
        0x4c, 0x89, 0xc0, 0x49, 0x89, 0x01, 0xc3,             // mov rax, r8; mov [r9], rax; ret
        0x4c, 0x89, 0xc8, 0xeb, 0xf7,                         // mov rax, r9; jmp 0x1038
        0x48, 0x89, 0xd0, 0x83, 0xe2, 0x01,                   // mov rax, rdx; and edx, 1
        0x66, 0x0f, 0xef, 0xc0, 0x48, 0xd1, 0xe8,             // pxor xmm0, xmm0; shr rax, 1
        0x48, 0x09, 0xd0, 0xf2, 0x48, 0x0f, 0x2a, 0xc0,       // or rax, rdx; cvtsi2sd xmm0, rax
        0xf2, 0x0f, 0x58, 0xc0, 0x48, 0x85, 0xc9, 0x79, 0xc4, // addsd xmm0, xmm0; test rcx, rcx; jns 0x1023
        0x48, 0x89, 0xc8, 0x83, 0xe1, 0x01,                   // mov rax, rcx; and ecx, 1
        0x66, 0x0f, 0xef, 0xc9, 0x48, 0xd1, 0xe8,             // pxor xmm1, xmm1; shr rax, 1
        0x48, 0x09, 0xc8, 0xf2, 0x48, 0x0f, 0x2a, 0xc8,       // or rax, rcx; cvtsi2sd xmm1, rax
        0xf2, 0x0f, 0x58, 0xc9, 0xeb, 0xb2,                   // addsd xmm1, xmm1; jmp 0x102c
    ];
    let c_text = session(&code).decompile(0x1000).unwrap().c_text;
    assert!(c_text.contains(" / (float8)param_2"), "{c_text}");
}

/// A damaged file can say that a struct holds itself, or that structs hold thousands of each other
/// with nothing in any. The engine would follow the first until its stack ends, and the second
/// takes 8000^3 looks to tell that it is empty.
#[test]
fn structs_only_a_damaged_file_has_are_given_without_what_is_wrong() {
    use recore_decomp::types::{Base, Field, Named, Type, Types, Writer};
    let mut types = Types::new(8);
    let field = |name: &str, kind| Field { name: name.into(), offset: 0, kind, bits: None };
    let int = types.add(Type::Base { base: Base::Int, size: 4 });
    let node = types.named(Named::Struct, "node", 16).0;
    types.set_fields(node, vec![field("itself", node), Field { offset: 8, ..field("number", int) }]);
    let mut empty = types.named(Named::Struct, "empty_0", 8).0;
    for level in 1..4 {
        let holder = types.named(Named::Struct, &format!("empty_{level}"), 8).0;
        types.set_fields(holder, (0..8000).map(|index| field(&format!("m{index}"), empty)).collect());
        empty = holder;
    }
    let holder = types.named(Named::Struct, "holder", 8).0;
    types.set_fields(holder, vec![field("number", int), field("empty", empty)]);
    let mut writer = Writer::new(&types);
    [node, holder].into_iter().for_each(|id| writer.named(id));
    let mut session = session(&[0xc3]);
    assert_eq!(session.add_types(&writer.take().unwrap()).unwrap(), Vec::<String>::new());
    let mut layout = |name| session.type_layout(name).unwrap();
    assert!(layout("node").contains("number") && !layout("node").contains("itself"), "{}", layout("node"));
    assert!(layout("holder").contains("number") && !layout("holder").contains("empty"), "{}", layout("holder"));
}

/// The engine knows a type by its name alone, so each struct of a name that is taken gets a name of
/// its own. A damaged file can have tens of thousands of one name, and to try every number for each
/// would take minutes.
#[test]
fn types_of_one_name_are_told_apart_by_kind_and_size() {
    use recore_decomp::types::{Named, Types};
    let started = std::time::Instant::now();
    let mut types = Types::new(8);
    let first: Vec<_> = (1..=60_000).map(|size| types.named(Named::Struct, "same", size)).collect();
    assert!(first.iter().all(|given| given.1));
    let again: Vec<_> = (1..=60_000).map(|size| types.named(Named::Struct, "same", size)).collect();
    assert!(first.iter().zip(&again).all(|(first, again)| *again == (first.0, false)));
    assert_eq!(types.named(Named::Struct, "same", 0), (first[0].0, false));
    // One only declared so far is the one defined next.
    let (declared, _) = types.named(Named::Union, "same", 0);
    assert_eq!(types.named(Named::Union, "same", 16), (declared, true));
    assert_eq!(types.named(Named::Union, "same", 0), (declared, false));
    assert_eq!(types.size(declared), 16);
    assert!(started.elapsed().as_secs() < 20);
}

/// Two structs without a name of which a hash says the same one: one has the members, and the other
/// is only declared.
#[test]
fn a_declaration_leaves_the_struct_of_its_name_its_members() {
    use recore_decomp::types::{Base, Field, Named, Type, Types};
    let mut types = Types::new(8);
    let number = types.add(Type::Base { base: Base::Int, size: 4 });
    let [defined, declared] = [8, 0].map(|size| types.named(Named::Struct, "", size).0);
    types.set_fields(defined, vec![Field { name: "number".into(), offset: 0, kind: number, bits: None }]);
    types.nameless.extend([defined, declared]);
    let device = types.named(Named::Struct, "device", 0).0;
    for id in [defined, declared] {
        types.learn(id, device, &|is| is);
    }
    assert!([defined, declared].iter().all(|&id| matches!(types.get(id), Type::Composite { name, fields, .. } if name == "device" && fields.len() == 1)));
}
