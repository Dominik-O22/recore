//! `run` on a 32-bit Windows program: the stand-ins for the system functions the MSVC C runtime
//! calls, and a run that starts from a snapshot of a process. The program is written here, a PE
//! of hand-assembled functions that import what they test. One of them is a switch as MSVC compiles
//! it, for the tools that tell of its tables.

mod common;

use std::path::{Path, PathBuf};

use common::{Client, edits_dir};
use serde_json::{Value, json};

const BASE: u64 = 0x40_0000;
const TEXT: u64 = BASE + 0x1000;
const DATA: u64 = BASE + 0x2000;
const IDATA: u64 = BASE + 0x3000;
const RSRC: u64 = BASE + 0x4000;

const IMPORTS: [(&str, &[&str]); 2] = [
    (
        "KERNEL32.dll",
        &[
            "GetLastError", "SetLastError", "TlsAlloc", "TlsGetValue", "TlsSetValue", "GetCurrentThreadId", "HeapAlloc", "HeapFree", "InitializeCriticalSection", "EnterCriticalSection",
            "LeaveCriticalSection", "DeleteCriticalSection", "GetModuleHandleA", "GetTickCount", "GetProcessHeap", "ExitProcess", "Sleep",
        ],
    ),
    ("VERSION.dll", &["GetFileVersionInfoSizeA", "GetFileVersionInfoA", "VerQueryValueA"]),
];

// Data the functions read: names, and where VerQueryValueA leaves its answer.
const NAME: u64 = DATA;
const ROOT: u64 = DATA + 0x10;
const TRANSLATION: u64 = DATA + 0x14;
const VALUE: u64 = DATA + 0x40;
const VALUE_LEN: u64 = DATA + 0x44;
const GLOBAL: u64 = DATA + 0x48;
const SAVED_INDEX: u64 = DATA + 0x4c;
const CRITICAL_SECTION: u64 = DATA + 0x50;
const VERSION_BUFFER: u64 = DATA + 0x100;

/// The address of the import address table slot of `function`.
fn slot(function: &str) -> u64 {
    let mut at = IDATA + 0x100;
    for (_, functions) in IMPORTS {
        for name in functions {
            if *name == function {
                return at;
            }
            at += 4;
        }
        at += 4;
    }
    panic!("{function} is not imported");
}

fn le(value: u64) -> [u8; 4] {
    (value as u32).to_le_bytes()
}

/// x86 instructions, as the functions below use them.
fn call(function: &str) -> Vec<u8> {
    [&[0xff, 0x15][..], &le(slot(function))].concat()
}
fn push(value: u64) -> Vec<u8> {
    [&[0x68][..], &le(value)].concat()
}
fn push_from(addr: u64) -> Vec<u8> {
    [&[0xff, 0x35][..], &le(addr)].concat()
}
fn load_eax(addr: u64) -> Vec<u8> {
    [&[0xa1][..], &le(addr)].concat()
}
fn store_eax(addr: u64) -> Vec<u8> {
    [&[0xa3][..], &le(addr)].concat()
}
fn add_eax(addr: u64) -> Vec<u8> {
    [&[0x03, 0x05][..], &le(addr)].concat()
}
const RET: u8 = 0xc3;

/// The functions of the program, each with its name.
fn functions() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        // TlsAlloc, TlsSetValue(index, 0x55aa), TlsGetValue(index), which pop their arguments.
        ("tls", [vec![0x56], call("TlsAlloc"), vec![0x8b, 0xf0], push(0x55aa), vec![0x56], call("TlsSetValue"), vec![0x56], call("TlsGetValue"), vec![0x5e, RET]].concat()),
        ("last_error", [push(5), call("SetLastError"), call("GetLastError"), vec![RET]].concat()),
        // The TLS index of a C runtime whose startup did not run, TLS_OUT_OF_INDEXES, then the
        // last error the failure left.
        ("unallocated", [push(7), push(0xffff_ffff), call("TlsSetValue"), call("GetLastError"), vec![RET]].concat()),
        // A zeroed block, a critical section's life, and the thread id plus the image's base
        // plus the block's word at 0x3c.
        (
            "system",
            [
                vec![0x56, 0x57], push(0x40), push(8), push(0), call("HeapAlloc"), vec![0x8b, 0xf0],
                push(CRITICAL_SECTION), call("InitializeCriticalSection"), push(CRITICAL_SECTION), call("EnterCriticalSection"), push(CRITICAL_SECTION), call("LeaveCriticalSection"), push(CRITICAL_SECTION), call("DeleteCriticalSection"),
                call("GetCurrentThreadId"), vec![0x8b, 0xf8, 0x03, 0x7e, 0x3c], push(0), call("GetModuleHandleA"), vec![0x03, 0xf8],
                vec![0x56], push(0), push(0), call("HeapFree"), vec![0x8b, 0xc7, 0x5f, 0x5e, RET],
            ]
            .concat(),
        ),
        // SUB ESP, 0x200000; MOV [ESP], EAX: a frame larger than the stack.
        ("overflow", vec![0x81, 0xec, 0, 0, 0x20, 0, 0x89, 0x04, 0x24, RET]),
        // MOV EAX, FS:[0x18], the block's own address.
        ("teb", vec![0x64, 0xa1, 0x18, 0, 0, 0, RET]),
        // dwFileVersionMS of the fixed file information.
        ("file_version", [push(0), push(NAME), call("GetFileVersionInfoSizeA"), push(VERSION_BUFFER), vec![0x50], push(0), push(NAME), call("GetFileVersionInfoA"), push(VALUE_LEN), push(VALUE), push(ROOT), push(VERSION_BUFFER), call("VerQueryValueA"), load_eax(VALUE), vec![0x8b, 0x40, 0x08, RET]].concat()),
        ("translation", [push(0), push(NAME), call("GetFileVersionInfoSizeA"), push(VERSION_BUFFER), vec![0x50], push(0), push(NAME), call("GetFileVersionInfoA"), push(VALUE_LEN), push(VALUE), push(TRANSLATION), push(VERSION_BUFFER), call("VerQueryValueA"), load_eax(VALUE), vec![0x8b, 0x00, RET]].concat()),
        ("globals", [load_eax(0x1000_0000), add_eax(GLOBAL), add_eax(0x1000_0004), vec![RET]].concat()),
        ("slot_3", [push(3), call("TlsGetValue"), vec![RET]].concat()),
        // Setup and the function it is for: a TLS index kept in a global, and its value.
        // Asking for a module the run does not load leaves a note, which is setup's too.
        ("init", [push(NAME), call("GetModuleHandleA"), call("TlsAlloc"), store_eax(SAVED_INDEX), push(0x77), vec![0x50], call("TlsSetValue"), vec![RET]].concat()),
        ("saved", [push_from(SAVED_INDEX), call("TlsGetValue"), vec![RET]].concat()),
        ("clock", [call("GetTickCount"), vec![RET]].concat()),
        // HeapAlloc(GetProcessHeap(), 0, 16), as malloc has it, and the handle by itself.
        ("process_heap", [push(16), push(0), call("GetProcessHeap"), vec![0x50], call("HeapAlloc"), vec![RET]].concat()),
        ("heap_handle", [call("GetProcessHeap"), vec![RET]].concat()),
        // Two imports with no stand-in, a clock, and the end of the program.
        ("stops", [push(1), call("Sleep"), push(1), call("Sleep"), call("GetTickCount"), push(0), call("ExitProcess"), vec![RET]].concat()),
        // MOV EAX, 7; PUSH 1; CALL inner, which comes next; RET.
        ("outer", vec![0xb8, 7, 0, 0, 0, 0x6a, 1, 0xe8, 1, 0, 0, 0, RET]),
        // MOV [GLOBAL], 0x99; MOV EAX, 9; RET 4.
        ("inner", [&[0xc7, 0x05][..], &le(GLOBAL), &le(0x99), &[0xb8, 9, 0, 0, 0, 0xc2, 4, 0]].concat()),
        // JMP to itself.
        ("spin", vec![0xeb, 0xfe]),
        // MOVD XMM0, [ESP+4]; PSHUFLW XMM0, XMM0, 0; MOVD EAX, XMM0: the low word of the argument
        // spread over the register, as MSVC's memset spreads its byte.
        ("spread", vec![0x66, 0x0f, 0x6e, 0x44, 0x24, 0x04, 0xf2, 0x0f, 0x70, 0xc0, 0x00, 0x66, 0x0f, 0x7e, 0xc0, RET]),
        // MOVQ MM0, [ESP+4]; MOVQ MM1, [ESP+12]; PADDSW MM0, MM1; PAVGB MM0, MM1;
        // PSHUFW MM0, MM0, 0x1b; MOVD EAX, MM0; EMMS: the 8-byte forms, PAVGB a lane at a time.
        (
            "mmx",
            vec![0x0f, 0x6f, 0x44, 0x24, 0x04, 0x0f, 0x6f, 0x4c, 0x24, 0x0c, 0x0f, 0xed, 0xc1, 0x0f, 0xe0, 0xc1, 0x0f, 0x70, 0xc0, 0x1b, 0x0f, 0x7e, 0xc0, 0x0f, 0x77, RET],
        ),
        // MOVD MM0, [ESP+4]; PFRSQRT MM1, MM0; MOVQ MM2, MM1; PFMUL MM1, MM1; PFRSQIT1 MM1, MM0;
        // PFRCPIT2 MM1, MM2; PFMUL MM0, MM1; MOVD EAX, MM0; FEMMS: a square root, as a game takes
        // it on an AMD processor.
        (
            "amd_sqrt",
            vec![0x0f, 0x6e, 0x44, 0x24, 0x04, 0x0f, 0x0f, 0xc8, 0x97, 0x0f, 0x6f, 0xd1, 0x0f, 0x0f, 0xc9, 0xb4, 0x0f, 0x0f, 0xc8, 0xa7, 0x0f, 0x0f, 0xca, 0xb6, 0x0f, 0x0f, 0xc1, 0xb4, 0x0f, 0x7e, 0xc0, 0x0f, 0x0e, RET],
        ),
        // MOVQ XMM0, [ESP+4]; MOVQ XMM1, [ESP+12]; PALIGNR XMM0, XMM1, 14; MOVD EAX, XMM0.
        ("align", vec![0xf3, 0x0f, 0x7e, 0x44, 0x24, 0x04, 0xf3, 0x0f, 0x7e, 0x4c, 0x24, 0x0c, 0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x0e, 0x66, 0x0f, 0x7e, 0xc0, RET]),
        // VPCMPEQD YMM0, YMM0, YMM0; VPSRLD XMM0, XMM0, 31, which clears the upper half of YMM0;
        // VEXTRACTI128 XMM1, YMM0, 1; VPADDD XMM0, XMM1, XMM0; VMOVD EAX, XMM0.
        ("upper", vec![0xc5, 0xfd, 0x76, 0xc0, 0xc5, 0xf9, 0x72, 0xd0, 0x1f, 0xc4, 0xe3, 0x7d, 0x39, 0xc1, 0x01, 0xc5, 0xf1, 0xfe, 0xc0, 0xc5, 0xf9, 0x7e, 0xc0, RET]),
        // VMOVDQU YMM0, [0x70000000], which holds nothing; VMOVD EAX, XMM0.
        ("reads_wide", vec![0xc5, 0xfe, 0x6f, 0x05, 0, 0, 0, 0x70, 0xc5, 0xf9, 0x7e, 0xc0, RET]),
        // VPXORD XMM0, XMM0, XMM0 in the EVEX encoding.
        ("evex", vec![0x62, 0xf1, 0x7d, 0x08, 0xef, 0xc0, RET]),
        // WAIT; NOP; FSTCW [GLOBAL], which begins with the byte of a WAIT; RET.
        ("waits", [&[0x9b, 0x90, 0x9b, 0xd9, 0x3d][..], &le(GLOBAL), &[RET]].concat()),
        // RDTSC, which the run has no answer for, and a function that calls it.
        ("rdtsc", vec![0x0f, 0x31, RET]),
        ("calls_rdtsc", vec![0x90, 0xe8, 0xf7, 0xff, 0xff, 0xff, RET]),
        ("switch", switch(0)),
    ]
}

/// A switch as MSVC compiles one with few targets for its cases, at `at`: MOV EAX, [ESP+4];
/// SUB EAX, 8; CMP EAX, 5; JA the default; MOVZX EAX, byte ptr [EAX + bytes];
/// JMP [EAX*4 + table]; then three targets and the default, each MOV EAX, #n and RET; the table,
/// whose gaps the third target fills; and the bytes.
fn switch(at: u64) -> Vec<u8> {
    let returns = |value: u8| vec![0xb8, value, 0, 0, 0, RET];
    let table = [0x1a, 0x26, 0x20, 0x26].map(|target| le(at + target)).concat();
    let head = [&[0x8b, 0x44, 0x24, 0x04, 0x83, 0xe8, 0x08, 0x83, 0xf8, 0x05, 0x77, 0x20, 0x0f, 0xb6, 0x80][..], &le(at + 0x42), &[0xff, 0x24, 0x85], &le(at + 0x32)].concat();
    [head, returns(1), returns(2), returns(3), returns(0), table, vec![0, 1, 2, 3, 0, 2]].concat()
}

/// The address of each function in `.text`, after the entry, which calls them all.
fn layout() -> (Vec<u8>, Vec<(&'static str, u64)>) {
    let functions = functions();
    let mut at = TEXT + 5 * functions.len() as u64 + 1;
    let mut placed = Vec::new();
    for (name, code) in &functions {
        placed.push((*name, at));
        at += code.len() as u64;
    }
    let mut text = Vec::new();
    for &(_, addr) in &placed {
        let from = TEXT + text.len() as u64 + 5;
        text.push(0xe8);
        text.extend((addr.wrapping_sub(from) as u32).to_le_bytes());
    }
    text.push(RET);
    for ((name, code), &(_, addr)) in functions.into_iter().zip(&placed) {
        text.extend(if name == "switch" { switch(addr) } else { code });
    }
    (text, placed)
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// A version block: its length, its value's, its type, its name, the value and the blocks in it.
fn version_block(name: &str, value: &[u8], text: bool, children: &[u8]) -> Vec<u8> {
    let mut block = vec![0; 6];
    block.extend(utf16(name));
    block.resize(block.len().next_multiple_of(4), 0);
    block.extend(value);
    block.resize(block.len().next_multiple_of(4), 0);
    block.extend(children);
    let length = block.len() as u16;
    let value_length = if text { value.len() / 2 } else { value.len() } as u16;
    block[..6].copy_from_slice(&[length.to_le_bytes(), value_length.to_le_bytes(), u16::from(text).to_le_bytes()].concat());
    block
}

/// The resource directory: one `RT_VERSION`, version 1.5.2.3, in US English.
fn resources() -> Vec<u8> {
    let fixed: Vec<u8> = [0xfeef_04bd, 0x0001_0000, 0x0001_0005, 0x0002_0003, 0x0001_0005, 0x0002_0003, 0x3f, 0, 0x4, 0x1, 0, 0, 0].iter().flat_map(|&word: &u32| word.to_le_bytes()).collect();
    let translation = version_block("Translation", &0x04b0_0409u32.to_le_bytes(), false, &[]);
    let info = version_block("VS_VERSION_INFO", &fixed, false, &version_block("VarFileInfo", &[], true, &translation));
    let table = |entry: u32, to: u32| [&[0u8; 14][..], &1u16.to_le_bytes(), &entry.to_le_bytes(), &to.to_le_bytes()].concat();
    let mut rsrc = [table(16, 0x8000_0018), table(1, 0x8000_0030), table(0x409, 0x48)].concat();
    rsrc.extend([le(RSRC - BASE + 0x58), le(info.len() as u64), [0; 4], [0; 4]].concat());
    rsrc.extend(info);
    rsrc
}

/// The import directory at `IDATA`: descriptors, then names at 0x40, then the address table at
/// 0x100, which the lookup table at 0x80 repeats, and the functions' names at 0x180.
fn imports() -> Vec<u8> {
    let mut idata = vec![0; 0x400];
    let (mut names, mut slot) = (0x180usize, 0usize);
    for (index, (dll, functions)) in IMPORTS.iter().enumerate() {
        let descriptor = 20 * index;
        let first = slot;
        for function in *functions {
            let hint = names;
            idata[hint + 2..hint + 2 + function.len()].copy_from_slice(function.as_bytes());
            names = (hint + 3 + function.len()).next_multiple_of(2);
            let rva = le(IDATA - BASE + hint as u64);
            idata[0x80 + 4 * slot..0x84 + 4 * slot].copy_from_slice(&rva);
            idata[0x100 + 4 * slot..0x104 + 4 * slot].copy_from_slice(&rva);
            slot += 1;
        }
        slot += 1;
        let name = 0x40 + 0x10 * index;
        idata[name..name + dll.len()].copy_from_slice(dll.as_bytes());
        idata[descriptor..descriptor + 4].copy_from_slice(&le(IDATA - BASE + 0x80 + 4 * first as u64));
        idata[descriptor + 12..descriptor + 16].copy_from_slice(&le(IDATA - BASE + name as u64));
        idata[descriptor + 16..descriptor + 20].copy_from_slice(&le(IDATA - BASE + 0x100 + 4 * first as u64));
    }
    idata
}

fn data() -> Vec<u8> {
    let mut data = vec![0; 0x200];
    data[..6].copy_from_slice(b"t.exe\0");
    data[0x10..0x12].copy_from_slice(b"\\\0");
    data[0x14..0x14 + 25].copy_from_slice(b"\\VarFileInfo\\Translation\0");
    data[0x48..0x4c].copy_from_slice(&le(0x100));
    data
}

/// The program as a PE file, and the address of each function.
fn program() -> (Vec<u8>, Vec<(&'static str, u64)>) {
    let (text, placed) = layout();
    // Name, contents, size in memory, characteristics.
    let sections = [(".text", text, 0x1000, 0x6000_0020u32), (".data", data(), 0x1000, 0xc000_0040), (".idata", imports(), 0x1000, 0xc000_0040), (".rsrc", resources(), 0x1000, 0x4000_0040)];
    let mut file = vec![0u8; 0x200];
    file[..2].copy_from_slice(b"MZ");
    file[0x3c..0x40].copy_from_slice(&le(0x40));
    let mut headers = b"PE\0\0".to_vec();
    headers.extend([&0x14cu16.to_le_bytes()[..], &(sections.len() as u16).to_le_bytes(), &[0; 12], &0xe0u16.to_le_bytes(), &0x103u16.to_le_bytes()].concat());
    let size_of_image = 0x1000 * (sections.len() as u64 + 1);
    let words = |values: &[u32]| values.iter().flat_map(|value| value.to_le_bytes()).collect::<Vec<u8>>();
    headers.extend([0x0b, 0x01, 7, 10]);
    headers.extend(words(&[0x200, 0x600, 0, 0x1000, 0x1000, 0x2000, BASE as u32, 0x1000, 0x200]));
    headers.extend([4u16, 0, 0, 0, 4, 0].iter().flat_map(|half| half.to_le_bytes()));
    headers.extend(words(&[0, size_of_image as u32, 0x200, 0]));
    headers.extend([3u16, 0].iter().flat_map(|half| half.to_le_bytes()));
    headers.extend(words(&[0x10_0000, 0x1000, 0x10_0000, 0x1000, 0, 16]));
    let mut directories = [[0u32; 2]; 16];
    directories[1] = [(IDATA - BASE) as u32, 60];
    directories[2] = [(RSRC - BASE) as u32, sections[3].1.len() as u32];
    headers.extend(directories.iter().flat_map(|pair| words(pair)));
    let mut offset = 0x200;
    for (index, (name, contents, size, characteristics)) in sections.iter().enumerate() {
        assert!(contents.len() <= *size as usize, "{name} of the test program outgrew its page");
        let mut header = [0u8; 40];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let raw = contents.len().next_multiple_of(0x200) as u32;
        header[8..24].copy_from_slice(&words(&[*size, 0x1000 * (1 + index as u32), raw, offset]));
        header[36..].copy_from_slice(&characteristics.to_le_bytes());
        headers.extend(header);
        offset += raw;
    }
    file[0x40..0x40 + headers.len()].copy_from_slice(&headers);
    for (_, mut contents, _, _) in sections {
        contents.resize(contents.len().next_multiple_of(0x200), 0);
        file.extend(contents);
    }
    (file, placed)
}

/// Writes a snapshot of `regions`, each its start, its end, and the bytes from its start that
/// it holds, and of the threads whose blocks are at `tebs`, as `rt3 probe` writes one.
fn write_snapshot(dir: &Path, regions: &[(u64, u64, &[u8])], tebs: &[u64]) {
    std::fs::create_dir_all(dir).unwrap();
    let mut manifest = String::new();
    for &(start, end, bytes) in regions {
        manifest += &format!("region\t{start:08x}\t{end:08x}\trw-p\t\n");
        std::fs::write(dir.join(format!("{start:08x}.bin")), bytes).unwrap();
    }
    for teb in tebs {
        manifest += &format!("teb\t{teb:08x}\n");
    }
    std::fs::write(dir.join("snapshot.tsv"), manifest).unwrap();
}

struct Program {
    dir: PathBuf,
    path: PathBuf,
    functions: Vec<(&'static str, u64)>,
    client: Client,
}

impl Program {
    fn new() -> Program {
        let dir = edits_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let (file, functions) = program();
        let path = dir.join("t.exe");
        std::fs::write(&path, file).unwrap();
        Program { client: Client::start_in(&dir.join("edits")), dir, path, functions }
    }

    fn addr(&self, function: &str) -> String {
        format!("{:#x}", self.functions.iter().find(|(name, _)| *name == function).unwrap().1)
    }

    fn run(&mut self, function: &str, mut options: Value) -> String {
        options["path"] = json!(self.path);
        options["function"] = json!(self.addr(function));
        self.client.tool("run", options).unwrap()
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The value a run returned in EAX, from the first line of its answer.
fn returned(answer: &str) -> &str {
    answer.split("returned EAX = ").nth(1).and_then(|rest| rest.split(' ').next()).unwrap_or_else(|| panic!("{answer}"))
}

#[test]
fn the_c_runtimes_system_functions_run_and_take_their_arguments_off_the_stack() {
    let mut program = Program::new();
    // A stand-in that left its arguments on the stack would return to one of them.
    let tls = program.run("tls", json!({}));
    assert_eq!(returned(&tls), "0x55aa", "{tls}");
    assert!(tls.contains("ran stand-ins for: TlsAlloc x1, TlsGetValue x1, TlsSetValue x1\n"), "{tls}");
    assert_eq!(returned(&program.run("last_error", json!({}))), "0x5");
    // Windows fails TLS_OUT_OF_INDEXES with ERROR_INVALID_PARAMETER, and the answer says why a
    // program passes it.
    let unallocated = program.run("unallocated", json!({}));
    assert_eq!(returned(&unallocated), "0x57");
    assert!(unallocated.contains("TlsSetValue failed for TLS index 0xffffffff, which the thread has no slot for. A C runtime whose startup did not run passes 0xffffffff: run the startup first with `before`\n"), "{unallocated}");
    let system = program.run("system", json!({}));
    assert_eq!(returned(&system), "0x400104", "{system}");
    assert!(system.contains("ran stand-ins for: DeleteCriticalSection x1, EnterCriticalSection x1, GetCurrentThreadId x1, GetModuleHandleA x1, HeapAlloc x1, HeapFree x1, InitializeCriticalSection x1, LeaveCriticalSection x1\n") && !system.contains("nothing had written"), "{system}");
    // FS is a block of the run's own, below its scratch memory, whose writes are not listed.
    let teb = program.run("teb", json!({}));
    assert_eq!(teb, format!("{} returned EAX = 0x7edff000 (2128605184) after 2 instructions\n", program.addr("teb")));
}

#[test]
fn the_version_api_answers_from_the_binarys_own_resource() {
    let mut program = Program::new();
    let version = program.run("file_version", json!({}));
    assert_eq!(returned(&version), "0x10005", "{version}");
    assert!(version.contains("GetFileVersionInfoSizeA asked for the version of t.exe, and the binary's own version resource answered\n"), "{version}");
    assert_eq!(returned(&program.run("translation", json!({}))), "0x4b00409");
}

#[test]
fn a_run_starts_from_the_memory_of_a_snapshot() {
    let mut program = Program::new();
    let snapshot = program.dir.join("snapshot");
    let mut teb = vec![0u8; 0x1000];
    teb[0x18..0x1c].copy_from_slice(&le(0x7ffd_0000));
    teb[0xe1c..0xe20].copy_from_slice(&le(0xabcd));
    let mut data = data();
    data[0x48..0x4c].copy_from_slice(&le(0x200));
    // Beyond the image a word, in a region that holds only it; the image's data as the process
    // changed it; a thread; and a region where the run would put its stack.
    write_snapshot(&snapshot, &[(0x1000_0000, 0x1000_1000, &le(0x1122_0000)), (DATA, DATA + 0x1000, &data), (0x7ffd_0000, 0x7ffd_1000, &teb), (0x7fe0_0000, 0x7ff0_0000, &[])], &[0x7ffd_0000]);
    let globals = program.run("globals", json!({ "snapshot": snapshot, "args": ["str:x"] }));
    assert_eq!(returned(&globals), "0x11220200", "{globals}");
    assert!(globals.contains("as zeros: the first at 0x10000004"), "{globals}");
    assert!(globals.contains("argument 1, a buffer at 0x7ed01000, unchanged"), "{globals}");
    // `set` applies on top of the snapshot.
    assert_eq!(returned(&program.run("globals", json!({ "snapshot": snapshot, "set": ["0x10000000=hex:00003344"] }))), "0x44330200");
    // The thread's TLS slots are the snapshot's.
    let slot = program.run("slot_3", json!({ "snapshot": snapshot }));
    assert_eq!(returned(&slot), "0xabcd", "{slot}");
    assert!(slot.contains("the run is on the snapshot's thread whose TEB is at 0x7ffd0000: set FS_OFFSET to choose another\n"), "{slot}");
    // FS_OFFSET picks the thread over the snapshot's list.
    let chosen = program.run("teb", json!({ "snapshot": snapshot, "set": ["FS_OFFSET=0xfffffe8"] }));
    assert_eq!(chosen, format!("{} returned EAX = 0x11220000 (287440896) after 2 instructions\n", program.addr("teb")));
    // Setup leaves out its own notes, not the one saying which thread the run is on.
    let saved = program.run("saved", json!({ "snapshot": snapshot, "before": [program.addr("init")] }));
    assert_eq!(saved, format!("{} returned EAX = 0x77 (119) after 3 instructions\nthe run is on the snapshot's thread whose TEB is at 0x7ffd0000: set FS_OFFSET to choose another\nran stand-ins for: TlsGetValue x1\n", program.addr("saved")));
    // A snapshot that leaves the run no room for its own memory is refused.
    let full = program.dir.join("full");
    write_snapshot(&full, &[(0x1000, 0x7fff_0000, &[])], &[]);
    let refused = program.client.tool("run", json!({ "path": program.path, "function": program.addr("teb"), "snapshot": full })).unwrap_err();
    assert!(refused.contains("no 1024 KB below 0x7ff00000 are free of the image and the snapshot, for the run's own memory"), "{refused}");
}

#[test]
fn a_stack_that_overflows_stops_the_run_before_it_writes() {
    let mut program = Program::new();
    let overflow = program.run("overflow", json!({}));
    assert_eq!(overflow, format!("{0} stopped after 1 instructions: the stack overflowed the 1024 KB the run gives it at {0}\n", program.addr("overflow")));
}

#[test]
fn functions_run_before_set_up_the_state_the_function_reads() {
    let mut program = Program::new();
    let init = program.addr("init");
    let saved = program.run("saved", json!({ "before": [init] }));
    // What `init` wrote, the stand-ins it ran and its notes are setup, not the function's.
    assert_eq!(saved, format!("{} returned EAX = 0x77 (119) after 3 instructions\nran stand-ins for: TlsGetValue x1\n", program.addr("saved")), "{saved}");
}

#[test]
fn a_whole_run_is_listed_and_steered_to_compare_with_another() {
    let mut program = Program::new();
    let (outer, inner) = (program.addr("outer"), program.addr("inner"));
    let whole = program.run("outer", json!({ "writes": true, "entered": true }));
    assert_eq!(whole, format!("{outer} returned EAX = 0x9 (9) after 7 instructions\nwrote 4 bytes at 0x402048: 99 00 00 00\nentered 2 functions: {outer}, {inner}\n"));
    // The lists come back in the answer: a run writes no file, whatever path a caller gives.
    let path = program.dir.join("entered");
    std::fs::write(&path, "kept\n").unwrap();
    let refused = program.client.tool("run", json!({ "path": program.path, "function": outer, "entered": path })).unwrap_err();
    assert!(refused.contains("expected a boolean"), "{refused}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept\n");
    // A skipped function returns at once, with its stdcall argument off the stack, and the
    // result register as it was.
    let skipped = program.run("outer", json!({ "skip": [format!("{inner}:4")] }));
    assert_eq!(skipped, format!("{outer} returned EAX = 0x7 (7) after 4 instructions\nskipped: {inner} x1\n"));
    // The clock answers only when it is given, and the same each time.
    let clock = program.run("clock", json!({}));
    assert!(clock.contains("the run called GetTickCount, which answers only with `ticks`"), "{clock}");
    assert_eq!(returned(&program.run("clock", json!({ "ticks": 0x1234 }))), "0x1234");
    let spin = program.run("spin", json!({ "timeout": 0.2, "steps": 1u64 << 40 }));
    assert!(spin.ends_with("the run took more than 0.2 seconds\n"), "{spin}");
}

#[test]
fn an_sse_instruction_the_specification_leaves_named_runs() {
    let mut program = Program::new();
    assert_eq!(returned(&program.run("spread", json!({ "args": [0x1234] }))), "0x12341234");
    // Words 0x1234, 0x8000, 0x0001, 0x7fff and 0x0102, 0x8000, 0x7fff, 0x0001: saturating sums
    // 0x1336, 0x8000, 0x7fff, 0x7fff, byte averages with the second rounded up, words reversed.
    let mmx = program.run("mmx", json!({ "args": [0x8000_1234u32, 0x7fff_0001u32, 0x8000_0102u32, 0x0001_7fffu32] }));
    assert_eq!(returned(&mmx), "0x7fff4080", "{mmx}");
    // The low word of the first register, above two bytes of the second.
    assert_eq!(returned(&program.run("align", json!({ "args": [0x1122_3344, 0, -1, -1] }))), "0x33440000");
    assert_eq!(returned(&program.run("upper", json!({}))), "0x1");
    let read = program.run("reads_wide", json!({}));
    assert!(read.contains("0x70000000"), "{read}");
    assert!(program.run("evex", json!({})).contains("the EVEX encoding of AVX-512 is not run"));
    let root = program.run("amd_sqrt", json!({ "args": ["f32:2.25"] }));
    assert_eq!(returned(&root), format!("{:#x}", 1.5f32.to_bits()));
    assert!(root.contains("the run took an approximate reciprocal or reciprocal square root as the exact one"), "{root}");
}

#[test]
fn coverage_lists_what_a_run_would_stop_on_without_running() {
    let mut program = Program::new();
    let whole = program.client.tool("run", json!({ "path": program.path, "coverage": true })).unwrap();
    assert!(whole.contains(&format!("  RDTSC: the processor operation rdtsc is not run, 1 at {}\n", program.addr("rdtsc"))), "{whole}");
    assert!(whole.contains(&format!("the EVEX encoding of AVX-512 is not run, 1 at {}\n", program.addr("evex"))), "{whole}");
    let spread = program.run("spread", json!({ "coverage": true }));
    assert_eq!(spread, format!("run executes all 4 instructions of {}, and every import they call has a stand-in\n", program.addr("spread")));
    let waits = program.run("waits", json!({ "coverage": true }));
    assert!(waits.starts_with("run executes all 4 instructions of "), "{waits}");
    let files = program.run("system", json!({ "coverage": true }));
    assert_eq!(files, format!("run executes all 29 instructions of {}, and every import they call has a stand-in\n", program.addr("system")));
    // What a function calls is covered too, from an address anywhere in it.
    let inside = format!("{:#x}", u64::from_str_radix(&program.addr("calls_rdtsc")[2..], 16).unwrap() + 1);
    let called = program.client.tool("run", json!({ "path": program.path, "function": inside, "coverage": true })).unwrap();
    assert_eq!(called, format!("a run stops on 1 of the 5 instructions of {inside} and the functions it reaches, 2 in all, if it reaches them:\n  RDTSC: the processor operation rdtsc is not run, 1 at {}\n", program.addr("rdtsc")));
    let clock = program.run("clock", json!({ "coverage": true }));
    assert!(clock.contains("  the run called GetTickCount, which answers only with `ticks`, 1 at "), "{clock}");
}

#[test]
fn coverage_shows_as_many_lines_as_asked_and_sets_apart_the_calls_that_end_the_program() {
    let mut program = Program::new();
    let stops = program.addr("stops");
    let at = |offset: u64| format!("{:#x}", u64::from_str_radix(&stops[2..], 16).unwrap() + offset);
    let ends = format!("1 call to imports that end the program, where a run ends too:\n  ExitProcess, 1 at {}\n", at(33));
    let head = format!("a run of the 8 instructions of {stops} stops on 3 calls to imports with no stand-in, if it reaches them");
    let sleep = format!("  the run called Sleep, an import with no stand-in, 2 at {} and elsewhere\n", at(5));
    let clock = format!("  the run called GetTickCount, which answers only with `ticks`, 1 at {}\n", at(22));
    assert_eq!(program.run("stops", json!({ "coverage": true })), format!("{head}:\n{sleep}{clock}{ends}"));
    assert_eq!(program.run("stops", json!({ "coverage": true, "limit": 1 })), format!("{head} (1 of 2 kinds shown; a larger `limit` shows more):\n{sleep}{ends}"));
}

#[test]
fn the_process_heap_is_the_one_the_process_has_and_heap_alloc_takes_it() {
    let mut program = Program::new();
    assert_eq!(returned(&program.run("process_heap", json!({}))), "0x7ee01000");
    // On a snapshot's thread, the handle its process block holds.
    let teb = 0x7ffd_e000u64;
    let blocks = json!([format!("{:#x}=hex:00f0fd7f", teb + 0x30), "0x7ffdf018=hex:00001500", format!("FS_OFFSET={teb:#x}")]);
    assert_eq!(returned(&program.run("heap_handle", json!({ "set": blocks }))), "0x150000");
}

#[test]
fn a_switch_names_the_byte_table_its_index_is_read_from() {
    let mut program = Program::new();
    let at = program.functions.iter().find(|(name, _)| *name == "switch").unwrap().1;
    let listing = program.client.tool("disassemble", json!({ "path": program.path, "function": program.addr("switch") })).unwrap();
    // The target that fills the gaps is not the default, at 0x2c, so the line says how far it goes.
    let line = format!("; switch by index read from the byte table at {:#x}, 0: {:#x}, 2: {:#x}, others up to 3: {:#x}, table at {:#x}\n", at + 0x42, at + 0x1a, at + 0x20, at + 0x26, at + 0x32);
    assert!(listing.contains(&line), "{listing}");
    let near = program.client.tool("decompile", json!({ "path": program.path, "around": format!("{:#x}", at + 0x47) })).unwrap();
    let byte = format!("// {:#x}: byte 5, from 0, of the byte table at {:#x}, not code, which holds index 2 into the jump table at {:#x}, which leads to {:#x}, read by the jump at {:#x} in {at:#x}\n// {at:#x} (", at + 0x47, at + 0x42, at + 0x32, at + 0x20, at + 0x13);
    assert!(near.starts_with(&byte), "{near}");
}
