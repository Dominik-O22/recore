//! Where the system puts a file in memory does not change how its code decodes.
#![cfg(target_os = "linux")]

use iced_x86::{Decoder, DecoderOptions, Mnemonic};

/// iced-x86 takes an instruction's length from the low halves of two pointers, which wraps for
/// one that lies across a multiple of 4 GiB in this process. With overflow checks that panicked,
/// in any run where a large binary happened to be mapped over one.
#[test]
fn an_instruction_across_a_4_gib_boundary_of_memory_decodes() {
    const PAGE: usize = 0x1000;
    let (boundary, bytes) = (1..64usize)
        .find_map(|index| {
            let boundary = index << 32;
            let start = (boundary - PAGE) as *mut libc::c_void;
            // A fresh private mapping, or none where something is mapped already.
            let mapped = unsafe { libc::mmap(start, 2 * PAGE, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE, -1, 0) };
            (mapped == start).then(|| (boundary, unsafe { std::slice::from_raw_parts_mut(start.cast::<u8>(), 2 * PAGE) }))
        })
        .expect("a free page on each side of some boundary");
    // mov eax, 1, two bytes of it before the boundary
    bytes[PAGE - 2..PAGE + 3].copy_from_slice(&[0xb8, 1, 0, 0, 0]);
    assert_eq!(bytes[PAGE..].as_ptr() as usize, boundary);
    let instruction = Decoder::with_ip(64, &bytes[PAGE - 2..], 0x1000, DecoderOptions::NONE).decode();
    assert_eq!((instruction.mnemonic(), instruction.len(), instruction.next_ip()), (Mnemonic::Mov, 5, 0x1005));
}
