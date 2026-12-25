//! A PE image whose section headers all give a VirtualSize of 0, as Watcom's linker writes them,
//! loads with the sizes Windows gives its sections.

use recore::image::Image;

const BASE: u64 = 0x400000;

/// A 32-bit image with code that calls the one function it imports, and a `.bss`. The fields
/// left out are zero, each section's VirtualSize among them.
fn image() -> Vec<u8> {
    let mut data = vec![0; 0x600];
    let mut put = |at: usize, bytes: &[u8]| data[at..at + bytes.len()].copy_from_slice(bytes);
    let word = |value: u32| value.to_le_bytes();
    put(0, b"MZ");
    put(0x3C, &word(0x40));
    put(0x40, b"PE\0\0");
    put(0x44, &[0x4C, 0x01, 3, 0]); // i386, three sections
    put(0x54, &[0xE0, 0, 0x02, 0x01]); // the optional header's size, and that the file is a program
    // The optional header: its magic, the entry, the base, the alignments, the sizes of the image
    // and of the headers, and 16 data directories, of which the second is the imports.
    for (at, value) in [(0, 0x10B), (0x10, 0x1000), (0x1C, BASE as u32), (0x20, 0x1000), (0x24, 0x200), (0x38, 0x4000), (0x3C, 0x200), (0x5C, 16), (0x68, 0x2000), (0x6C, 0x28)] {
        put(0x58 + at, &word(value));
    }
    // Name, address, SizeOfRawData, PointerToRawData, characteristics.
    let sections = [(b"BEGTEXT\0", 0x1000, 0x200, 0x200, 0x6000_0020), (b".idata\0\0", 0x2000, 0x200, 0x400, 0xC000_0040), (b".bss\0\0\0\0", 0x3000, 0x800, 0, 0xC000_0080u32)];
    for (index, (name, addr, size, offset, flags)) in sections.into_iter().enumerate() {
        let at = 0x138 + 40 * index;
        put(at, name);
        put(at + 12, &word(addr));
        put(at + 16, &word(size));
        put(at + 20, &word(offset));
        put(at + 36, &word(flags));
    }
    put(0x200, &[0xFF, 0x15, 0x28, 0x20, 0x40, 0x00, 0xC3]); // call [0x402028]; ret
    // The import descriptor, the end of the list, then the address table, whose one entry
    // points at the name after a hint of two bytes.
    put(0x40C, &word(0x2040));
    put(0x410, &word(0x2028));
    put(0x428, &word(0x2050));
    put(0x440, b"KERNEL32.dll");
    put(0x452, b"GetVersion");
    data
}

#[test]
fn sections_without_a_virtual_size_take_their_size_from_the_file() {
    let image = Image::parse("unsized".into(), image()).unwrap();

    let sections: Vec<_> = image.sections.iter().map(|section| (section.name.as_str(), section.addr, section.data.len())).collect();
    assert_eq!(sections, [("BEGTEXT", BASE + 0x1000, 0x200), (".idata", BASE + 0x2000, 0x200)]);
    assert_eq!(image.zero_filled, [(BASE + 0x3000, BASE + 0x3800)]);
    let analysis = recore::analyze(&image);
    let imports: Vec<_> = analysis.imports.iter().map(|import| (import.slot, import.name.as_str())).collect();
    assert_eq!(imports, [(BASE + 0x2028, "GetVersion")]);
}
