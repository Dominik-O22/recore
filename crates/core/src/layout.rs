//! A raw image: bytes that come in no container, with a layout file that says where they load.
//!
//! The layout is a TOML file beside the bytes. It names the machine, the addresses execution
//! starts at, and each stretch of a file to load:
//!
//! ```toml
//! machine = "x86-64"
//! entry = [0x401000]
//!
//! [[region]]
//! file = "firmware.bin"
//! offset = 0x200
//! length = 0x8000
//! address = 0x401000
//! executable = true
//! ```
//!
//! Banked code names the addresses every bank shares, and the byte patterns of the trampolines
//! that reach a function in another bank. A region of bank N loads at `N << 16 | address`:
//!
//! ```toml
//! [banking]
//! common = [[0x0000, 0x6000], [0xfe00, 0x10000]]
//!
//! [[banking.trampoline]]
//! # Bytes in hex. `hh ll` is the target, `ss ss` the address of a stub, `..` any byte.
//! entry = "90 hh ll 02 ss ss"
//! stub = "e5 30 54 07 23 23 c0 e0 74 5f c0 e0 c0 82 c0 83 02 5f .."
//! ```
//!
//! That is a table of entries in the common code, one per function, each of which goes on to
//! the stub of the function's bank. The image names each stub `bank_switch_N` and each table
//! `bank_trampolines`. Where the caller itself names the bank and calls the one
//! stub there is, the pattern is that of the call, with `bb` for the bank:
//!
//! ```toml
//! [[banking.trampoline]]
//! call = "78 ll 79 hh 7a bb 12 ss ss"
//! stub = "c0 b1 c8 c0 e0 e9 c0 e0 ea 54 0f 53 b1 f0 42 b1 c8 22"
//! ```
//!
//! `names = "chip.toml"` beside `machine` names a file that says what the hardware's addresses
//! are called, see [`crate::hardware`].
//!
//! A layout can leave open what is not yet known of a banked image, for [`crate::sweep`] to
//! find: which bank a region is, written `bank = "?"` with the 16-bit address its bytes start
//! at as its `address`, the `common` ranges, and the trampolines.
//!
//! `compiler = "sdcc"` at the top says what built the code, where that decides how functions
//! are called. An 8051 image without it is taken as built by Keil's C51.
//!
//! A Cortex-M (`machine = "cortex-m"`) needs no `entry`: its vector table names the reset
//! handler and the handlers of the exceptions and interrupts. The table starts the lowest
//! executable region unless `vectors` gives its address, as `vectors = 0x10000100` does for an
//! RP2040's, which follows the boot code. It is loaded as data, apart from the code around it.
//! `vectors = "none"` says the image has none, and `entry` names where execution starts.
//!
//! [`Image::load`] takes a layout wherever it takes an executable.
//!
//! An arm64 Linux kernel's raw `Image` needs no layout: its own symbol table, kallsyms, says where
//! it loads and which of it is code, see [`kernel`].

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rustc_hash::FxHashMap;
use serde::Deserialize;

use crate::image::{Banking, Compiler, Format, Image, Machine, Section};
use crate::kallsyms::Symbol;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout {
    pub(crate) machine: Machine,
    /// Where execution starts: the reset address first, then any other the hardware enters.
    /// The interrupt vectors of an 8051 that jump to a handler need no listing: see
    /// [`crate::i8051::interrupt_vectors`]. Nor does a Cortex-M's vector table, see
    /// [`crate::thumb::vector_table`], after which these are further entries.
    #[serde(default)]
    pub(crate) entry: Vec<u64>,
    /// Where a Cortex-M's vector table is, if not at the start of its lowest executable region.
    pub(crate) vectors: Option<Vectors>,
    pub(crate) region: Vec<Region>,
    pub(crate) banking: Option<BankingLayout>,
    /// A file of names for the hardware's addresses, relative to the layout file: see
    /// [`crate::hardware`].
    pub(crate) names: Option<PathBuf>,
    /// What built the code, `"keil"` or `"sdcc"`, for a machine whose compilers disagree on
    /// how a function is called.
    pub(crate) compiler: Option<Compiler>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Region {
    /// Relative to the layout file.
    pub(crate) file: PathBuf,
    pub(crate) offset: u64,
    pub(crate) length: u64,
    /// Where the bytes load. For a region whose bank is open, the 16-bit address they start at.
    pub(crate) address: u64,
    pub(crate) bank: Option<OpenBank>,
    #[serde(default)]
    pub(crate) executable: bool,
    #[serde(default)]
    pub(crate) writable: bool,
    /// The section's name, which is the file's name and the offset when the layout gives none.
    pub(crate) name: Option<String>,
}

/// Where a Cortex-M's vector table is: at an address, or `"none"`.
#[derive(Deserialize, Clone, Copy)]
#[serde(untagged)]
pub(crate) enum Vectors {
    At(u64),
    None(NoVectors),
}

#[derive(Deserialize, Clone, Copy)]
pub(crate) enum NoVectors {
    #[serde(rename = "none")]
    None,
}

/// What a layout writes for the bank of a region when it does not know it.
#[derive(Deserialize, Clone, Copy)]
pub(crate) enum OpenBank {
    #[serde(rename = "?")]
    Unknown,
}

impl Region {
    /// The section that `data`, which lies `skip` bytes into the region, makes at `addr`.
    pub(crate) fn section(&self, skip: u64, addr: u64, data: &[u8]) -> Section {
        let offset = self.offset + skip;
        let name = self.name.clone().unwrap_or_else(|| format!("{}+{offset:#x}", self.file.display()));
        Section { name, addr, data: data.to_vec(), file_offset: Some(offset), executable: self.executable, writable: self.writable }
    }
}

#[derive(Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct BankingLayout {
    /// `[start, end)` of the 16-bit addresses that are the same in every bank. None when the
    /// layout leaves them open.
    #[serde(default)]
    pub(crate) common: Vec<(u16, u32)>,
    /// None when the layout leaves them open as well.
    #[serde(default)]
    pub(crate) trampoline: Vec<Trampoline>,
}

/// What Keil's stub does to the masked bank bits before it pushes them, which turns them into the
/// offset of `?B_SWITCHn` in its page: nothing, `RL A` or `RR A` once or twice, `SWAP A`, or
/// `SWAP A` and a rotate. Which one depends on `?B_FIRSTBIT`, the bit of the port or latch the
/// bank number starts at, and on how far apart the switch routines are (4, 8 or 16 bytes, by
/// `?B_MODE`, RTX-51 and the number of banks); these eight are every rotation of a byte.
const KEIL_SHIFTS: [&str; 8] = ["", "23", "23 23", "03", "03 03", "c4", "c4 23", "c4 03"];

/// The trampolines of the compilers recore knows, by what to call each and as a layout writes
/// it, for an image whose layout names none. Several under one name are forms of one scheme, of
/// which an image has one.
///
/// Keil's are the table its linker builds for version 2 of `L51_BANK.A51`. An entry is `MOV
/// DPTR, #function; LJMP ?B_BANKn`; a table whose entries jump with `AJMP` is not matched. With
/// the bank in port bits or an XDATA latch (`?B_MODE` 0 and 1), `?B_BANKn` loads the current
/// bank, masks it, shifts it in one of [`KEIL_SHIFTS`], and pushes it and the page of the
/// routines that switch back. With switch code of the user's (`?B_MODE` 4) it pushes the current
/// bank as it is, and the code that switches follows. The addresses vary from one program to
/// the next. A stub the user has edited beyond those settings needs a pattern in the layout.
pub(crate) fn schemes() -> Vec<(&'static str, String)> {
    const KEIL_ENTRY: &str = "entry = \"90 hh ll 02 ss ss\"";
    let shifted = KEIL_SHIFTS.iter().map(|shift| ("Keil C51 bank table", format!("{KEIL_ENTRY}\nstub = \"e5 .. 54 .. {shift} c0 e0 74 .. c0 e0 c0 82 c0 83 02 .. ..\"\n")));
    let fixed = [
        ("Keil C51 bank table with user switch code", format!("{KEIL_ENTRY}\nstub = \"c0 .. 74 .. c0 e0 c0 82 c0 83 75 .. ..\"\n")),
        ("SDCC __sdcc_banked_call", "call = \"78 ll 79 hh 7a bb 12 ss ss\"\nstub = \"c0 b1 c8 c0 e0 e9 c0 e0 ea 54 0f 53 b1 f0 42 b1 c8 22\"\n".to_string()),
    ];
    shifted.chain(fixed).collect()
}

/// How code reaches a function in another bank: through bytes that name the function and go on
/// to a stub, which switches to the function's bank. They say which bank with `bb`. Without
/// it there is one stub per bank, and in address order they select bank 0, bank 1 and so on.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Trampoline {
    /// An entry in the common code, which other code jumps to or calls in place of the function.
    entry: Option<Pattern>,
    /// A call in any code: the instructions that name the function, then the one whose
    /// operand is the stub's address, which is where the function is called.
    call: Option<Pattern>,
    stub: Pattern,
}

impl Trampoline {
    /// Whether the stub is anywhere in `bytes`.
    pub(crate) fn has_stub(&self, bytes: &[u8]) -> bool {
        (0..bytes.len()).any(|at| self.stub.matches(&bytes[at..]).is_some())
    }
}

/// One byte of a pattern.
#[derive(Clone, Copy, PartialEq)]
enum Unit {
    Byte(u8),
    Any,
    /// The high and the low byte of the address of the function.
    TargetHigh,
    TargetLow,
    /// A byte of the address of the stub, high byte first.
    Stub,
    /// The number of the function's bank.
    Bank,
}

/// A run of bytes with places in it that vary, written as hex bytes and the placeholders `..`,
/// `hh`, `ll`, `ss` and `bb`.
#[derive(Deserialize, Clone)]
#[serde(try_from = "String")]
struct Pattern(Vec<Unit>);

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let word = |unit: &Unit| match unit {
            Unit::Byte(byte) => format!("{byte:02x}"),
            Unit::Any => "..".into(),
            Unit::TargetHigh => "hh".into(),
            Unit::TargetLow => "ll".into(),
            Unit::Stub => "ss".into(),
            Unit::Bank => "bb".into(),
        };
        f.write_str(&self.0.iter().map(word).collect::<Vec<_>>().join(" "))
    }
}

/// The trampoline as a layout writes it.
impl fmt::Display for Trampoline {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let patterns = [("entry", self.entry.as_ref()), ("call", self.call.as_ref()), ("stub", Some(&self.stub))];
        patterns.into_iter().filter_map(|(key, pattern)| Some((key, pattern?))).try_for_each(|(key, pattern)| writeln!(f, "{key} = \"{pattern}\""))
    }
}

impl TryFrom<String> for Pattern {
    type Error = anyhow::Error;

    fn try_from(text: String) -> Result<Pattern> {
        let unit = |word: &str| match word {
            ".." => Ok(Unit::Any),
            "hh" => Ok(Unit::TargetHigh),
            "ll" => Ok(Unit::TargetLow),
            "ss" => Ok(Unit::Stub),
            "bb" => Ok(Unit::Bank),
            byte if byte.len() == 2 && byte.chars().all(|c| c.is_ascii_hexdigit()) => Ok(Unit::Byte(u8::from_str_radix(byte, 16)?)),
            other => anyhow::bail!("`{other}` in the pattern `{text}` is not a byte"),
        };
        Ok(Pattern(text.split_whitespace().map(unit).collect::<Result<_>>()?))
    }
}

/// What the placeholders of a pattern stand for where it matches.
#[derive(Default)]
struct Match {
    target: u16,
    stub: u16,
    bank: Option<u8>,
}

impl Pattern {
    fn count(&self, unit: Unit) -> usize {
        self.0.iter().filter(|&&other| other == unit).count()
    }

    /// Matches the pattern against the start of `bytes`.
    fn matches(&self, bytes: &[u8]) -> Option<Match> {
        let mut found = Match::default();
        for (&unit, &byte) in self.0.iter().zip(bytes.get(..self.0.len())?) {
            match unit {
                Unit::Byte(expected) if expected != byte => return None,
                Unit::Byte(_) | Unit::Any => {}
                Unit::TargetHigh => found.target |= u16::from(byte) << 8,
                Unit::TargetLow => found.target |= u16::from(byte),
                Unit::Stub => found.stub = found.stub << 8 | u16::from(byte),
                Unit::Bank => found.bank = Some(byte),
            }
        }
        Some(found)
    }
}

impl BankingLayout {
    /// Finds the trampolines in the common code of `sections`, which are sorted by address,
    /// and names the code that is their machinery: each table of entries and each stub.
    pub(crate) fn resolve(&self, sections: &[Section]) -> Result<(Banking, Vec<(u64, String)>)> {
        let mut banking = Banking { common: self.common.iter().map(|&(start, end)| (u64::from(start), u64::from(end))).collect(), ..Banking::default() };
        banking.common.sort_unstable();
        // Every place a pattern can match: each common address with the bytes from there on.
        let places = || {
            let common = sections.iter().flat_map(|section| banking.common.iter().map(move |&(start, end)| (section, start.max(section.addr), end.min(section.end()))));
            common.flat_map(|(section, start, end)| (start..end).map(move |addr| (addr, &section.data[(addr - section.addr) as usize..(end - section.addr) as usize])))
        };
        let (mut trampolines, mut calls) = (FxHashMap::default(), FxHashMap::default());
        let (mut tables, mut names) = (Vec::new(), Vec::new());
        for trampoline in &self.trampoline {
            let Trampoline { entry, call, stub } = trampoline;
            let pattern = match (entry, call) {
                (Some(pattern), None) | (None, Some(pattern)) => pattern,
                _ => anyhow::bail!("a trampoline is either an `entry` or a `call`"),
            };
            let placeholders = |pattern: &Pattern| [Unit::TargetHigh, Unit::TargetLow, Unit::Stub, Unit::Bank].map(|unit| pattern.count(unit));
            ensure!(matches!(placeholders(pattern), [1, 1, 2, 0 | 1]), "a trampoline names its target with `hh ll`, its stub with `ss ss`, and its bank with `bb` if at all");
            ensure!(placeholders(stub) == [0; 4] && !stub.0.is_empty(), "a trampoline stub is bytes and `..` only");
            let bank_of: FxHashMap<u64, u64> = places().filter(|(_, bytes)| stub.matches(bytes).is_some()).map(|(addr, _)| addr).zip(0..).collect();
            let reached = |bytes: &[u8]| {
                let found = pattern.matches(bytes)?;
                let bank = *bank_of.get(&u64::from(found.stub))?;
                Some(banking.address(found.bank.map_or(bank, u64::from), found.target))
            };
            // A stub that the caller tells the bank switches to any; otherwise to its own.
            names.extend(bank_of.iter().map(|(&stub, bank)| (stub, if pattern.count(Unit::Bank) == 1 { "bank_switch".to_string() } else { format!("bank_switch_{bank}") })));
            if entry.is_some() {
                let found: Vec<(u64, u64)> = places().filter_map(|(addr, bytes)| Some((addr, reached(bytes)?))).collect();
                // `places` goes up through the addresses, so entries back to back follow each other.
                for &(addr, _) in &found {
                    match tables.last_mut() {
                        Some((_, end)) if *end == addr => *end += pattern.0.len() as u64,
                        _ => tables.push((addr, addr + pattern.0.len() as u64)),
                    }
                }
                trampolines.extend(found);
            } else {
                // The instruction that calls is the one before the stub's address.
                let call = pattern.0.iter().position(|&unit| unit == Unit::Stub).and_then(|stub| stub.checked_sub(1)).context("a call names its stub after an instruction")?;
                let anywhere = sections.iter().filter(|section| section.executable).flat_map(|section| (0..section.data.len()).map(move |offset| (section.addr + offset as u64, &section.data[offset..])));
                calls.extend(anywhere.filter_map(|(addr, bytes)| Some((addr + call as u64, reached(bytes)?))));
            }
        }
        tables.sort_unstable();
        names.extend(tables.iter().map(|&(start, _)| (start, "bank_trampolines".to_string())));
        names.sort_unstable();
        (banking.trampolines, banking.calls, banking.tables) = (trampolines, calls, tables);
        Ok((banking, names))
    }
}

/// Whether `path` names a layout and not an executable.
pub fn is_layout(path: &Path) -> bool {
    path.extension().is_some_and(|extension| extension == "toml")
}

impl Layout {
    pub(crate) fn read(path: &Path) -> Result<Layout> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {path:?}"))?;
        let layout: Layout = toml::from_str(&text).with_context(|| format!("reading the layout {path:?}"))?;
        layout.check().with_context(|| format!("in the layout {path:?}"))?;
        Ok(layout)
    }

    /// Checks what the format cannot: that each region fits where it loads, and each common
    /// range is a range of 16-bit addresses.
    fn check(&self) -> Result<()> {
        for region in &self.region {
            let end = region.address.checked_add(region.length).with_context(|| format!("the region at offset {:#x} runs past the end of the address space", region.offset))?;
            if self.machine == Machine::I8051 {
                // Code is at `bank << 16 | address`, below the other spaces.
                ensure!(end <= crate::i8051::XDATA, "the region at offset {:#x} runs past the 8051's code space, which ends at {:#x}", region.offset, crate::i8051::XDATA);
                ensure!((region.address & 0xFFFF) + region.length <= 0x1_0000, "the region at offset {:#x} runs past the 64 KB of its bank", region.offset);
            }
            ensure!(self.machine != Machine::Thumb || end <= 1 << 32, "the region at offset {:#x} runs past a Cortex-M's 4 GB of addresses", region.offset);
        }
        for &(start, end) in self.banking.iter().flat_map(|banking| &banking.common) {
            ensure!(u32::from(start) < end && end <= 0x1_0000, "the common range [{start:#x}, {end:#x}] is no range of 16-bit addresses");
        }
        Ok(())
    }

    /// The bytes of each region, read from the files beside the layout at `path`.
    pub(crate) fn bytes(&self, path: &Path) -> Result<Vec<Vec<u8>>> {
        let mut files: FxHashMap<&Path, Vec<u8>> = FxHashMap::default();
        let mut bytes = Vec::new();
        for region in &self.region {
            if !files.contains_key(region.file.as_path()) {
                let file = path.with_file_name(&region.file);
                files.insert(&region.file, std::fs::read(&file).with_context(|| format!("reading {file:?}"))?);
            }
            let data = usize::try_from(region.offset)
                .ok()
                .zip(usize::try_from(region.length).ok())
                .and_then(|(offset, length)| files[region.file.as_path()].get(offset..offset.checked_add(length)?))
                .with_context(|| format!("{:?} has no {:#x} bytes at {:#x}", region.file, region.length, region.offset))?;
            bytes.push(data.to_vec());
        }
        Ok(bytes)
    }

    /// The image `sections` make, called `name`, with the trampolines `banking` describes.
    pub(crate) fn image(&self, name: String, mut sections: Vec<Section>, banking: Option<&BankingLayout>) -> Result<Image> {
        for &addr in &self.entry {
            ensure!(sections.iter().any(|section| section.contains(addr)), "the entry point {addr:#x} is in no region");
        }
        sections.sort_by_key(|section| section.addr);
        let handlers = match (self.machine, self.vectors) {
            (Machine::Thumb, Some(Vectors::None(_))) => Vec::new(),
            (Machine::Thumb, at) => {
                let at = match at {
                    Some(Vectors::At(addr)) => addr,
                    _ => sections.iter().find(|section| section.executable).context("a Cortex-M's vector table starts its lowest executable region, and there is none")?.addr,
                };
                split_vector_table(&mut sections, at)?
            }
            (_, vectors) => {
                ensure!(vectors.is_none(), "only a Cortex-M has a vector table");
                Vec::new()
            }
        };
        let entries: Vec<u64> = handlers.iter().chain(&self.entry).copied().collect();
        let (&entry, vectors) = entries.split_first().context("the layout names no entry point")?;
        for pair in sections.windows(2) {
            ensure!(pair[0].end() <= pair[1].addr, "the regions `{}` and `{}` overlap", pair[0].name, pair[1].name);
        }

        let (banking, machinery) = banking.map(|banking| banking.resolve(&sections)).transpose()?.unwrap_or_default();
        // A trampoline exists for each function that another bank calls. Nothing calls a stub
        // that discovery sees, since a call through one counts as a call of the function.
        let mut exports = vectors.to_vec();
        exports.extend(banking.trampolines.values().chain(banking.calls.values()));
        exports.extend(machinery.iter().map(|&(addr, _)| addr).filter(|addr| banking.tables.binary_search_by_key(addr, |&(start, _)| start).is_err()));
        // An 8051 is entered at its interrupt vectors, which the image itself shows.
        if let Some(low) = sections.first().filter(|section| self.machine == Machine::I8051 && section.addr == 0 && section.executable) {
            exports.extend(crate::i8051::interrupt_vectors(&low.data));
        }
        exports.sort_unstable();
        exports.dedup();
        let zero_filled = match self.machine {
            Machine::I8051 => crate::i8051::memory(),
            Machine::Thumb => crate::thumb::memory(&sections),
            _ => Vec::new(),
        };

        let mut image = Image {
            name,
            format: Format::Raw,
            machine: self.machine,
            base: 0,
            branch_targets_marked: false,
            entry,
            init_and_fini: Vec::new(),
            sections,
            zero_filled,
            import_slots: FxHashMap::default(),
            own_slots: Vec::new(),
            exports,
            symbol_names: machinery.into_iter().collect(),
            claimed_functions: Vec::new(),
            frames: Vec::new(),
            relative_targets: Vec::new(),
            got: None,
            position_independent: false,
            relocations_stripped: false,
            version_resource: None,
            // An 8051 reads its constants and its switch tables from the code space, a Cortex-M
            // its literal pools and switch tables from among its code.
            data_in_code: matches!(self.machine, Machine::I8051 | Machine::Thumb),
            frames_merge: false,
            symbol_extents: Vec::new(),
            banking,
            compiler: self.compiler,
            kernel_module: false,
            kernel_image: false,
            instruction_sets: Vec::new(),
            marked_data: Vec::new(),
            patched_code: Vec::new(),
            jump_labels: Vec::new(),
            replacement_code: Vec::new(),
            bug_traps: Vec::new(),
            il2cpp: None,
        };
        // A raw image may be a kernel's, which has no sections to name its tables, but whose
        // code says where its kCFI hashes are.
        crate::kernel::read(&mut image);
        Ok(image)
    }
}

/// Takes the vector table of a Cortex-M at `at` out of the code, as a section of data of its own
/// between the code before it and the code after it, and returns the handlers it names, reset
/// first.
fn split_vector_table(sections: &mut Vec<Section>, at: u64) -> Result<Vec<u64>> {
    let index = sections.iter().position(|section| section.contains(at)).with_context(|| format!("the vector table at {at:#x} is in no region"))?;
    let start = (at - sections[index].addr) as usize;
    let is_code = |addr: u64| sections.iter().any(|section| section.executable && section.contains(addr));
    let (length, handlers) = crate::thumb::vector_table(&sections[index].data[start..], is_code);
    ensure!(!handlers.is_empty(), "the vector table at {at:#x} names no handler after the stack pointer");
    let region = &sections[index];
    if region.executable {
        let end = start + length as usize;
        let piece = |name: &str, from: usize, to: usize, executable: bool| Section {
            name: name.to_string(),
            addr: region.addr + from as u64,
            data: region.data[from..to].to_vec(),
            file_offset: region.file_offset.map(|offset| offset + from as u64),
            executable,
            writable: region.writable,
        };
        let before = (start > 0).then(|| piece(&region.name, 0, start, true));
        let pieces: Vec<Section> = before.into_iter().chain([piece("vectors", start, end, false), piece(&region.name, end, region.data.len(), true)]).collect();
        sections.splice(index..=index, pieces);
    }
    let mut unique = Vec::new();
    for handler in handlers {
        if !unique.contains(&handler) {
            unique.push(handler);
        }
    }
    Ok(unique)
}

/// Loads the image the layout at `path` describes.
pub fn load(path: &Path) -> Result<Image> {
    let layout = Layout::read(path)?;
    let open = layout.region.iter().any(|region| region.bank.is_some()) || layout.banking.as_ref().is_some_and(|banking| banking.common.is_empty());
    ensure!(!open, "the layout {path:?} leaves banks or the common ranges open: `recore sweep` finds them and writes a layout that says");
    let sections = layout.region.iter().zip(layout.bytes(path)?).map(|(region, data)| region.section(0, region.address, &data)).collect();
    let mut image = layout.image(path.file_stem().unwrap_or_default().to_string_lossy().into_owned(), sections, layout.banking.as_ref())?;
    image.symbol_names.extend(crate::hardware::names(layout.machine, layout.names.as_ref().map(|names| path.with_file_name(names)).as_deref())?);
    Ok(image)
}

/// The pairs of symbols that bound an arm64 kernel's code: its text, the text it runs once while
/// it boots, and its exit text. Each pair `__*_text_start` and `__*_text_end` bounds code too, as
/// the trampolines and the identity-mapped code that 6.12 keeps among its read-only data.
const KERNEL_CODE: [(&str, &str); 3] = [("_text", "_etext"), ("_sinittext", "_einittext"), ("__exittext_begin", "__exittext_end")];

/// The data a kernel only reads, `.rodata`, by the symbols that bound it. All other data is
/// taken as written, since a wrong constant is worse than a missed one.
const KERNEL_READ_ONLY: (&str, &str) = ("__start_rodata", "__end_rodata");

/// What the kernel writes while it boots and protects afterwards, among its `.rodata`.
const KERNEL_RO_AFTER_INIT: (&str, &str) = ("__start_ro_after_init", "__end_ro_after_init");

/// The tables [`crate::kernel`] reads, the unwind tables that Android's 6.1 and 6.12 keep for
/// the code that patches their shadow call stack, and the kernel's BTF, which the decompiler
/// reads, by the symbols that bound each and the section an ELF file keeps it in.
const KERNEL_TABLES: [(&str, &str, &str); 6] = [
    ("__alt_instructions", "__alt_instructions_end", ".altinstructions"),
    ("__start___bug_table", "__stop___bug_table", "__bug_table"),
    ("__start___jump_table", "__stop___jump_table", "__jump_table"),
    ("__eh_frame_start", "__eh_frame_end", ".eh_frame"),
    ("__pi___eh_frame_start", "__pi___eh_frame_end", ".eh_frame"),
    ("__start_BTF", "__stop_BTF", ".BTF"),
];

/// The symbols of an arm64 Linux kernel's raw `Image`, which [`crate::kernel::is_raw_image`]
/// tells, from its kallsyms, but for mapping symbols. None where it has no kallsyms that holds
/// together, and the file is read as any other: by the PE header of its EFI stub, if it has one.
pub(crate) fn kallsyms(data: &[u8]) -> Option<Vec<Symbol>> {
    let _phase = crate::phase::scope("load/kallsyms");
    let mut symbols = crate::kallsyms::read(data)?;
    // A mapping symbol, such as `$x` or `$d` with the prefix of the kernel's code that runs at its
    // physical address, `__pi_`, names no function.
    symbols.retain(|symbol| !symbol.name.contains('$'));
    Some(symbols)
}

/// Loads an arm64 Linux kernel's raw `Image` with no layout, by its kallsyms `symbols`, which
/// say where it loads, which of it is code, and the name and start of each function.
pub(crate) fn kernel(name: String, data: Vec<u8>, symbols: Vec<Symbol>) -> Result<Image> {
    // The symbols start at `_text`, the image's first byte, and the image ends below 2^64.
    let base = symbols[0].addr;
    let end = base + data.len() as u64;
    // The image's size, which takes in what the kernel zeroes past the end of the file.
    let size = data.get(0x10..0x18).map_or(0, |bytes| u64::from_le_bytes(bytes.try_into().unwrap()));
    let sections = kernel_sections(&data, base, &symbols);
    let layout = Layout { machine: Machine::Aarch64, entry: vec![base], vectors: None, region: Vec::new(), banking: None, names: None, compiler: None };
    let mut image = layout.image(name, sections, None)?;
    if let Some(stop) = base.checked_add(size).filter(|&stop| stop > end) {
        image.zero_filled = vec![(end, stop)];
    }
    if let Some(frames) = image.sections.iter().find(|section| section.name == ".eh_frame") {
        image.frames = crate::image::parse_frames(&frames.data, frames.addr);
    }
    image.exports = symbols.iter().filter(|symbol| symbol.is_text() && image.is_code(symbol.addr)).map(|symbol| symbol.addr).collect();
    image.exports.dedup();
    // Of the names at an address, the kernel prints the first.
    for Symbol { addr, name, .. } in symbols {
        image.symbol_names.entry(addr).or_insert(name);
    }
    Ok(image)
}

/// The sections of a kernel's image that loads at `base`, cut where its `symbols` say its code,
/// the data it only reads and the tables [`crate::kernel`] reads start and end.
fn kernel_sections(data: &[u8], base: u64, symbols: &[Symbol]) -> Vec<Section> {
    let mut at: FxHashMap<&str, u64> = FxHashMap::default();
    for symbol in symbols {
        at.entry(&symbol.name).or_insert(symbol.addr);
    }
    let range = |(start, stop): (&str, &str)| Some((*at.get(start)?, *at.get(stop)?)).filter(|(start, stop)| start < stop);
    let marked = symbols.iter().filter_map(|symbol| {
        let stem = symbol.name.strip_prefix("__")?.strip_suffix("_text_start")?;
        range((&symbol.name, &format!("__{stem}_text_end")))
    });
    let code: Vec<(u64, u64)> = KERNEL_CODE.into_iter().filter_map(range).chain(marked).collect();
    let (read_only, after_init) = (range(KERNEL_READ_ONLY), range(KERNEL_RO_AFTER_INIT));
    let tables: Vec<((u64, u64), &str)> = KERNEL_TABLES.into_iter().filter_map(|(start, stop, name)| Some((range((start, stop))?, name))).collect();

    let end = base + data.len() as u64;
    let bounds = code.iter().chain(&read_only).chain(&after_init).chain(tables.iter().map(|(range, _)| range)).flat_map(|&(start, stop)| [start, stop]);
    let mut cuts: Vec<u64> = [base, end].into_iter().chain(bounds).map(|addr| addr.clamp(base, end)).collect();
    cuts.sort_unstable();
    cuts.dedup();
    // Each piece between two cuts, with the piece before it where both are alike.
    let mut pieces: Vec<(u64, u64, &str, bool, bool)> = Vec::new();
    for pair in cuts.windows(2) {
        let (from, to) = (pair[0], pair[1]);
        let holds = |&(start, stop): &(u64, u64)| start <= from && from < stop;
        let executable = code.iter().any(holds);
        // With no `__start_rodata` and `__end_rodata` all data is taken as written, and the
        // decompiler prints a string literal as its address. No kernel is known to lack them.
        let writable = !executable && !(read_only.as_ref().is_some_and(holds) && !after_init.as_ref().is_some_and(holds));
        let kind = if executable { ".text" } else if writable { ".data" } else { ".rodata" };
        let name = tables.iter().find(|(range, _)| holds(range)).map_or(kind, |&(_, name)| name);
        match pieces.last_mut() {
            Some(last) if (last.2, last.3, last.4) == (name, executable, writable) => last.1 = to,
            _ => pieces.push((from, to, name, executable, writable)),
        }
    }
    pieces
        .into_iter()
        .map(|(from, to, name, executable, writable)| {
            let (start, stop) = ((from - base) as usize, (to - base) as usize);
            Section { name: name.into(), addr: from, data: data[start..stop].to_vec(), file_offset: Some(start as u64), executable, writable }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The PE file of an arm64 kernel's EFI stub, as the kernel's build lays it out: its headers
    /// in the first 4 KiB, then `code` as `.text` at the address of its offset in the file, which
    /// is where execution starts. Also where its NT headers start.
    fn efi_stub(code: &[u8]) -> (Vec<u8>, usize) {
        use object::pe;
        use object::write::pe::{NtHeaders, Writer};
        let mut data = Vec::new();
        let mut writer = Writer::new(true, 0x1000, 0x1000, &mut data);
        writer.reserve_dos_header();
        writer.reserve_nt_headers(0);
        writer.reserve_section_headers(1);
        let text = writer.reserve_text_section(code.len() as u32);
        assert_eq!((text.file_offset, text.virtual_address), (0x1000, 0x1000));
        let nt_headers = writer.nt_headers_offset() as usize;
        writer.write_empty_dos_header().unwrap();
        writer.write_nt_headers(NtHeaders {
            machine: pe::IMAGE_FILE_MACHINE_ARM64,
            time_date_stamp: 0,
            characteristics: pe::IMAGE_FILE_EXECUTABLE_IMAGE,
            major_linker_version: 0,
            minor_linker_version: 0,
            address_of_entry_point: text.virtual_address,
            image_base: 0,
            major_operating_system_version: 0,
            minor_operating_system_version: 0,
            major_image_version: 0,
            minor_image_version: 0,
            major_subsystem_version: 0,
            minor_subsystem_version: 0,
            subsystem: pe::IMAGE_SUBSYSTEM_EFI_APPLICATION,
            dll_characteristics: pe::DllFlags::default(),
            size_of_stack_reserve: 0,
            size_of_stack_commit: 0,
            size_of_heap_reserve: 0,
            size_of_heap_commit: 0,
        });
        writer.write_section_headers();
        writer.write_section(text.file_offset, code);
        (data, nt_headers)
    }

    /// A kernel's raw image as a phone boots it: the image header among the EFI stub's DOS
    /// header, the stub's PE header, two functions and kallsyms, which say where it loads, what
    /// is code, what is data it only reads, and what the functions and a global are called.
    #[test]
    fn a_kernel_image_loads_where_its_kallsyms_say() {
        use crate::kallsyms::tests::{Order, kallsyms};
        const TEXT: u64 = 0xffff_ffc0_8000_0000;
        let symbols = [
            (TEXT, "T_text"),
            (TEXT + 0x1040, "Tfirst"),
            (TEXT + 0x1048, "tsecond"),
            (TEXT + 0x1100, "T_etext"),
            (TEXT + 0x1100, "D__start_rodata"),
            (TEXT + 0x1200, "D__start___bug_table"),
            (TEXT + 0x120c, "D__stop___bug_table"),
            (TEXT + 0x1c00, "D__start_ro_after_init"),
            (TEXT + 0x1c10, "D__end_ro_after_init"),
            (TEXT + 0x1e00, "R__end_rodata"),
            (TEXT + 0x2000, "D_sdata"),
            (TEXT + 0x2000, "Dcounter"),
            (TEXT + 0x2010, "D_edata"),
        ];
        // What follows the stub's headers, from 0x1000.
        let mut code = vec![0; 0x2000];
        // first: `ret`. second: `bl first`, `ret`.
        for (at, word) in [(0x40, 0xd65f_03c0u32), (0x48, 0x97ff_fffe), (0x4c, 0xd65f_03c0)] {
            code[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        let table = kallsyms(&symbols, Order::OffsetsLast, 0);
        code[0x300..0x300 + table.len()].copy_from_slice(&table);
        let (mut data, nt_headers) = efi_stub(&code);
        assert_eq!(data.len(), 0x3000);
        // The image header shares the DOS header's bytes: its size, which takes in what the
        // kernel zeroes past the end of the file, and its magic.
        data[0x10..0x18].copy_from_slice(&0x4000u64.to_le_bytes());
        data[0x38..0x3c].copy_from_slice(b"ARMd");

        let image = Image::parse("Image".into(), data.clone()).unwrap();
        let sections: Vec<(u64, u64, &str, bool, bool)> = image.sections.iter().map(|s| (s.addr, s.end(), s.name.as_str(), s.executable, s.writable)).collect();
        assert_eq!(
            sections,
            [
                (TEXT, TEXT + 0x1100, ".text", true, false),
                (TEXT + 0x1100, TEXT + 0x1200, ".rodata", false, false),
                (TEXT + 0x1200, TEXT + 0x120c, "__bug_table", false, false),
                (TEXT + 0x120c, TEXT + 0x1c00, ".rodata", false, false),
                (TEXT + 0x1c00, TEXT + 0x1c10, ".data", false, true),
                (TEXT + 0x1c10, TEXT + 0x1e00, ".rodata", false, false),
                (TEXT + 0x1e00, TEXT + 0x3000, ".data", false, true),
            ]
        );
        assert_eq!((image.format, image.entry, image.zero_filled.as_slice(), image.kernel_image), (Format::Raw, TEXT, &[(TEXT + 0x3000, TEXT + 0x4000)][..], true));
        assert_eq!(image.exports, [TEXT, TEXT + 0x1040, TEXT + 0x1048]);
        assert_eq!(image.symbol_names.get(&(TEXT + 0x2000)).map(String::as_str), Some("_sdata"));
        let analysis = crate::analyze(&image);
        let named: Vec<(u64, Option<&str>)> = analysis.functions.iter().map(|f| (f.addr, f.name.as_deref())).collect();
        assert!(named.contains(&(TEXT + 0x1040, Some("first"))) && named.contains(&(TEXT + 0x1048, Some("second"))), "{named:x?}");

        // With a token table that is not whole, it loads by the stub's PE header, at 0.
        let mut broken = data;
        let digits = broken.windows(4).position(|window| window == b"0\x001\x00").unwrap();
        broken[digits + 2] = b'x';
        let image = Image::parse("Image".into(), broken.clone()).unwrap();
        let sections: Vec<(u64, u64, &str)> = image.sections.iter().map(|s| (s.addr, s.end(), s.name.as_str())).collect();
        assert_eq!((image.format, image.entry, sections), (Format::Pe, 0x1000, vec![(0x1000, 0x3000, ".text")]));

        // With that header broken too, it fails with what to do, and with what `object` says of it.
        broken[nt_headers] ^= 1;
        let error = Image::parse("Image".into(), broken.clone()).err().unwrap().to_string();
        let stub = object::File::parse(&*broken).err().unwrap().to_string();
        assert!(error.contains("an arm64 Linux kernel `Image` with no kallsyms that holds together") && error.contains(&stub), "{error}");
    }

    #[test]
    fn an_entry_reaches_its_target_in_the_bank_its_stub_selects() {
        let layout: BankingLayout = toml::from_str(
            r#"
            common = [[0x0000, 0x0040]]
            [[trampoline]]
            entry = "90 hh ll 02 ss ss"
            stub = "e5 30 02 5f .."
            "#,
        )
        .unwrap();
        let mut code = Vec::new();
        // Stubs at 0x00 and 0x05, for bank 0 and bank 1.
        code.extend([0xE5, 0x30, 0x02, 0x5F, 0x00, 0xE5, 0x30, 0x02, 0x5F, 0x04]);
        // Entries at 0x0A, 0x10 and 0x16: to 0x8010 in bank 1, to 0x8010 in bank 0, and to the
        // common address 0x0020 by way of bank 1.
        code.extend([0x90, 0x80, 0x10, 0x02, 0x00, 0x05, 0x90, 0x80, 0x10, 0x02, 0x00, 0x00, 0x90, 0x00, 0x20, 0x02, 0x00, 0x05]);
        // The same bytes with a jump to something that is not a stub.
        code.extend([0x90, 0x80, 0x10, 0x02, 0x00, 0x06]);
        code.resize(0x9000, 0);
        // Outside the common range nothing is an entry.
        code[0x8000..0x8006].copy_from_slice(&[0x90, 0x80, 0x10, 0x02, 0x00, 0x05]);
        let section = Section { name: String::new(), addr: 0, data: code, file_offset: None, executable: true, writable: false };

        let (banking, names) = layout.resolve(&[section]).unwrap();
        let mut trampolines: Vec<(u64, u64)> = banking.trampolines.iter().map(|(&entry, &target)| (entry, target)).collect();
        trampolines.sort_unstable();
        assert_eq!(trampolines, [(0x0A, 0x1_8010), (0x10, 0x8010), (0x16, 0x0020)]);
        // The three entries are one table, and each stub is named for its bank.
        assert_eq!(banking.tables, [(0x0A, 0x1C)]);
        assert_eq!(names, [(0x00, "bank_switch_0".to_string()), (0x05, "bank_switch_1".to_string()), (0x0A, "bank_trampolines".to_string())]);
        // From bank 2: a call to an entry, to common code, and to code of its own.
        assert_eq!([banking.reach(0x2_9000, 0x000A), banking.reach(0x2_9000, 0x0030), banking.reach(0x2_9000, 0x9100)], [0x1_8010, 0x0030, 0x2_9100]);
    }

    #[test]
    fn a_call_reaches_its_target_in_the_bank_it_names() {
        let layout: BankingLayout = toml::from_str(
            r#"
            common = [[0x0000, 0x8000]]
            [[trampoline]]
            call = "78 ll 79 hh 7a bb 12 ss ss"
            stub = "c0 b1 22"
            "#,
        )
        .unwrap();
        // The stub at 0x10. At 0x20, a call of 0x9000 in bank 2; at 0x30, the same bytes with a
        // call of something else.
        let mut common = vec![0; 0x40];
        common[0x10..0x13].copy_from_slice(&[0xC0, 0xB1, 0x22]);
        common[0x20..0x29].copy_from_slice(&[0x78, 0x00, 0x79, 0x90, 0x7A, 0x02, 0x12, 0x00, 0x10]);
        common[0x30..0x39].copy_from_slice(&[0x78, 0x00, 0x79, 0x90, 0x7A, 0x02, 0x12, 0x00, 0x11]);
        // In bank 2 at 0x8000, a call of 0x8123 in bank 1, and of the common address 0x0123.
        let mut bank = vec![0x78, 0x23, 0x79, 0x81, 0x7A, 0x01, 0x12, 0x00, 0x10];
        bank.extend([0x78, 0x23, 0x79, 0x01, 0x7A, 0x01, 0x12, 0x00, 0x10]);
        let section = |addr, data| Section { name: String::new(), addr, data, file_offset: None, executable: true, writable: false };

        let (banking, names) = layout.resolve(&[section(0, common), section(0x2_8000, bank)]).unwrap();
        let mut calls: Vec<(u64, u64)> = banking.calls.iter().map(|(&call, &target)| (call, target)).collect();
        calls.sort_unstable();
        assert_eq!(calls, [(0x26, 0x2_9000), (0x2_8006, 0x1_8123), (0x2_800F, 0x0123)]);
        assert!(banking.trampolines.is_empty() && banking.tables.is_empty());
        assert_eq!(names, [(0x10, "bank_switch".to_string())]);
    }
}
