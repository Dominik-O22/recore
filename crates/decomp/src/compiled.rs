//! The prototype a kernel function was compiled with, from the one its source declares.
//!
//! BTF lists what the source declares. Clang drops an argument nothing reads, or one every caller
//! passes the same constant for, from a function whose callers it all sees, and keeps the
//! function's name: `binder_ioctl_write_read(filp, cmd, arg, thread)` may arrive as `x0` = filp,
//! `x1` = arg, `x2` = thread. The code then reads fewer argument registers than BTF lists, it has
//! callers and none passes the last of those, and no pointer reaches the function, since a call
//! through one passes what the source says.
//!
//! That says how many arguments are left and not which, so each register keeps the parameter that
//! every way to leave some out agrees on. The code rules ways out: a parameter read as 64 bits has
//! as many, a pointer that is read is read whole, and what is loaded from is a pointer. A register
//! that could hold either of two parameters gets no name, because a wrong one cannot be told from a
//! right one, and a type only where both have it.
//!
//! From Linux 6.5 a kernel's build has pahole, which makes its BTF, leave out a function whose
//! parameters do not arrive where its prototype says, where pahole is 1.25 or newer. What it still
//! lists has lost arguments only at its end. The kernel's embedded configuration has both versions.
//! pahole goes by name, so of a name that several functions have it says nothing of the others. It
//! also keeps a function that takes a struct by value, whatever it lost.
//!
//! A drop from a function that lists more arguments than fit in registers and still reads all
//! eight is not seen.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::io::Read;

use recore::Image;
use recore::arguments::{Access, accesses, Arguments, Registers, arguments, set_before};
use recore::image::Machine;
use recore::report::{Analysis, CallTarget};

use crate::prototypes::{self, Platform};
use crate::types::{Base, Function, Prototype, Type, TypeId, Types, UNKNOWN};

/// The registers integer and pointer arguments arrive in.
const REGISTERS: usize = 8;

/// How many functions are read to learn what becomes of the arguments one hands on. One whose
/// arguments go farther is taken to read them all.
const REACH: usize = 512;

/// The most calls to a function looked at.
const CALLERS: usize = 32;

/// Whether pahole left out of the BTF of the kernel `image` the functions that take other arguments
/// than their source lists. The configuration that a kernel built with `CONFIG_IKCONFIG` holds, a
/// gzip file after `IKCFG_ST`, says which pahole it had and which release it is. pahole does so only
/// when asked. Every release from 6.5 on asks. Of 5.15 and 6.1 only later point releases do, and
/// they are taken for ones that do not.
fn is_filtered(image: &Image) -> bool {
    /// Larger than any kernel's configuration.
    const LIMIT: u64 = 4 << 20;
    const PAHOLE: u32 = 125;
    const RELEASE: (u32, u32) = (6, 5);
    let mark = b"IKCFG_ST";
    let Some(packed) = image.sections.iter().find_map(|section| Some(&section.data[memchr::memmem::find(&section.data, mark)? + mark.len()..])) else { return false };
    let mut config = String::new();
    if flate2::read::GzDecoder::new(packed).take(LIMIT).read_to_string(&mut config).is_err() {
        return false;
    }
    let pahole = config.lines().find_map(|line| line.strip_prefix("CONFIG_PAHOLE_VERSION=")?.parse().ok());
    // `# Linux/arm64 6.12.23 Kernel Configuration`
    let release = config.lines().find_map(|line| {
        let mut numbers = line.strip_prefix("# Linux/")?.split(' ').nth(1)?.split('.').map(str::parse);
        Some((numbers.next()?.ok()?, numbers.next()?.ok()?))
    });
    pahole.is_some_and(|version: u32| version >= PAHOLE) && release.is_some_and(|release: (u32, u32)| release >= RELEASE)
}

/// The first `count` registers.
fn first(count: usize) -> Registers {
    ((1u32 << count) - 1) as Registers
}

/// How many arguments it takes for `registers` to hold some of them: those before the last one
/// are there whether anything uses them or not.
fn count(registers: Registers) -> usize {
    REGISTERS - registers.leading_zeros() as usize
}

/// What the prototype a name has in the source is worth for the function that has the name.
pub enum Compiled {
    /// The function takes what the source declares.
    AsDeclared,
    /// It takes this instead.
    As(Prototype),
    /// It is no function of that prototype, or nothing says what is left of it.
    Unknown,
}

/// Has the parameters of a type of the kernel's that the BTF of the arm64 module `image` leaves
/// open take four bytes, where the type may have eight and of all the functions that take one, some
/// read it and none reads more than four or hands it on to an import that does. That is most often
/// what the type has, since the upper half of the register is then anything, but code that tests
/// one bit of a 64-bit number reads no more either. So the type itself stays as large as it may be,
/// for the structs that hold one.
pub fn size_parameters(types: &mut Types, image: &Image, analysis: &Analysis) {
    if types.elsewhere.is_empty() || image.machine != Machine::Aarch64 {
        return;
    }
    let platform = Platform::of(image);
    // The registers a call passes an import 64 bits in.
    let read_whole = |site: u64| {
        let call = analysis.calls.binary_search_by_key(&site, |call| call.at).ok().map(|index| analysis.calls[index].target);
        let Some(CallTarget::Import(slot)) = call else { return 0 };
        image.import_slots.get(&slot).map_or(0, |name| {
            let Some(whole) = prototypes::takes_whole(platform, name) else { return 0 };
            whole.take(REGISTERS).enumerate().fold(0, |all, (register, is_whole)| all | Registers::from(is_whole) << register)
        })
    };
    // Whether a function reads four bytes of it, and whether one reads eight.
    let mut reads: HashMap<TypeId, (bool, bool)> = HashMap::new();
    for described in &types.functions {
        let Type::Function(prototype) = types.get(described.prototype) else { continue };
        let is_open = |kind: TypeId| types.is_elsewhere(kind) && types.is_unknown(kind) && types.size(kind) > 4;
        let Ok(index) = analysis.functions.binary_search_by_key(&described.addr, |function| function.addr) else { continue };
        if !prototype.params.iter().any(|param| is_open(param.1)) {
            continue;
        }
        let own = arguments(image, analysis, described.addr, &analysis.functions[index].ranges);
        let whole = own.handed_on.iter().fold(own.wide, |whole, call| whole | call.registers & read_whole(call.site));
        let mut register = 0;
        for &(_, kind) in &prototype.params {
            let Some(passed) = Passed::of(types, kind).filter(|_| register < REGISTERS) else { break };
            if is_open(kind) {
                let seen = reads.entry(types.untypedef(kind)).or_default();
                seen.0 |= own.read >> register & 1 == 1;
                seen.1 |= whole >> register & 1 == 1;
            }
            register += passed.registers;
        }
    }
    reads.retain(|_, reads| *reads == (true, false));
    let narrow: HashSet<TypeId> = (0..types.types.len() as TypeId).filter(|&kind| reads.contains_key(&types.untypedef(kind))).collect();
    let four = types.add(Type::Base { base: Base::Unknown, size: 4 });
    for kind in &mut types.types {
        if let Type::Function(prototype) = kind {
            prototype.params.iter_mut().filter(|param| narrow.contains(&param.1)).for_each(|param| param.1 = four);
        }
    }
}

/// Works out what the functions of an arm64 kernel were compiled to take, each when it is asked
/// for.
pub struct Compiler<'a> {
    image: &'a Image,
    analysis: &'a Analysis,
    /// The pieces of functions apart from their entry, as `(owner, start, end)`.
    fragments: Vec<(u64, u64, u64)>,
    /// Every piece of every function, as `(start, end, function)`, sorted.
    pieces: Vec<(u64, u64, u64)>,
    /// The names of functions that `<name>.cfi_jt` stands for in a jump table of Clang's CFI.
    reached: OnceCell<HashSet<&'a str>>,
    read: HashMap<u64, Arguments>,
    /// The first [`CALLERS`] calls to each function, by its entry.
    calls: OnceCell<HashMap<u64, Vec<u64>>>,
    accesses: HashMap<u64, Vec<Access>>,
    /// The functions of each name.
    of_name: OnceCell<HashMap<String, Vec<u64>>>,
    /// Whether pahole left out the functions that lost an argument before their last.
    filtered: OnceCell<bool>,
}

/// A parameter as it is passed.
#[derive(Clone, Copy)]
struct Passed {
    /// How many registers it takes.
    registers: usize,
    kind: Kind,
}

#[derive(Clone, Copy)]
enum Kind {
    Pointer,
    /// A number of 64 bits or more.
    Whole,
    /// A smaller number. What the upper bits of its register hold is anything.
    Narrow,
    /// A struct in registers, which may hold any of the others, or a type nothing is known of.
    Any,
}

impl Passed {
    /// `None` for a parameter that does not go in a general register.
    fn of(types: &Types, kind: TypeId) -> Option<Passed> {
        let kind = types.untypedef(kind);
        let (registers, kind) = match (types.get(kind), types.size(kind)) {
            (Type::Base { base: Base::Float, .. }, _) | (_, 0) => return None,
            _ if types.is_unknown(kind) => (1, Kind::Any),
            // The address of a struct that is too large is passed.
            (Type::Pointer(_), _) | (_, 17..) => (1, Kind::Pointer),
            (Type::Composite { .. }, size) => (size.div_ceil(8) as usize, Kind::Any),
            (_, size @ 8..) => (size.div_ceil(8) as usize, Kind::Whole),
            _ => (1, Kind::Narrow),
        };
        Some(Passed { registers, kind })
    }

    /// Whether it can be what arrives from `register` on.
    fn fits(self, register: usize, taken: &Taken) -> bool {
        let own = first(self.registers) << register;
        match self.kind {
            Kind::Pointer => taken.wide & own == taken.read & own,
            Kind::Whole => taken.address & own == 0,
            Kind::Narrow => taken.wide & own == 0,
            Kind::Any => true,
        }
    }
}

/// The most structs, arrays and numbers [`starts_member`] looks at. Unions can overlap at every level.
const VISITS: u32 = 256;

/// Whether a member of `kind` can start at `offset`: it is not inside a number or pointer. True where
/// nothing is known of the bytes, and in an array of numbers, which may be a bitmap.
fn starts_member(types: &Types, kind: TypeId, offset: u64, visits: &mut u32) -> bool {
    let kind = types.untypedef(kind);
    if *visits == 0 || types.is_unknown(kind) {
        return true;
    }
    *visits -= 1;
    match types.get(kind) {
        Type::Composite { fields, .. } => {
            let mut there = fields.iter().filter(|field| (field.offset..field.offset + types.size(field.kind)).contains(&offset)).peekable();
            there.peek().is_none() || there.any(|field| field.bits.is_some() || starts_member(types, field.kind, offset - field.offset, visits))
        }
        Type::Array { element, .. } => match types.get(types.untypedef(*element)) {
            Type::Composite { size: stride @ 1.., .. } => starts_member(types, *element, offset % stride, visits),
            _ => true,
        },
        _ => offset == 0,
    }
}

/// The argument registers a function reads, itself or through a function it hands them on to, as
/// [`Arguments`] has them.
#[derive(Default, Clone, Copy)]
struct Taken {
    read: Registers,
    wide: Registers,
    address: Registers,
}

/// For each of the first `count` registers, those of `params` that some ordered choice of them
/// that fills the registers has there, each with the register it starts in. `None` where no
/// choice does.
fn candidates(params: &[Passed], count: usize, taken: &Taken) -> Option<Vec<Vec<(usize, usize)>>> {
    // Whether the first `n` parameters can fill the first `at` registers, and whether those from
    // `n` on can fill the ones from `at` on.
    let mut before = vec![vec![false; count + 1]; params.len() + 1];
    let mut after = before.clone();
    before[0][0] = true;
    after[params.len()][count] = true;
    let place = |n: usize, at: usize| Some(at + params[n].registers).filter(|&end| end <= count && params[n].fits(at, taken));
    for n in 0..params.len() {
        for at in 0..=count {
            if before[n][at] {
                before[n + 1][at] = true;
                if let Some(end) = place(n, at) {
                    before[n + 1][end] = true;
                }
            }
        }
    }
    for n in (0..params.len()).rev() {
        for at in 0..=count {
            after[n][at] = after[n + 1][at] || place(n, at).is_some_and(|end| after[n + 1][end]);
        }
    }
    after[0][0].then(|| {
        let mut found: Vec<Vec<(usize, usize)>> = vec![Vec::new(); count];
        for n in 0..params.len() {
            for at in (0..count).filter(|&at| before[n][at]) {
                if let Some(end) = place(n, at).filter(|&end| after[n + 1][end]) {
                    (at..end).for_each(|register| found[register].push((n, at)));
                }
            }
        }
        found
    })
}

impl<'a> Compiler<'a> {
    /// `None` for an image that does not mark the functions pointers reach, as an arm64 kernel or
    /// module built with either of Clang's CFIs does: with a hash before the function, or with a
    /// stub that has the function's name and `.cfi_jt`.
    pub fn new(image: &'a Image, analysis: &'a Analysis, types: &Types) -> Option<Compiler<'a>> {
        /// One function in this many is reached by a pointer in any kernel.
        const REACHED: usize = 10;
        let marks = || {
            // Of a module's functions it may be one, whose stub says all the same how it was built.
            if image.kernel_module && image.symbol_names.values().any(|name| name.ends_with(".cfi_jt")) {
                return true;
            }
            let named = types.functions.iter().filter(|function| !function.name.is_empty());
            let (functions, marked) = named.fold((0, 0), |(functions, marked), function| (functions + 1, marked + usize::from(function.name.ends_with(".cfi_jt") || crate::kcfi::is_hashed(image, function.addr))));
            marked > 0 && marked * REACHED >= functions
        };
        if !(image.kernel_image || image.kernel_module) || image.machine != Machine::Aarch64 || !marks() {
            return None;
        }
        let mut pieces: Vec<_> = analysis.functions.iter().flat_map(|function| function.ranges.iter().map(|&(start, end)| (start, end, function.fragment_of.unwrap_or(function.addr)))).collect();
        pieces.sort_unstable();
        let fragments = analysis.functions.iter().filter_map(|function| Some((function.fragment_of?, function)));
        let fragments = fragments.flat_map(|(owner, function)| function.ranges.iter().map(move |&(start, end)| (owner, start, end))).collect();
        Some(Compiler { image, analysis, fragments, pieces, reached: OnceCell::new(), read: HashMap::new(), calls: OnceCell::new(), accesses: HashMap::new(), of_name: OnceCell::new(), filtered: OnceCell::new() })
    }

    fn body(&self, entry: u64) -> Vec<(u64, u64)> {
        let own = self.analysis.functions.binary_search_by_key(&entry, |function| function.addr).map_or(&[][..], |index| &self.analysis.functions[index].ranges);
        own.iter().copied().chain(self.fragments.iter().filter(|fragment| fragment.0 == entry).map(|&(_, start, end)| (start, end))).collect()
    }

    /// Whether a pointer may reach the function at `entry`, so that it takes what its source
    /// says.
    fn is_reached(&self, entry: u64, name: &str) -> bool {
        let names = || self.image.symbol_names.values().filter_map(|name| name.strip_suffix(".cfi_jt")).collect();
        name.ends_with(".cfi") || name.ends_with(".cfi_jt") || crate::kcfi::is_hashed(self.image, entry) || self.reached.get_or_init(names).contains(name)
    }

    fn arguments(&mut self, function: u64) -> &Arguments {
        if !self.read.contains_key(&function) {
            let found = arguments(self.image, self.analysis, function, &self.body(function));
            self.read.insert(function, found);
        }
        &self.read[&function]
    }

    /// The argument registers the function at `entry` reads, whose source lists arguments for
    /// `listed` of them. What a callee reads may be on a path this function never takes, so the
    /// registers past those count only where its own code reads them. `None` if arguments go
    /// farther than [`REACH`] functions. A function that takes variable arguments, as `types`
    /// says, saves all registers and reads what its caller passed. `returned` is the size of what
    /// the function returns.
    fn taken(&mut self, types: &Types, entry: u64, listed: usize, returned: u64) -> Option<Taken> {
        let own = self.arguments(entry);
        let mut taken = Taken { read: own.read, wide: own.wide, address: own.address };
        // An argument it returns is read, and as much of it as the value has.
        if own.returned && returned > 0 && listed > 0 {
            taken.read |= 1;
            taken.wide |= u8::from(returned >= 8);
        }
        let mut open: Vec<(u64, Registers)> = own.handed_on.iter().map(|call| (call.callee, call.registers)).collect();
        // The registers each function was handed with what they held at `entry`.
        let mut handed: HashMap<u64, Registers> = HashMap::new();
        while count(taken.read) < listed
            && let Some((function, held)) = open.pop()
        {
            let before = handed.entry(function).or_default();
            let held = *before | held & first(listed);
            if held == *before {
                continue;
            }
            *before = held;
            if handed.len() > REACH {
                return None;
            }
            if let Some(Type::Function(Prototype { variadic: true, params, .. })) = types.function_at(function).map(|function| types.get(function.prototype)) {
                taken.read |= held & first(params.len().min(REGISTERS));
                continue;
            }
            let found = self.arguments(function);
            taken.read |= found.read & held;
            taken.wide |= found.wide & held;
            taken.address |= found.address & held;
            open.extend(found.handed_on.iter().map(|call| (call.callee, call.registers & held)).filter(|call| call.1 != 0));
        }
        Some(taken)
    }

    /// The first [`CALLERS`] calls to the function at `entry`.
    fn calls_to(&self, entry: u64) -> &[u64] {
        let index = || {
            let mut calls: HashMap<u64, Vec<u64>> = HashMap::new();
            for call in &self.analysis.calls {
                if let CallTarget::Function(callee) = call.target {
                    let sites = calls.entry(callee).or_default();
                    if sites.len() < CALLERS {
                        sites.push(call.at);
                    }
                }
            }
            calls
        };
        self.calls.get_or_init(index).get(&entry).map_or(&[], Vec::as_slice)
    }

    /// Whether callers pass `function` the last of the first `listed` registers: one sets it
    /// straight before the call, or all hand on what they were passed there. One that does
    /// neither has none to pass. A function without callers is there for one that is not seen.
    fn is_passed(&mut self, types: &'a Types, function: &'a Function, listed: usize) -> bool {
        let has_last = |registers: Registers| registers >> (listed - 1) & 1 == 1;
        let mut open = vec![function.addr];
        let mut seen = HashSet::from([function.addr]);
        while let Some(entry) = open.pop() {
            let calls = self.calls_to(entry).to_vec();
            if calls.iter().any(|&site| has_last(set_before(self.image, site))) {
                continue;
            }
            for site in calls {
                let Some(caller) = self.hands_on(types, function, site, listed) else { return false };
                if seen.insert(caller.addr) && !self.is_reached(caller.addr, &caller.name) && !has_last(self.arguments(caller.addr).read) {
                    open.push(caller.addr);
                }
            }
            if seen.len() > REACH {
                break;
            }
        }
        true
    }

    /// The function whose call at `site` hands on its own arguments, if its source lists first
    /// what `function`'s lists: all of the first `listed` registers still hold what they came
    /// with.
    fn hands_on(&mut self, types: &'a Types, function: &Function, site: u64, listed: usize) -> Option<&'a Function> {
        let piece = self.pieces[self.pieces.partition_point(|piece| piece.0 <= site).checked_sub(1)?];
        let caller = types.function_at(piece.2).filter(|_| site < piece.1)?;
        let params = |function: &Function| if let Type::Function(prototype) = types.get(function.prototype) { &prototype.params[..] } else { &[] };
        let (own, theirs) = (params(function), params(caller));
        let is_alike = theirs.len() >= own.len() && own.iter().zip(theirs).all(|(own, theirs)| types.untypedef(own.1) == types.untypedef(theirs.1));
        let all = first(listed);
        (is_alike && self.arguments(caller.addr).handed_on.iter().any(|call| call.site == site && call.registers & all == all)).then_some(caller)
    }

    /// Whether the arguments that `function` lost are the last ones of `params`, which its source
    /// lists.
    fn loses_the_last(&self, types: &Types, function: &Function, params: &[(String, TypeId)]) -> bool {
        !params.iter().any(|param| matches!(types.get(types.untypedef(param.1)), Type::Composite { .. }))
            && *self.filtered.get_or_init(|| is_filtered(self.image))
            && types.functions.iter().filter(|other| other.name == function.name).count() == 1
    }

    /// The functions of the name of `function`, itself among them.
    fn namesakes(&self, types: &Types, function: &Function) -> &[u64] {
        let index = || {
            let mut of_name: HashMap<String, Vec<u64>> = HashMap::new();
            types.functions.iter().for_each(|function| of_name.entry(function.name.clone()).or_default().push(function.addr));
            of_name
        };
        self.of_name.get_or_init(index).get(&function.name).map_or(&[], Vec::as_slice)
    }

    /// Whether what the function at `entry` loads and stores through its argument in `register`
    /// starts where members of `kind` do. `None` where it uses none. One byte says nothing: Clang
    /// loads the byte of a number that a flag is in. Nor does a load of the first half of a number.
    fn fits(&mut self, types: &Types, entry: u64, register: usize, kind: TypeId) -> Option<bool> {
        if !self.accesses.contains_key(&entry) {
            let found = accesses(self.image, self.analysis, entry, &self.body(entry));
            self.accesses.insert(entry, found);
        }
        let mut through = self.accesses[&entry].iter().filter(|access| usize::from(access.argument) == register && access.size > 1).peekable();
        through.peek()?;
        Some(through.all(|access| u64::try_from(access.offset).map_or(true, |offset| starts_member(types, kind, offset, &mut { VISITS }))))
    }

    /// `declared`, the prototype of the name of `function`, without the structs that are another
    /// function's of that name. BTF has one prototype for a name, and static functions in several
    /// files can share it: `elf_load` takes an `elf64_phdr *` in one and an `elf32_phdr *` in the
    /// other. A struct is another's if this function loads or stores from inside one of its members,
    /// and the other does not.
    fn own(&mut self, types: &Types, function: &Function, declared: &Prototype) -> Compiled {
        let namesakes = self.namesakes(types, function).to_vec();
        if namesakes.len() < 2 || crate::kcfi::is_hashed(self.image, function.addr) {
            return Compiled::AsDeclared;
        }
        let mut own = declared.clone();
        let mut register = 0;
        for param in &mut own.params {
            let Some(passed) = Passed::of(types, param.1).filter(|_| register < REGISTERS) else { break };
            if let &Type::Pointer(target) = types.get(types.untypedef(param.1))
                && matches!(types.get(types.untypedef(target)), Type::Composite { .. })
                && self.fits(types, function.addr, register, target) == Some(false)
                && namesakes.iter().any(|&other| self.fits(types, other, register, target) == Some(true))
            {
                param.1 = UNKNOWN;
            }
            register += passed.registers;
        }
        if own.params == declared.params { Compiled::AsDeclared } else { Compiled::As(own) }
    }

    /// What the function at `function.addr` takes, whose name has the prototype in the source
    /// that `function` gives.
    pub fn prototype(&mut self, types: &'a Types, function: &'a Function) -> Compiled {
        match (self.passed(types, function), types.get(function.prototype)) {
            (Compiled::AsDeclared, Type::Function(declared)) if !function.name.is_empty() => self.own(types, function, declared),
            (compiled, _) => compiled,
        }
    }

    /// [`Compiler::prototype`] as far as which parameters are left of it.
    fn passed(&mut self, types: &'a Types, function: &'a Function) -> Compiled {
        let Type::Function(declared) = types.get(function.prototype) else { return Compiled::AsDeclared };
        let entry = function.addr;
        // A prototype without a name is of the hash of the function itself.
        if function.name.is_empty() || declared.variadic {
            return Compiled::AsDeclared;
        }
        let Some(params) = declared.params.iter().map(|param| Passed::of(types, param.1)).collect::<Option<Vec<Passed>>>() else { return Compiled::AsDeclared };
        let registers = params.iter().map(|param| param.registers).sum::<usize>().min(REGISTERS);
        if self.is_reached(entry, &function.name) {
            return Compiled::AsDeclared;
        }
        // Of a value of no known type, no more than that there is one.
        let returned = if types.is_unknown(declared.returns) { 1 } else { types.size(declared.returns) };
        let Some(taken) = self.taken(types, entry, registers, returned) else { return Compiled::AsDeclared };
        let read = count(taken.read);
        let mut left = read;
        if left == registers {
            return Compiled::AsDeclared;
        }
        if left < registers {
            if self.is_passed(types, function, registers) {
                return Compiled::AsDeclared;
            }
            // What every caller sets is passed, though the function does nothing with it that
            // shows, as one that hands it to `printk`. Or it is a register the callers used for
            // something else, so what a register holds has to be the same for fewer.
            left = left.max(count(self.calls_to(entry).iter().fold(first(registers), |every, &site| every & set_before(self.image, site))));
        }
        // A function may read more registers than BTF lists arguments.
        let in_order = left < params.len() && params.iter().all(|param| param.registers == 1);
        if in_order && self.loses_the_last(types, function, &declared.params) && params[..left].iter().enumerate().all(|(register, param)| param.fits(register, &taken)) {
            return Compiled::As(Prototype { params: declared.params[..left].to_vec(), ..declared.clone() });
        }
        let Some(mut found) = candidates(&params, left, &taken) else { return Compiled::Unknown };
        for fewer in read..left {
            for (found, others) in found.iter_mut().zip(candidates(&params, fewer, &taken).unwrap_or_default()) {
                found.extend(others);
                found.sort_unstable();
                found.dedup();
            }
        }
        let mut kept = Vec::with_capacity(left);
        for (register, candidates) in found.iter().enumerate() {
            let kind = |param: usize| types.untypedef(declared.params[param].1);
            match candidates[..] {
                [(param, start)] if start == register => kept.push(declared.params[param].clone()),
                [(_, _)] => {}
                [(first, _), ..] if candidates.iter().all(|&(param, _)| params[param].registers == 1 && kind(param) == kind(first)) => kept.push((String::new(), kind(first))),
                _ => kept.push((String::new(), UNKNOWN)),
            }
        }
        Compiled::As(Prototype { params: kept, ..declared.clone() })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use recore::image::{Format, Section};

    use super::*;
    use crate::types::Named;

    const BASE: u64 = 0xffff_ffc0_8000_0000;
    /// The function under test, after eight words of another that has a hash.
    const ENTRY: u64 = BASE + 32;

    /// `f(filp, cmd, arg, thread)` as compiled to `code`, which returns, and for each of `callers`
    /// a function of the same prototype that calls the one before it, the first `f`, after that
    /// instruction. `hashed` puts a hash before `f`.
    fn kernel(code: &[u32], callers: &[u32], hashed: bool) -> (Image, Types) {
        const RET: u32 = 0xd65f_03c0;
        const NOP: u32 = 0xd503_201f;
        let mut words = vec![0x1234_5678, RET, NOP, NOP, NOP, NOP, NOP, if hashed { 0x1234_5678 } else { RET }];
        words.extend(code);
        words.push(RET);
        let mut starts = vec![ENTRY];
        for &set in callers {
            let start = BASE + 4 * words.len() as u64;
            let back = (starts[starts.len() - 1].wrapping_sub(start + 8) / 4) as u32 & 0x3ff_ffff;
            words.extend([0xa9bf_7bfd, set, 0x9400_0000 | back, 0xa8c1_7bfd, RET]);
            starts.push(start);
        }
        let end = BASE + 4 * words.len() as u64;
        let data = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let text = Section { name: ".text".into(), addr: BASE, data, file_offset: None, executable: true, writable: false };
        let mut image = Image::bare("Image".into(), Format::Raw, Machine::Aarch64, BASE, vec![text]);
        image.kernel_image = true;
        image.marked_data = [BASE, ENTRY - 4][..1 + usize::from(hashed)].iter().map(|&at| (at, at + 4)).collect();
        let functions: Vec<(u64, String)> = [(BASE + 4, "reached".into()), (ENTRY, "f".into())].into_iter().chain(starts[1..].iter().map(|&start| (start, format!("caller_{start:x}")))).collect();
        for (index, (addr, name)) in functions.iter().enumerate() {
            image.symbol_names.insert(*addr, name.clone());
            image.symbol_extents.push((*addr, if index == 0 { BASE + 8 } else { functions.get(index + 1).map_or(end, |next| next.0) }));
            image.exports.push(*addr);
        }

        let mut types = Types::new(8);
        let mut pointer = |name| {
            let (target, _) = types.named(Named::Struct, name, 8);
            types.add(Type::Pointer(target))
        };
        let (filp, thread) = (pointer("file"), pointer("binder_thread"));
        let cmd = types.add(Type::Base { base: Base::Uint, size: 4 });
        let arg = types.add(Type::Base { base: Base::Uint, size: 8 });
        let params = [("filp", filp), ("cmd", cmd), ("arg", arg), ("thread", thread)].map(|(name, kind)| (name.to_string(), kind)).to_vec();
        let prototype = types.add(Type::Function(Prototype { returns: cmd, params, variadic: false, convention: None }));
        types.functions = functions.into_iter().map(|(addr, name)| Function { addr, name, prototype }).collect();
        types.functions_by_name = true;
        types.finish();
        (image, types)
    }

    fn compiled(code: &[u32], callers: &[u32], hashed: bool) -> Compiled {
        let (image, types) = kernel(code, callers, hashed);
        let analysis = recore::analyze(&image);
        Compiler::new(&image, &analysis, &types).unwrap().prototype(&types, types.function_at(ENTRY).unwrap())
    }

    fn names(compiled: Compiled) -> Vec<String> {
        let Compiled::As(prototype) = compiled else { panic!("the prototype is left as it is or withheld") };
        prototype.params.into_iter().map(|param| param.0).collect()
    }

    /// `ldr x8, [x0]`, `ldr x9, [x2]`.
    const POINTERS: [u32; 2] = [0xf940_0008, 0xf940_0049];
    /// `mov x2, x19`, which leaves `x3` as it came.
    const THREE: &[u32] = &[0xaa13_03e2];

    #[test]
    fn a_dropped_argument_moves_those_after_it_a_register_down() {
        // `str x1, [x2]` reads all of `x1`, so it is not the 32-bit `cmd`.
        assert_eq!(names(compiled(&[POINTERS[0], POINTERS[1], 0xf900_0041], THREE, false)), ["filp", "arg", "thread"]);
        // `ldr x10, [x1]` loads from `x1`, so it is `thread`, which leaves nothing for `x2`.
        assert!(matches!(compiled(&[POINTERS[0], POINTERS[1], 0xf940_002a], THREE, false), Compiled::Unknown));
        // `str w1, [x2]` may be of either number.
        assert_eq!(names(compiled(&[POINTERS[0], POINTERS[1], 0xb900_0041], THREE, false)), ["filp", "", "thread"]);
    }

    #[test]
    fn a_struct_of_another_files_function_of_the_same_name_is_not_taken() {
        const SECOND_HALF: u32 = 0xb940_0409; // ldr w9, [x0, #4]
        const FIFTH_BYTE: u32 = 0x3940_1009; // ldrb w9, [x0, #4]
        const WHOLE: u32 = 0xf940_0009; // ldr x9, [x0]
        // `load` in `f(filp, ..)` and `other_load` in the function called `other`, where `filp`
        // points to a number of eight bytes, in a struct or not.
        let named_alike = |load, other: &str, other_load, hashed, in_struct: bool| {
            // `str w1, [x3]; str x2, [x3]`.
            let (image, mut types) = kernel(&[load, 0xb900_0061, 0xf900_0062], &[other_load], hashed);
            let whole = types.add(Type::Base { base: Base::Uint, size: 8 });
            let (file, _) = types.named(Named::Struct, "file", 8);
            types.set_fields(file, vec![crate::types::Field { name: "f_mode".into(), offset: 0, kind: whole, bits: None }]);
            if !in_struct {
                let number = types.add(Type::Pointer(whole));
                let Type::Function(prototype) = &mut types.types[types.functions[1].prototype as usize] else { panic!() };
                prototype.params[0].1 = number;
            }
            types.functions[2].name = other.into();
            let analysis = recore::analyze(&image);
            let mut compiler = Compiler::new(&image, &analysis, &types).unwrap();
            types.functions[1..].iter().map(|function| compiler.prototype(&types, function)).collect::<Vec<_>>()
        };
        let [Compiled::As(own), Compiled::AsDeclared] = &named_alike(SECOND_HALF, "f", WHOLE, false, true)[..] else { panic!() };
        assert_eq!(own.params[0], ("filp".into(), UNKNOWN));
        assert_eq!(own.params[1..].iter().map(|param| param.0.as_str()).collect::<Vec<_>>(), ["cmd", "arg", "thread"]);

        let as_declared = |compiled: Vec<Compiled>| matches!(compiled[..], [Compiled::AsDeclared, Compiled::AsDeclared]);
        assert!(as_declared(named_alike(SECOND_HALF, "g", WHOLE, false, true)), "no other function has the name");
        assert!(as_declared(named_alike(SECOND_HALF, "f", SECOND_HALF, false, true)), "the struct fits neither");
        assert!(as_declared(named_alike(SECOND_HALF, "f", WHOLE, true, true)), "the hash has told them apart");
        assert!(as_declared(named_alike(FIFTH_BYTE, "f", WHOLE, false, true)), "a flag in a number");
        assert!(as_declared(named_alike(SECOND_HALF, "f", WHOLE, false, false)), "an array of numbers");
    }

    #[test]
    fn a_module_with_few_functions_a_pointer_reaches_has_dropped_arguments_too() {
        let (mut image, types) = kernel(&[POINTERS[0], POINTERS[1], 0xf900_0041], THREE, false);
        (image.kernel_image, image.kernel_module) = (false, true);
        image.marked_data.clear();
        let analysis = recore::analyze(&image);
        assert!(Compiler::new(&image, &analysis, &types).is_none());
        image.symbol_names.insert(BASE + 16, "module_exit.cfi_jt".into());
        assert_eq!(names(Compiler::new(&image, &analysis, &types).unwrap().prototype(&types, types.function_at(ENTRY).unwrap())), ["filp", "arg", "thread"]);
    }

    #[test]
    fn a_function_that_reads_one_bit_shrinks_its_parameter_and_no_member() {
        // `tbz w0, #3` past the next instruction.
        let (image, mut types) = kernel(&[0x3618_0040, 0xd503_201f], &[], false);
        let open = types.add(Type::Base { base: Base::Unknown, size: 8 });
        types.elsewhere.insert(open);
        let (zram, _) = types.named(Named::Struct, "zram", 8);
        types.set_fields(zram, vec![crate::types::Field { name: "disksize".into(), offset: 0, kind: open, bits: None }]);
        let prototype = types.add(Type::Function(Prototype { returns: crate::types::VOID, params: vec![("size".into(), open)], variadic: false, convention: None }));
        types.functions.iter_mut().filter(|function| function.addr == ENTRY).for_each(|function| function.prototype = prototype);
        size_parameters(&mut types, &image, &recore::analyze(&image));
        let Type::Function(sized) = types.get(prototype) else { unreachable!() };
        assert_eq!(types.size(sized.params[0].1), 4);
        let Type::Composite { fields, .. } = types.get(zram) else { unreachable!() };
        assert_eq!(types.size(fields[0].kind), 8);
    }

    #[test]
    fn an_argument_the_function_returns_is_read() {
        // `f` returns 32 bits and leaves `x0` as it came, so `x0` is the 32-bit `cmd`.
        assert_eq!(names(compiled(&[POINTERS[1], 0xf900_0041], THREE, false)), ["cmd", "arg", "thread"]);
    }

    #[test]
    fn an_argument_is_there_where_a_callee_reads_it_or_every_caller_sets_it() {
        // `bl` to `ldr x9, [x2]; ret`, which loads from the third argument.
        assert_eq!(names(compiled(&[POINTERS[0], 0x9400_0002, 0xd65f_03c0, POINTERS[1]], THREE, false)), ["filp", "", "thread"]);
        // Every caller sets `x2`, for the function or for itself: with one argument `x0` could be
        // `thread`.
        assert_eq!(names(compiled(&POINTERS[..1], THREE, false)), ["", "", ""]);
    }

    #[test]
    fn the_last_argument_is_the_lost_one_where_pahole_filtered() {
        // `ldr x8, [x0]; str w1, [x0]; str x2, [x0]`: `cmd` or `arg`, then `arg` or `thread`.
        let code = [POINTERS[0], 0xb900_0001, 0xf900_0002];
        let built = |release: &str, pahole: u32, code: &[u32], change: fn(&mut Types)| {
            let (mut image, mut types) = kernel(code, THREE, false);
            let mut config = flate2::write::GzEncoder::new(b"IKCFG_ST".to_vec(), flate2::Compression::fast());
            write!(config, "#\n# Linux/arm64 {release} Kernel Configuration\n#\nCONFIG_ARM64=y\nCONFIG_PAHOLE_VERSION={pahole}\n").unwrap();
            image.sections.push(Section { name: ".rodata".into(), addr: BASE + 0x1000, data: config.finish().unwrap(), file_offset: None, executable: false, writable: false });
            change(&mut types);
            let analysis = recore::analyze(&image);
            Compiler::new(&image, &analysis, &types).unwrap().prototype(&types, types.function_at(ENTRY).unwrap())
        };
        let made_by = |release, pahole| names(built(release, pahole, &code, |_| ()));
        let names = |code: &[u32], change| names(built("6.12.23", 125, code, change));
        assert_eq!(names(&code, |_| ()), ["filp", "cmd", "arg"]);
        assert_eq!(made_by("6.12.23", 123), ["filp", "", ""]);
        assert_eq!(made_by("6.1.57", 125), ["filp", "", ""]);
        // Two functions of the name, and pahole kept the prototype for one of them.
        assert_eq!(names(&code, |types| types.functions[0].name = "f".into()), ["filp", "", ""]);
        // `ldr x9, [x2]` loads from the third, so it is not `arg`.
        assert_eq!(names(&POINTERS, |_| ()), ["filp", "", "thread"]);
        // A `cmd` that is a struct, as `pte_t` is, could be in any of the three.
        let with_struct = |types: &mut Types| {
            let wrapped = types.named(Named::Struct, "wrapped", 8).0;
            let Type::Function(mut prototype) = types.get(types.functions[1].prototype).clone() else { panic!() };
            prototype.params[1].1 = wrapped;
            types.functions[1].prototype = types.add(Type::Function(prototype));
        };
        assert_eq!(names(&code, with_struct), ["", "", ""]);
        // `str x4, [x0]` stores a fifth register, and the source lists four arguments.
        let five = [code[0], code[1], code[2], 0xf900_0003, 0xf900_0004];
        assert!(matches!(built("6.12.23", 125, &five, |_| ()), Compiled::Unknown));
    }

    #[test]
    fn a_session_is_told_what_the_function_was_compiled_with() {
        let (image, types) = kernel(&[POINTERS[0], POINTERS[1], 0xf900_0041], THREE, false);
        let analysis = recore::analyze(&image);
        let text = &image.sections[0];
        let mut session = crate::Session::new(&crate::vendored_spec_dir().unwrap(), crate::Target::Aarch64, &[crate::Section { addr: text.addr, data: &text.data, readonly: true, code: true }]).unwrap();
        session.name_function(ENTRY, "f").unwrap();
        let mut importer = crate::types::Importer::new(&types, HashMap::new());
        importer.check_against(&image, &analysis);
        importer.functions(&mut session, [ENTRY]);
        let c_text = session.decompile(ENTRY).unwrap().c_text;
        assert!(c_text.contains("f(file *filp,uint8 arg,binder_thread *thread)"), "{c_text}");
    }

    #[test]
    fn a_function_keeps_the_prototype_a_pointer_or_a_caller_passes() {
        let code = [POINTERS[0], POINTERS[1], 0xf900_0041];
        assert!(matches!(compiled(&code, THREE, true), Compiled::AsDeclared));
        // `mov x3, x19`: the caller sets the last argument, though `f` does not read it.
        assert!(matches!(compiled(&code, &[0xaa13_03e3], false), Compiled::AsDeclared));
        // `nop`: the caller hands on its own four, if it was passed as many itself.
        assert!(matches!(compiled(&code, &[0xd503_201f], false), Compiled::AsDeclared));
        assert_eq!(names(compiled(&code, &[0xd503_201f, THREE[0]], false)), ["filp", "arg", "thread"]);
        // Nothing says what a caller that is not seen passes.
        assert!(matches!(compiled(&code, &[], false), Compiled::AsDeclared));
    }
}
