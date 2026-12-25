# Ghidra decompiler engine (vendored)

The C++ decompiler from Ghidra, built as a static library by `build.rs` and used by
`crates/decomp`. Source files, two language files and the SLEIGH sources of the 8051 language are modified, and one compiler spec is added, see below.

Source: `Ghidra/Features/Decompiler/src/decompile/` of the
[Ghidra repository](https://github.com/NationalSecurityAgency/ghidra) at commit `918d44ebc2` (12.3 DEV).

| Directory | Contents |
|---|---|
| `cpp/` | The `CORE`, `DECCORE` and `SLEIGH` groups of the upstream `Makefile`, plus `sleigh_arch` and `inject_sleigh`, and every header they include. The bison outputs (`xml.cc`, `grammar.cc`, `pcodeparse.cc`) are checked in upstream and copied as they are, next to their `.y` sources. |
| `slaspec/` | The SLEIGH sources of the 8051 language, from `Ghidra/Processors/8051/data/languages/`, modified: see below. Not built by `build.rs`. |
| `zlib/` | Ghidra's subset of zlib 1.3.1, used to read `.sla` files. Built with `NO_GZIP`, like Ghidra's own build. |
| `languages/` | From `Ghidra/Processors/{x86,AARCH64,8051,ARM}/data/languages/`: the `.ldefs` language lists, the processor specs (`x86.pspec`, `x86-64.pspec`, `AARCH64.pspec`, `cip-51.pspec`, `ARMCortex.pspec`, `ARMt.pspec`) and the compiler specs for the targets `crates/decomp` supports (`x86win`, `x86gcc`, `x86-64-win`, `x86-64-gcc`, `AARCH64`, `keil-cx51`, `ARM`), and `sdcc-mcs51.cspec`, which is recore's own. The `.sla` files (`x86.sla`, `x86-64.sla`, `AARCH64.sla`, `ARM7_le.sla`) are build output: the SLEIGH compiler's result for the matching `.slaspec`, taken from the built distribution `dist-master/ghidra_12.3_DEV`. `ARM7_le.sla`, which serves the Cortex and v7 variants, was also rebuilt with that distribution's `support/sleigh ARM7_le.slaspec ARM7_le.sla` from a copy of the upstream sources, and came out byte for byte the same. `cip-51.sla` is built from `slaspec/`, and two of the 8051 files are modified, see below. |

Left out: the console (`consolemain`, `ifacedecomp`, `interface`), the Ghidra client protocol
(`*_ghidra`, `ghidra_process`), the BFD and XML image loaders, the SLEIGH compiler, and the tests.

To update, copy the same file set from a newer checkout and rebuild the `.sla` files with the matching
SLEIGH compiler. The `.sla` format version must match the engine.

## Local changes

- `cpp/funcdata_block.cc`, `Funcdata::switchOverJumpTables`: drops jump-table overrides whose
  indirect jump the flow never reached, or that the engine rejected. Upstream dereferences a null
  pointer or reads past an empty vector for those. The
  change is marked with a `recore:` comment.

- `cpp/sleigh_arch.cc`, `SleighArchitecture::buildTypegrp`: the untyped core types are named
  `undefined1` to `undefined8`, as Ghidra's interface names them, where upstream's standalone
  default is `xunknown1` to `xunknown8`. Marked with a `recore:` comment.

- `cpp/xml.y` and `cpp/xml.cc`, `XmlScan::getxmlchar`: takes each character from the stream's
  buffer. Upstream calls `istream::get`, which was a third of the time it took to read the types
  of a kernel module. Marked with a `recore:` comment.

- `cpp/unionresolve.cc`: two guards for unions, which programs with debug information for C++
  library types reach. `ResolvedUnion::ResolvedUnion` takes a field number that the data-type it
  comes with does not have to mean the data-type as a whole, where upstream reads past the end
  of the field list. The two `ScoreUnionFields` constructors for truncations resolve to an
  untyped value when no data-type covers the piece of the chosen field, where upstream stores a
  null pointer and dereferences it later. Marked with `recore:` comments.

- `cpp/prettyprint.hh` and `cpp/printlanguage.hh`, `setLowLevel` of `EmitPrettyPrint` and of
  `PrintLanguage`: replaces the emitter the pretty printer
  writes through, which upstream only swaps between its own two. `crates/decomp` uses it to
  print each line of C with the address of the instruction it came from. Marked with a
  `recore:` comment.

- `cpp/type.hh`, `Datatype::printNameBase`: a variable without a name is called by the first letter
  of its type's name, where upstream takes the first character. Types of Go are called `[]string`
  and `(int, error)`. Marked with a `recore:` comment.

- `cpp/architecture.hh`, `counts_strings` and `countedString`: strings that are a pointer and a length
  with no zero at their end, as Go's are. Where a program has them, the session says which bytes a
  value is a string of, and `cpp/printlanguage.cc`, `cpp/printlanguage.hh`, `cpp/printc.cc` and
  `cpp/printc.hh` print those bytes and no more. `RulePieceStructure` in `cpp/ruleaction.cc` leaves
  a struct that is a constant string in one piece, and `ActionSetCasts` in `cpp/coreaction.cc` casts
  none. Marked with `recore:` comments.

- `cpp/coreaction.cc`, `ActionDefaultParams`: a call through a value in a function with Go's convention
  has that convention, if the function's prototype is known. Assembly has none, and may call C.
  Upstream gives every such call the compiler spec's default. Marked with a `recore:` comment.

- `cpp/heritage.cc`, `Heritage::splitJoinWrite`: a struct passed in several registers that ends in
  padding is taken apart at the start of its block. Upstream reads the address of an operation that
  it has not made yet, and crashes. Marked with a `recore:` comment.

- `cpp/modelrules.cc`, `GotoStack::assignAddress`: fails where the stack has no room left. Upstream
  gives the value no address and says it has one, and crashes where it is part of a struct. Marked with a
  `recore:` comment.

- `cpp/funcdata.hh`, `Funcdata::setName`: renames a function after it was made. Upstream sets
  the name only on construction. `crates/decomp` renames the function's symbol and the function
  together, so a rename keeps the prototype the session found for it. Marked with a `recore:`
  comment.

- `cpp/funcdata_varnode.cc`, `Funcdata::calcNZMask`: the low byte of the incoming stack
  pointer is taken as zero only if the pointer is wider than a byte. Upstream clears it for
  any, so the 8051's stack pointer was the constant 0 wherever code kept it in memory, as
  SDCC does for a frame pointer. Marked with a `recore:` comment.

- `cpp/fspec.hh`, `ProtoModel::addEffect`: adds a side-effect of a call to the ones the
  compiler spec lists. `crates/decomp` uses it for the byte of memory SDCC keeps its frame
  pointer in, which differs from program to program. Marked with a `recore:` comment.

- `cpp/architecture.hh` and `cpp/coreaction.hh`, `Architecture::startTypes`: a virtual method,
  empty in the engine, that `ActionStartTypes` calls once per run of the pipeline, when type
  recovery starts. `crates/decomp` reads the function's settled SSA there and gives the
  pointers it is passed structs before any unlocked varnode is typed. Marked with `recore:`
  comments.

- `cpp/architecture.hh` and `cpp/coreaction.cc`, `Architecture::returnsNoValue`: a virtual
  method that `ActionReturnRecovery` calls when none of the trials at a function's returns
  turned out to be its output, and that answers no in the engine. `crates/decomp` reads the
  code after the function's calls there and, where a caller reads the result register, marks
  that register's trial active, so the function returns a value in the same decompilation.
  Upstream has no way to take what the callers show. Marked with `recore:` comments.

- `cpp/architecture.hh`, `cpp/heritage.hh`, `cpp/heritage.cc` and `cpp/printc.cc`,
  `Architecture::isAtomicLoad`, `Architecture::isAtomicStore` and `Heritage::guardAtomicLoads`:
  the load and the store of an atomic operation that `crates/decomp` folded out of its retry
  loop (`crates/core/src/idioms.rs`). The two virtual methods say no in the engine. A global
  that such a load reads gets a value of its own there, by an `INDIRECT` on a `CALLOTHER` the
  shim puts before the load, as a store through a pointer gives it one. Without the loop the
  engine would take the value it read last for the one the operation loads, find that the two
  agree, and remove the comparison that notices another processor's write. `PrintC` prints
  `/* atomic with its load */` after the store. `ActionMarkExplicit::baseExplicit` in
  `cpp/coreaction.cc` gives the loaded value a variable unless it goes into the store alone:
  printed in place, a comparison of it with an earlier read of the same location would have the
  same text on both sides. `Architecture::isAtomicLoadOfGlobal` keeps `RulePropagateCopy` in
  `cpp/ruleaction.cc` and `Merge::mergeOpcode` and `Merge::mergeAdjacent` in `cpp/merge.cc` from
  putting a global in the place of what was loaded from it. Marked with `recore:` comments.

- `cpp/architecture.hh`, `Architecture::isLeftOver`, and `cpp/funcdata_varnode.cc`,
  `AncestorRealistic::enterNode`: a register that an idiom used, such as the status of an
  exclusive store, holds nothing that a call takes or the function returns, once
  `crates/decomp` has folded the idiom away. The same goes for what an `hvc` or `smc` returns in
  `x1` to `x3` when no other instruction reads it. The virtual method says no in the engine. Marked
  with `recore:` comments.

- `cpp/architecture.hh`, `cpp/heritage.hh`, `cpp/heritage.cc` and `cpp/flow.cc`,
  `Architecture::runsOtherCode`, `Heritage::guardOtherCode` and `Architecture::neverReturns`:
  `crates/decomp` folds the check of a stack canary, with its call to `__stack_chk_fail`, into one
  `CALLOTHER`, and a trap, such as that of a kernel's `BUG()` or `WARN()`, into another. As a call
  does, each may read the globals and the variables on the stack whose address is taken, by an
  `INDIRECT` there. Without it the engine removes the stores that only that code can read. An
  `hvc` and an `smc` count as such code too, since the other side may read and write memory. After
  an operation that never returns, `FlowInfo::xrefControlFlow` ends the path, as it does after
  such a call. The two virtual methods say no in the engine. `UserOpManage::registerOp` in
  `cpp/userop.hh` is public, so that `crates/decomp` can give the canary a type. Marked with
  `recore:` comments.

- `cpp/architecture.hh` and `cpp/coreaction.cc`, `Architecture::judgedReturns` and
  `Architecture::foundReturn`: virtual methods that `ActionReturnRecovery` calls before and after
  it picks the output from the registers at a function's returns, and that do nothing in the
  engine. `crates/decomp` rules out a register the function gives back as it was, or clears before it
  returns, in the first, and in the second types what is in a float register as a float. Marked with `recore:` comments.

- `cpp/heritage.cc`, `Heritage::guardReturnsOverlapping`: takes every output register that a
  wider one holds, where upstream takes one. 32-bit ARM returns a double in `d0`, and upstream
  kept only its lower half, `s0`. `Funcdata::onlyOpUse` in `cpp/funcdata_varnode.cc` counts the
  other half at the same return as no other use of the value. Marked with `recore:` comments.

- `cpp/architecture.hh`, `cpp/printc.hh` and `cpp/printc.cc`, `Architecture::isLeftOut`: a
  virtual method, which says no in the engine, that `PrintC::skipUnnamed` and
  `PrintC::pushPartialSymbol` ask of each struct or union on the way to a member. The three
  places that printed a bitfield behind a pointer share `PrintC::pushBitField`, which asks too. `crates/decomp`
  leaves the unnamed ones out, as C does: `regs->user_regs.regs[5]`, not
  `(regs->anon_0).user_regs.regs[5]`. Marked with `recore:` comments.

- `cpp/architecture.hh` and `cpp/printc.cc`, `Architecture::argumentNames`: a virtual method,
  which names nothing in the engine, that `PrintC::opCall` asks for a name to print as a comment
  in front of each argument of a call. `crates/decomp` names the numbers a call passes to a
  function whose prototype has names. Marked with `recore:` comments.

- `cpp/funcdata_varnode.cc`, `Funcdata::onlyOpUse`: a value that reaches one of the function's
  returns is still taken for what it returns when a call that never returns, to a function
  whose prototype is not locked, also reads it. Upstream counts any call that reads the value
  against it. A stack canary check is the case: the function sets its result before the
  check, and the check's failing branch calls `__stack_chk_fail`, which takes nothing, but
  without a prototype the engine takes the result register for its argument, and the function
  came out `void`. A call to a function declared to take the value still counts, so a value
  set up for a declared `exit` is not returned. A prototype the session kept from decompiling
  the callee first is locked too, so the rule reaches few calls in user space, and nearly
  every such call in a kernel built with the shadow call stack, where almost no prototype is
  kept. It is wrong where a function that never returns and has no locked prototype does take
  the value, as an undeclared `exit(status)` whose status was computed before the branch: that
  function now returns the status. Marked with a `recore:` comment.

- `cpp/coreaction.cc`, `ActionLateDoNothing::apply`: asks again before it removes each empty
  block whether the removal leaves a branch with both sides going to the same place. Upstream asks
  of every block first, so two blocks that each lie on one side of a branch were both removed, and
  the function failed with "Could not finish collapsing block structure". Marked with a `recore:`
  comment.

- `cpp/coreaction.cc`, `ActionDeadCode::markConsumedParameters`: of a call to a variadic
  function, only the fixed parameters are taken as consumed whole. An argument past them is
  consumed as an argument of a call without a prototype is, up to its highest bit that can be
  set. Upstream takes every argument of a call with a locked prototype as consumed whole, so an
  `int` passed through `...` kept the whole register it travels in alive, and the `int`, and what
  the function returns where that is the same value, took the register's width. Marked with a
  `recore:` comment.

- `cpp/subflow.cc`, `SplitDatatype::RootPointer::backUpPointer`: a pointer is not followed back
  to a struct of size 0. A store of two array elements at once is split at the struct its
  address is in, and `buildPointers` takes the offset modulo that struct's size. A struct that
  is only named, as the prototypes of `kcfi.protos` name the kernel's, has size 0 in the
  engine, so the division killed the process. The store is now split at the pointer it goes
  through. Marked with a `recore:` comment.

- `cpp/type.hh` and `cpp/type.cc`, `TypeFactory::setFieldName`: names a field of a struct the
  session already holds. Upstream builds a struct whole and never changes it; `crates/decomp`
  names a field of a struct an agent named while the session runs, without a new process.
  Marked with `recore:` comments.

- `cpp/type.hh` and `cpp/type.cc`, `TypePointer::isLeftBy`, `cpp/typeop.cc`,
  `TypeOpIntAdd::propagateAddIn2Out`, and `cpp/ruleaction.cc`, `AddTreeState::calcSubtype`: a
  constant added to a pointer to a struct or union that leads out of it stays arithmetic on
  bytes, and says nothing of the type of what is there. Upstream takes the struct for an element
  of an array and prints `p[3].member`. In a kernel that is rarely one: the pointer is to the
  first member of a larger struct (a `sock` of a `tcp_sock`), or to a `list_head` inside one. An
  index known only at run time still steps over elements, and so does a constant within an array
  that the pointer's container is known to hold. So does a constant multiple of the struct's
  size whose result something else takes for a pointer to the same struct, such as the loop that
  comes back with it (`AddTreeState::stepsToElement`). A struct or union with the attribute
  `element="true"` is left out of the rule, and its pointers step as upstream's do: `bpf_insn`
  in a kernel, or the values on an interpreter's stack (`Datatype::isElement`), up to 64 KB
  ahead and 4 KB back, so that `p - table` names no element unless the table is lower than that.
  `crates/decomp` sets it on what the binary's types hold in arrays and never as a member, and
  on a union they hold in nothing, but on nothing that holds an array of no size. The cost is
  that `p[1].member` of a real array prints as bytes where the struct is a member of another
  too, as Duktape's `duk_tval` is, or where no type shows an array of it. And memory allocated
  behind one element of a static array still prints as the next element, as in sqlite's
  `vfstrace_register`. Marked with `recore:` comments.

- `cpp/ruleaction.hh` and `cpp/ruleaction.cc`, `AddTreeState::checkTerm`: a value read from a
  volatile register and added to a pointer is a distance in bytes, and no hint that the sum
  indexes an array. Upstream looks for the nearest array to index. An arm64 kernel keeps in
  `tpidr_el1` how far a processor's own data is from where the program has it, so
  `data->ignore_pid` came out as an element past the end of the `comm` before it. Marked with
  `recore:` comments.

- `cpp/type.hh` and `cpp/type.cc`, `TypeCode::isOffsetValid`: removed, so a PTRSUB off a pointer
  to a function is undone, as one off a number is. A variable can be typed as a pointer to a
  struct at first and as a pointer to a function later. Upstream then keeps the PTRSUB made for
  the struct, and `PrintC::opPtrsub` throws `PTRSUB off of non structured pointer type`. Marked
  with a `recore:` comment.

- `cpp/bitfield.cc`, `foldPtrsub` of `BitFieldInsertTransform` and `BitFieldPullTransform`: the
  PTRSUB that leads to a bitfield is marked as not printed only if the printer leaves it out.
  Upstream also marks one that leads to an inner struct with the bitfield in it. The printer does
  print that one, but it got no casts, so where its input's variable has another type, such as
  `void *`, the printer throws. Marked with `recore:` comments.

- `cpp/coreaction.cc`, `ActionSetCasts::apply`, and `cpp/funcdata.hh` and `cpp/funcdata_op.cc`,
  `opUnfoldPtrsub`: a PTRSUB folded into the load or store of a bitfield is not printed and gets no
  casts. Where its pointer has another type by the time casts are set, it leads to no bitfield, the
  printer prints it after all, and upstream throws `PTRSUB off of non-pointer type`. It is unfolded
  first now, with the loads and stores through it. Marked with `recore:` comments.

- `cpp/subflow.hh` and `cpp/subflow.cc`, `SplitDatatype::RootPointer::freePointerChain`: where a
  struct is loaded and stored back through one pointer, the load and the store share the operations
  that compute it. Upstream frees them for the load and then reads them for the store. Marked with a
  `recore:` comment.

- `cpp/merge.hh` and `cpp/merge.cc`, `Merge::mergeOp`: after each input it trims, it first tests the
  pair of variables that intersected before, in the new method `mergeTestOp`. Upstream tests every
  pair again, which takes the cube of the number of inputs for a join of hundreds. The result is the
  same. Marked with a `recore:` comment.

- `cpp/coreaction.cc`, `ActionUnjustifiedParams::apply`: where an input starts in the slot of a
  parameter and ends past it, the inputs in that slot stay as they are. Upstream throws `Cannot
  properly adjust input varnodes`, as for a split-off part of a function that uses its parent's
  structs on the stack. Marked with a `recore:` comment.

- What one decompilation leaves behind for the next, so that a function's C does not depend on what was
  decompiled before it. Marked with `recore:` comments.
  - `cpp/fspec.hh`, `cpp/fspec.cc` and `cpp/coreaction.cc`, `FuncProto::copyApart`, which
    `ActionDefaultParams::apply` uses in place of `copy`: the parameters of a function's prototype are
    symbols of its scope, and `copy` has every call to it share them. What upstream then recovers at
    one call changes the function and its other calls. `restore` puts a prototype back as `copyApart`
    copied it, and `swap` exchanges two, for `crates/decomp/shim`.
  - `cpp/funcdata.cc`, `Funcdata::clear`: forgets that types did not settle, which upstream keeps, so
    that a function analysed twice gets other types the second time.
  - `cpp/varmap.cc`, `ScopeLocal::resetLocalWindow`: forgets the type recommended for `this`. Upstream
    keeps it, so that it is known earlier when the function is analysed again.
  - `cpp/override.hh` and `cpp/override.cc`, `Override::copyFound`: the analysis of a function may add
    overrides, which stay for its next analysis. The shim keeps those it was given and puts them back.
  - `cpp/heritage.cc`, `HeritageInfo::reset`: goes back to the space's own delay of dead code removal.
    Upstream keeps the one an override set, which `Funcdata::startProcessing` applies again anyway.
  - `cpp/globalcontext.hh`, `cpp/globalcontext.cc`, `cpp/partmap.hh`, `cpp/sleigh.hh` and
    `cpp/sleigh.cc`, `Sleigh::forgetContext`: takes back what decoded instructions set for the ones
    after them, such as the condition that Thumb's `it` gives the next four. Upstream keeps it, so code
    reached past an `it` decodes one way the first time and another once the `it` has been read.

- `languages/cip-51.sla`: built from `slaspec/`, upstream's `cip-51.slaspec` and
  `8051_main.sinc` with six changes, each marked with a `recore:` comment. To rebuild, run
  `support/sleigh cip-51.slaspec cip-51.sla` of the distribution in a copy of `slaspec/`.
  - `PTRSIZE` is 3. The distribution's own `cip-51.sla` has a 16-bit code space, though
    `8051.ldefs` lists the language as 24 bits wide. With 24 bits a code address is
    `bank << 16 | address`, and `LJMP`, `LCALL`, `AJMP` and `ACALL` stay in the bank of their
    instruction.
  - `@A+DPTR` is an address in the bank of its instruction too, where upstream has bank 0: a
    table read with `MOVC` lies in the bank of the code that reads it.
  - The direct addresses 0 to 7 are the registers `R0` to `R7`. Upstream has them as internal
    memory, apart from the registers, so a value that C51 moves from one register to another
    by its address was lost.
  - Each flag is a register of its own, `CY`, `AC`, `F0`, `RS1`, `RS0`, `OV` and `F1`, as in the
    x86 and AArch64 languages. Upstream keeps them as bits of one register `PSW`, so a test of
    the carry flag is a shift and a mask in the C. The status word is put together where code
    reads it whole and taken apart where code writes it; a bit address in it is its flag, and
    `P` is the parity of `A`. Three things upstream has wrong went with the rewrite: `ADDC`
    and `SUBB` lost the carry out when operand plus carry wrapped, `ADD`, `ADDC` and `SUBB`
    left the overflow flag alone, and `ADD` and `ANL` wrote a sign and a zero flag into `F0`
    and `F1`. `AC` is still set by no instruction. `crates/decomp/tests/i8051_flags.rs` runs
    the p-code of every instruction that touches a flag against the processor's rules. The
    other variants `8051_main.sinc` serves upstream are not kept working.
  - The direct address 0x81 is the register `SP` that `PUSH`, `POP` and calls use. Upstream
    has a special function register there that they do not touch, so a frame that code sets
    up with `MOV A, SP` and `MOV SP, A` was no part of the stack.
  - Two operations more, `byteCases` and `wordCases`, which no instruction uses. `crates/decomp`
    reads a call to a routine of the C51 library that jumps to one of the cases listed after
    the call as a jump to what one of them gives, and a jump assist in `cip-51.pspec` says
    how the list is laid out, so a `switch` has each case by its value.

- `languages/cip-51.pspec`: of the special function registers and their bits, only those
  every 8051 has are named, `SCON` and `SBUF` under their usual names. Upstream names the
  registers of the Silicon Labs parts. The bits of internal memory have no names, where
  upstream's, such as `20.0`, read as numbers in C. The bytes 8 to 0x1f have no names either:
  upstream names them as the registers of banks 1 to 3, where most programs keep variables.
  The jump assists `byteCases` and `wordCases` say how C51 lists the cases of a `switch`;
  the engine reads a jump assist from the processor spec only. Marked with `recore:` comments.

- `languages/x86-64-golang.xml` and `languages/AARCH64-golang.xml`, which only a session of a Go
  program reads: the prototype `golang`, Go's calling convention for the functions of a program whose
  debug information says it has it, and `golang_write_barrier`, that of `runtime.gcWriteBarrier1` to
  `8`. Upstream has Go's in compiler specs of its own, which say nothing of how a struct is passed.

- `languages/keil-cx51.cspec`, each change marked with a `recore:` comment:
  - The stack is in `INTMEM`, where the language's pushes and calls keep it, with the stack
    change of a call and a range for locals to match. Upstream names `RAM`, which leaves every
    pushed return address in the C.
  - `EXTMEM` is global. Upstream leaves it out, and every store to external memory is dropped.
  - Parameters are in `R6R7`, `R4R5` and `R2R3`, of one or two bytes, and the result is in
    `R6R7` or `R4R5R6R7`, as in upstream's `mx51.cspec` for the same compiler. Upstream lists
    single registers, `R4` and `R5` first.
  - `CY`, `AC`, `OV`, `ACC`, `B`, `DPTR` and `R0` to `R7` are killed by a call, and the register
    bank and the user's flags are unaffected. Upstream has all of `PSW` unaffected, so a test
    of the carry flag after a call tests the flag from before it.
  - No `funcptr` element. Upstream's alignment of 2 has the engine clear the lowest bit of an
    address that code jumps or calls through, and 8051 code starts at any address.
  - A call fixup for each routine of the C51 library that does what C has an operator for,
    so that a call to one reads as the operator. `crates/core/data/keil-c51.lib` has what
    each routine is known by.

- `languages/sdcc-mcs51.cspec`: not from upstream. The 8051 as SDCC compiles for it, the
  `sdcc` compiler of the language in `8051.ldefs`: the first argument and the result in
  `DPL`, `DPH`, `B` and `A` by size, further arguments on the stack, no register kept
  across a call.

## Licences

- `cpp/`: Apache License 2.0 (`LICENSE`, `NOTICE`). Every file carries the Apache header. The three bison-generated parsers also carry the GPLv3 bison skeleton notice
  with its special exception, which permits distributing the generated parser under other terms.
- `languages/` and `slaspec/`: the files carry no header, and `sdcc-mcs51.cspec` is recore's. Upstream's `Ghidra/Processors/x86/certification.manifest`
  lists them as `GHIDRA`, its tag for Apache 2.0, and so do the ones for `AARCH64`, `8051` and `ARM`.
- `zlib/`: zlib licence (`zlib/LICENSE`).
