// C interface between recore and Ghidra's decompiler engine.
//
// One RdSession is one ghidra::Architecture: a program image, its symbol database and a
// SLEIGH translator. Sessions are independent of each other and may run on different
// threads, but a single session must only be used by one thread at a time. Three kinds of the
// engine's process-wide state are locked across sessions: `xml_lock` for session creation and
// every XML document parsed, `parse_lock` for the C parser, and a lock around C printing.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

#include "expression.hh"
#include "funcdata.hh"
#include "grammar.hh"
#include "sleigh_arch.hh"

using namespace ghidra;
using namespace std;

extern "C" {

struct RdSection {
  uint64_t addr;
  const uint8_t *data;
  size_t len;
  uint32_t readonly;
  uint32_t code;
};

// What a value is, whatever its type is called: RdParam::kind and RdDecompiled::return_kind.
// Unknown is a value the decompiler gave no type but its size, such as `undefined8`.
const uint32_t RD_KIND_UNKNOWN = 0;
const uint32_t RD_KIND_INT = 1;  // integers of either sign, booleans, characters and enums
const uint32_t RD_KIND_FLOAT = 2;
const uint32_t RD_KIND_POINTER = 3;
const uint32_t RD_KIND_AGGREGATE = 4;  // a struct, union or array by value

// What was learned of the function at `function` by decompiling it for its callers. `depth` tells apart
// what was learned of it knowing different things of others.
struct RdLearned {
  uint64_t function;
  int depth;
  bool operator<(const RdLearned &other) const { return tie(function, depth) < tie(other.function, other.depth); }
};

struct RdParam {
  const char *type_name;
  const char *storage;  // register name, or "<space>:<offset>"
  const char *name;     // the name its prototype was declared with, empty for one without
  uint32_t size;
  uint32_t kind;
};

// Memory outside the stack that a function reads or writes as a variable: where it is, and
// what the function takes it for.
struct RdGlobal {
  uint64_t addr;
  uint32_t size;
  uint32_t kind;
};

// Bits of RdDecompiled::flags.
const uint32_t RD_BAD_DATA = 4;        // flow ran into bytes that do not decode
const uint32_t RD_UNIMPLEMENTED = 8;  // flow hit an instruction without p-code semantics
const uint32_t RD_RETURNS_VALUE = 16;

// The kinds of rd_fold.
enum : uint32_t {
  RD_FOLD_READS,
  RD_FOLD_ATOMIC_LOAD,
  RD_FOLD_ATOMIC_STORE,
  RD_FOLD_OPENS_USER_ACCESS,
  RD_FOLD_CLOSES_USER_ACCESS,
  RD_FOLD_LEFT_OVER,
  RD_FOLD_STACK_CANARY,
  RD_FOLD_STACK_CANARY_CHECK,
  RD_FOLD_BUG,
  RD_FOLD_WARN,
  RD_FOLD_CFI_FAILURE,
  RD_FOLD_TRAP,
  RD_FOLD_UBSAN_TRAP,
};

// Pointers stay valid until the next call on the same session.
struct RdDecompiled {
  const char *c_text;
  const char *return_type;
  const RdParam *params;
  size_t param_count;
  // Jump tables the decompiler ended up with: the indirect jump's address, and for table i
  // jump_counts[i] consecutive entries of jump_targets (in table order, duplicates kept).
  const uint64_t *jump_addrs;
  const size_t *jump_counts;
  size_t jump_table_count;
  const uint64_t *jump_targets;
  uint32_t flags;
  // The function's data flow after simplification, if rd_set_flow asked for it: see `dump_flow`.
  const char *flow;
  // The function's variables, a line each: the name, a tab, and the place rd_name_local takes.
  const char *locals;
  // What the function returns, and its size in bytes.
  uint32_t return_kind;
  uint32_t return_size;
  const RdGlobal *globals;
  size_t global_count;
  // What the C names at each load and store, if rd_set_members asked for it: see `dump_members`.
  const char *members;
};

// What struct recovery hands to recore and gets back: see `recover_structs`, and
// crates/decomp/src/ffi.rs for each field.
struct RdObject {
  int64_t low, high;
  uint8_t locked, global, number;
  const char *label;
};
struct RdRoot {
  uint32_t object;
  const char *reg;
  uint64_t stack;
  int64_t offset;
};
struct RdAccess {
  uint32_t object;
  int64_t offset;
  uint32_t size;
  uint8_t kind;
};
struct RdLink {
  uint32_t object;
  int64_t offset;
  uint32_t child;
};
struct RdStride {
  uint32_t object;
  uint64_t stride;
};
struct RdPass {
  uint32_t object;
  uint64_t callee;
  const char *reg;
  uint64_t stack;
  int64_t offset;
};
struct RdEvidence {
  uint64_t function;
  uint32_t pointer;
  const RdObject *objects;
  size_t object_count;
  const RdRoot *roots;
  size_t root_count;
  const RdAccess *accesses;
  size_t access_count;
  const RdLink *links;
  size_t link_count;
  const RdStride *strides;
  size_t stride_count;
  const RdPass *passed;
  size_t pass_count;
};
// What calls to a function there may be that rd_callers does not give: none, some recore cannot see,
// or some it can.
enum { RD_NO_OTHERS = 0, RD_OTHERS_UNSEEN = 1, RD_OTHERS_SEEN = 2 };
struct RdPlan {
  // Types to rename before the new ones are defined, each with its new name.
  const char *const *retired;
  size_t retired_count;
  const char *xml;
  const char *const *names;
  const char *const *recovered;
  const uint8_t *arrays;
  size_t recovered_count;
  const char *const *warnings;
  size_t warning_count;
};
typedef int (*RdPlanHook)(void *ctx, const RdEvidence *evidence, RdPlan *out);
typedef void (*RdWrappedHook)(void *ctx, uint64_t function, const char *name);

}  // extern "C"

namespace {

// Serves bytes straight from the sections handed over by recore; no file is parsed.
class SectionImage : public LoadImage {
  struct Section {
    uintb addr;
    vector<uint1> data;
    bool readonly;
    bool code;
    uintb end() const { return addr + data.size(); }
  };
  vector<Section> sections;  // sorted by address, non-overlapping

  const Section *find(uintb addr) const {
    auto iter = upper_bound(sections.begin(), sections.end(), addr,
                            [](uintb a, const Section &s) { return a < s.addr; });
    if (iter == sections.begin()) return nullptr;
    --iter;
    return addr < iter->end() ? &*iter : nullptr;
  }

 public:
  string language;             // SLEIGH language and compiler id, such as x86:LE:32:default:windows
  AddrSpace *space = nullptr;  // the space the code is in, known once the translator exists
  AddrSpace *constant = nullptr;
  VarnodeData assist_place;  // a temporary no instruction and no analysis uses, known with it
  // While a function is being decompiled, no other function's entry decodes: see `hidden`.
  unordered_set<uint64_t> entries;  // every declared function start
  set<pair<uint64_t, uint64_t>> allowed;  // (function, entry) pairs exempt from the above
  uint64_t current = ~(uint64_t)0;  // the function being decompiled, or none

  // A range of addresses that holds the bytes found elsewhere: `[start, end)` is the code from
  // `target` on, as each bank of banked code shows the code all banks share. Sorted by start.
  struct Mirror {
    uintb start, end, target;
  };
  vector<Mirror> mirrors;
  // Addresses a jump or call does not stay at: code there only passes control on to the other
  // address, as a trampoline into another bank does.
  unordered_map<uint64_t, uint64_t> redirects;
  // Calls that never return to the code after them, because the routine they call takes its
  // return address as the address of a table and jumps to an entry of it: each with the
  // register the routine picks the entry by.
  // A call that is a jump to one of several places, picked by `selector`. With `cases`, the
  // compiler spec's jump assist `assist` says where from `count` cases listed at `list`.
  struct SwitchCall {
    VarnodeData selector;
    bool cases;
    uintb assist, count, list;
  };
  unordered_map<uint64_t, SwitchCall> switch_calls;
  // Calls followed by data that the routine they call reads and returns past: each with the
  // number of bytes.
  unordered_map<uint64_t, int4> data_after;
  // Code runs from the end of one function into the start of the next on purpose, to share
  // that one's code: see rd_functions_run_on. `runs_on` holds the functions that do so where
  // the others do not: see rd_runs_on.
  bool functions_run_on = false;
  set<uint64_t> runs_on;
  // Whether any instruction is folded: see rd_fold.
  bool folds = false;
  // Instructions of an idiom, each with the word to read in its place.
  unordered_map<uint64_t, uint32_t> reads_as;
  // Instructions that read as one of OPERATIONS, and the index the engine knows the first by.
  unordered_map<uint64_t, pair<uint4, uint32_t>> operations;
  uint4 first_operation = 0;
  // The engine's operations for arm64's `hvc` and `smc`, and the registers `x0` to `x7`. They hold
  // the arguments, and the first four then the results. Empty for other processors.
  vector<uintb> monitor_calls;
  VarnodeData monitor_registers[8];
  // The loads and the stores that atomic operations are made of.
  unordered_set<uint64_t> atomic_loads, atomic_stores;
  // The registers that instructions of an idiom leave without a value of the program's.
  unordered_map<uint64_t, uint32_t> left_over;
  // The loads of the canary and the checks of it, each with the register that holds it.
  unordered_map<uint64_t, uint32_t> canary_loads, canary_checks;
  // The addresses that `reads_as` is decoded at: those of its instructions with this bit turned
  // over, where no image has code. The engine keeps what it decoded by address, and the listing
  // shows the instruction that is there.
  static constexpr uint64_t ASIDE = (uint64_t)1 << 62;

  SectionImage(const string &lang, const RdSection *secs, size_t count)
      : LoadImage("recore"), language(lang) {
    for (size_t i = 0; i < count; ++i)
      sections.push_back({secs[i].addr, vector<uint1>(secs[i].data, secs[i].data + secs[i].len),
                          secs[i].readonly != 0, secs[i].code != 0});
    sort(sections.begin(), sections.end(),
         [](const Section &a, const Section &b) { return a.addr < b.addr; });
  }

  // Memory the program has that no section holds bytes for: see rd_zero_filled.
  vector<pair<uint64_t, uint64_t>> zero_filled;

  // Whether `addr` is in the program's memory, or right past zero-filled memory, as `end` is.
  bool mapped(uintb addr) const {
    return find(addr) != nullptr || any_of(zero_filled.begin(), zero_filled.end(), [&](const pair<uint64_t, uint64_t> &range) { return addr >= range.first && addr <= range.second; });
  }

  // Where the bytes at `addr` are kept, and in `room` how many lie there in a row.
  uintb kept(uintb addr, uintb &room) const {
    room = ~(uintb)0;
    auto iter = upper_bound(mirrors.begin(), mirrors.end(), addr,
                            [](uintb a, const Mirror &m) { return a < m.start; });
    if (iter != mirrors.end()) room = iter->start - addr;
    if (iter == mirrors.begin()) return addr;
    --iter;
    if (addr >= iter->end) return addr;
    room = iter->end - addr;
    return iter->target + (addr - iter->start);
  }

  // Where a jump or call to `addr` goes.
  uintb reached(uintb addr) const {
    uintb room;
    addr = kept(addr, room);
    auto found = redirects.find(addr);
    return found == redirects.end() ? addr : found->second;
  }

  // Whether the instruction at `addr` is kept from the function being decompiled, because it is
  // where another function starts. Flow that runs or jumps into another function is then cut
  // off with a "bad instruction" warning instead of being followed. That happens after a call
  // the engine does not know to be non-returning, and one such miss can chain through
  // thousands of functions. The engine's own flow bounds (FlowInfo::setRange) cannot do
  // this: a restart drops them, and a fall-through across the bound fails the function.
  bool hidden(uintb addr) const {
    if (current == ~(uint64_t)0) return false;
    uintb room;
    addr = kept(addr, room);
    if (addr == current || entries.count(addr) == 0 || allowed.count({current, addr}) != 0) return false;
    const Section *sec = find(addr);
    return sec != nullptr && sec->code;
  }

  // The instruction decoder reads a fixed window ahead, so a request may run past the end of a
  // section. Like Ghidra's own loaders, pad with zeros and fail only if the first byte is unmapped.
  // Only the code space has bytes: an address in another space is not one of a section.
  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    uintb cur = addr.getOffset();
    int4 done = 0;
    if (!reads_as.empty()) {
      auto word = reads_as.find(cur ^ ASIDE);
      if (word != reads_as.end() && find(cur) == nullptr) {
        memset(ptr, 0, size);
        for (int4 i = 0; i < min(size, 4); ++i) ptr[i] = (uint1)(word->second >> 8 * i);
        return;
      }
    }
    while (done < size && addr.getSpace() == space) {
      uintb room;
      uintb from = kept(cur, room);
      const Section *sec = find(from);
      if (sec == nullptr) break;
      int4 count = (int4)min<uintb>(min<uintb>(size - done, sec->end() - from), room);
      memcpy(ptr + done, sec->data.data() + (from - sec->addr), count);
      done += count;
      cur += count;
    }
    if (done == 0) {
      ostringstream msg;
      msg << "No bytes at 0x" << hex << addr.getOffset();
      throw DataUnavailError(msg.str());
    }
    memset(ptr + done, 0, size - done);
  }

  // The decompiler only trusts memory contents (jump tables, constants) inside these ranges.
  void getReadonly(RangeList &list) const override {
    for (const Section &sec : sections)
      if (sec.readonly && !sec.data.empty()) list.insertRange(space, sec.addr, sec.end() - 1);
  }

  bool is_monitor_call(uintb operation) const {
    return std::find(monitor_calls.begin(), monitor_calls.end(), operation) != monitor_calls.end();
  }

  // The instruction at `at`, or 0 where the file has none.
  uint32_t word(uint64_t at) const {
    const Section *section = find(at);
    if (section == nullptr) return 0;
    const uint1 *bytes = section->data.data() + (at - section->addr);
    return bytes[0] | bytes[1] << 8 | bytes[2] << 16 | (uint32_t)bytes[3] << 24;
  }

  string getArchType() const override { return language; }
  void adjustVma(long) override {}
};

// Hands on the p-code of one instruction with its jumps and calls going where the image says
// they go.
class Retargeted : public PcodeEmit {
  PcodeEmit &out;
  const SectionImage &image;
  const SectionImage::SwitchCall *selector;  // set for a call that is a jump through a table

 public:
  bool runs_on = true;  // whether control passes on to the next instruction

  Retargeted(PcodeEmit &o, const SectionImage &i, const SectionImage::SwitchCall *s) : out(o), image(i), selector(s) {}
  void dump(const Address &addr, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
    runs_on = opc != CPUI_BRANCH && opc != CPUI_BRANCHIND && opc != CPUI_RETURN && selector == nullptr;
    if (selector != nullptr) {
      // All the instruction does is hand control to the routine, which jumps on. The return
      // address it pushes for the routine to find its table by is not left on the stack.
      if (opc != CPUI_CALL) return;
      VarnodeData input = selector->selector;
      if (selector->cases) {
        // Where the jump goes is what the assist makes of the selector. The engine works the
        // places and the value of each case out from that, and switches on the selector.
        uint4 wide = image.assist_place.size;
        VarnodeData place = image.assist_place;
        VarnodeData inputs[4] = {{image.constant, selector->assist, 4}, input, {image.constant, selector->count, wide}, {image.constant, selector->list, wide}};
        out.dump(addr, CPUI_CALLOTHER, &place, inputs, 4);
        input = place;
      }
      out.dump(addr, CPUI_BRANCHIND, nullptr, &input, 1);
      return;
    }
    bool direct = opc == CPUI_BRANCH || opc == CPUI_CBRANCH || opc == CPUI_CALL;
    if (direct && vars[0].space == image.space) vars[0].offset = image.reached(vars[0].offset);
    out.dump(addr, opc, outvar, vars, isize);
  }
};

// Hands on the p-code of an instruction decoded elsewhere as that of the one at `at`.
class Placed : public PcodeEmit {
  PcodeEmit &out;
  const Address &at;

 public:
  Placed(PcodeEmit &o, const Address &a) : out(o), at(a) {}
  void dump(const Address &from, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
    // A branch goes as far from here as it does from there.
    if (opc == CPUI_BRANCH && vars[0].space == at.getSpace()) vars[0].offset += at.getOffset() - from.getOffset();
    out.dump(at, opc, outvar, vars, isize);
  }
};

// The operations an idiom can read as, which come after the processor's own. The next to last two
// are not printed. One stands before the load of an atomic operation: see Heritage::guardAtomicLoads.
// The other sets a register that an idiom leaves without a value of the program's: see
// AncestorRealistic::enterNode. The last gives a result of an `hvc` or `smc` but the first.
static const char *const OPERATIONS[] = {"uaccess_ttbr0_enable", "uaccess_ttbr0_disable", "stack_canary", "stack_canary_check", "BUG", "WARN", "cfi_failure", "__builtin_trap", "__builtin_ubsantrap", "atomic_load", "left_over", "smccc_result"};
enum : uint4 { OPENS_USER_ACCESS, CLOSES_USER_ACCESS, STACK_CANARY, STACK_CANARY_CHECK, BUG, WARN, CFI_FAILURE, TRAP, UBSAN_TRAP, ATOMIC_LOAD, LEFT_OVER, SMCCC_RESULT };

// Hands on the p-code of an instruction, with what `hvc` and `smc` take and return: the
// processor's description has them read and write nothing. A caller finds `x4` to `x17` as they were since
// version 1.1 of Arm's convention, which is what the kernel's inlined calls count on.
class Returning : public PcodeEmit {
  PcodeEmit &out;
  const SectionImage &image;
  const int4 arguments;

 public:
  Returning(PcodeEmit &o, const SectionImage &i, int4 count) : out(o), image(i), arguments(count) {}
  void dump(const Address &addr, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
    if (opc != CPUI_CALLOTHER || !image.is_monitor_call(vars[0].offset)) {
      out.dump(addr, opc, outvar, vars, isize);
      return;
    }
    vector<VarnodeData> in(vars, vars + isize);
    in.insert(in.end(), image.monitor_registers, image.monitor_registers + arguments);
    VarnodeData result = image.monitor_registers[0];
    out.dump(addr, opc, &result, in.data(), in.size());
    for (uintb i = 1; i < 4; ++i) {
      result = image.monitor_registers[i];
      VarnodeData in[] = {{image.constant, image.first_operation + SMCCC_RESULT, 4}, {image.constant, i, 4}};
      out.dump(addr, CPUI_CALLOTHER, &result, in, 2);
    }
  }
};

// Which of the registers `x0` to `x7` an instruction reads and which it sets, a bit for each.
class Touched : public PcodeEmit {
  const VarnodeData &first;

  uint4 bit(const VarnodeData &place) const {
    return place.space == first.space && place.offset >= first.offset && place.offset < first.offset + 64 ? 1 << (place.offset - first.offset) / 8 : 0;
  }

 public:
  uint4 reads = 0, sets = 0;
  Touched(const VarnodeData &x0) : first(x0) {}
  void dump(const Address &, OpCode, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
    for (int4 i = 0; i < isize; ++i) reads |= bit(vars[i]) & ~sets;
    if (outvar != nullptr) sets |= bit(*outvar);
  }
};

// The translator, which decodes what the image lets the function being decompiled see.
class SectionSleigh : public Sleigh {
  const SectionImage &image;

 public:
  SectionSleigh(SectionImage *img, ContextDatabase *context) : Sleigh(img, context), image(*img) {}

  void getUserOpNames(vector<string> &names) const override {
    Sleigh::getUserOpNames(names);
    names.insert(names.end(), begin(OPERATIONS), end(OPERATIONS));
  }

  int4 oneInstruction(PcodeEmit &emit, const Address &addr) const override {
    if (image.monitor_calls.empty()) return instruction(emit, addr);
    bool calls = (image.word(addr.getOffset()) & 0xffe0001e) == 0xd4000002;  // hvc, smc
    Returning returning(emit, image, calls ? monitor_arguments(addr) : 0);
    return instruction(returning, addr);
  }

 private:
  // How many registers from `x0` on the code before the `hvc` or `smc` at `call` sets for it, which
  // are its arguments. The search goes back to where control comes from elsewhere for sure, such as
  // a call, and not past the function's start. The arguments end before the first register that the
  // code reads itself after it sets it, other than to branch on it: it only computes with that one.
  int4 monitor_arguments(const Address &call) const {
    const int4 FARTHEST = 32;
    uint4 sets = 0, reads = 0;
    for (int4 back = 1; back <= FARTHEST && image.current != ~(uint64_t)0 && call.getOffset() >= image.current + 4 * back; ++back) {
      Address at = call - 4 * back;
      uint32_t word = image.word(at.getOffset());
      if ((word & 0x7c000000) == 0x14000000 || (word & 0xfe000000) == 0xd6000000 || (word & 0xff000000) == 0xd4000000) break;  // b, bl, br, ret, traps
      if ((word & 0x7c000000) == 0x34000000) continue;  // cbz, cbnz, tbz, tbnz
      Touched touched(image.monitor_registers[0]);
      try {
        Sleigh::oneInstruction(touched, at);
      } catch (const LowlevelError &) {
        break;
      }
      sets |= touched.sets;
      reads |= touched.reads & ~sets;
    }
    uint4 scratch = sets & reads, arguments = sets & ((scratch & -scratch) - 1);
    int4 count = 0;
    while (arguments >> count != 0) ++count;
    return count;
  }

  int4 instruction(PcodeEmit &emit, const Address &addr) const {
    uintb at = addr.getOffset();
    if (image.hidden(at)) throw BadDataError("The instruction is the entry of another function");
    if (image.folds && image.current != ~(uint64_t)0) {
      auto operation = image.operations.find(at);
      if (operation != image.operations.end()) {
        uint4 index = operation->second.first;
        VarnodeData in[] = {{getConstantSpace(), image.first_operation + index, 4}, {getConstantSpace(), operation->second.second, 4}};
        emit.dump(addr, CPUI_CALLOTHER, nullptr, in, index == UBSAN_TRAP ? 2 : 1);
        if (index != ATOMIC_LOAD) return 4;
      }
      // One of OPERATIONS that gives a register its value.
      auto gives = [&](uint4 operation, uint32_t reg) {
        VarnodeData value = getRegister("x" + to_string(reg));
        VarnodeData index = {getConstantSpace(), image.first_operation + operation, 4};
        emit.dump(addr, CPUI_CALLOTHER, &value, &index, 1);
        return 4;
      };
      auto left = image.left_over.find(at);
      if (left != image.left_over.end()) return gives(LEFT_OVER, left->second);
      auto canary = image.canary_loads.find(at);
      if (canary != image.canary_loads.end()) return gives(STACK_CANARY, canary->second);
      auto check = image.canary_checks.find(at);
      if (check != image.canary_checks.end()) {
        VarnodeData in[] = {{getConstantSpace(), image.first_operation + STACK_CANARY_CHECK, 4}, getRegister("x" + to_string(check->second))};
        emit.dump(addr, CPUI_CALLOTHER, nullptr, in, 2);
        // What the slot held is no argument of the next call and no result.
        return check->second < 8 ? gives(LEFT_OVER, check->second) : 4;
      }
      if (image.reads_as.count(at) != 0) {
        Placed placed(emit, addr);
        return Sleigh::oneInstruction(placed, Address(addr.getSpace(), at ^ SectionImage::ASIDE));
      }
    }
    bool runs_on = image.functions_run_on || image.runs_on.count(image.current) != 0;
    if (image.mirrors.empty() && image.redirects.empty() && image.switch_calls.empty() && image.data_after.empty() && !runs_on)
      return Sleigh::oneInstruction(emit, addr);
    auto jump = image.switch_calls.find(at);
    Retargeted retargeted(emit, image, jump == image.switch_calls.end() ? nullptr : &jump->second);
    int4 length = Sleigh::oneInstruction(retargeted, addr);
    auto data = image.data_after.find(at);
    if (data != image.data_after.end()) length += data->second;
    if (runs_on && retargeted.runs_on && image.hidden(at + length)) {
      // The function ends by running into the next one: it calls that one and returns, as the
      // engine has it for a jump that is a tail call.
      VarnodeData next = {image.space, at + length, 1};
      emit.dump(addr, CPUI_CALL, nullptr, &next, 1);
      VarnodeData nowhere = {getConstantSpace(), 0, 1};
      emit.dump(addr, CPUI_RETURN, nullptr, &nowhere, 1);
    }
    return length;
  }
};

// The global scope, which declares a function the first time the engine looks for it by its
// address or name. A large program has hundreds of thousands of functions, and each declared
// comes with a scope of its own for its locals: declaring all of them took seconds and
// gigabytes, for a session that decompiles a few.
class LazyScope : public ScopeInternal {
  struct Pending {
    string name;  // the name it was first given; empty for the engine's own
    bool noreturn;
  };
  map<Address, Pending> pending;
  // The pending functions with a name, by name and then address.
  set<pair<string, Address>> pending_names;
  // What was said of pending functions, done to each as it is declared.
  multimap<Address, std::function<void(Funcdata &)>> facts;
  // The symbols one decompilation put here with a type it only inferred, while it runs.
  set<Symbol *> guesses;
  bool guessing = false;
  // The functions the last decompilation found by address.
  mutable vector<uint64_t> looked_up;

  void addSymbolInternal(Symbol *sym) override {
    ScopeInternal::addSymbolInternal(sym);
    if (guessing && !sym->isTypeLocked()) guesses.insert(sym);
  }

  // Declares the pending function at `at`, which must be one.
  void declare_one(map<Address, Pending>::iterator at) {
    Address addr = at->first;
    Pending function = std::move(at->second);
    // Out of the tables first, for adding the function looks up its address again.
    pending.erase(at);
    if (function.name.empty())
      glb->nameFunction(addr, function.name);
    else
      pending_names.erase({function.name, addr});
    Funcdata *fd = addFunction(addr, function.name)->getFunction();
    if (function.noreturn) fd->getFuncProto().setNoReturn(true);
    auto said = facts.equal_range(addr);
    for (auto fact = said.first; fact != said.second; ++fact) fact->second(*fd);
    facts.erase(said.first, said.second);
  }

  // Declares the pending function at `at`, which must be one, after the pending functions of
  // its name below it, by address. The engine tells functions of one name apart by the order
  // they were declared in, which this keeps the order of their addresses, as when all went in
  // at once.
  void declare(map<Address, Pending>::iterator at) {
    if (at->second.name.empty()) return declare_one(at);
    const pair<string, Address> last = {at->second.name, at->first};
    for (auto named = pending_names.lower_bound({last.first, Address(Address::m_minimal)}); named != pending_names.end() && *named <= last;
         named = pending_names.lower_bound({last.first, Address(Address::m_minimal)}))
      declare_one(pending.find(named->second));
  }

  // Declares the pending functions whose symbol overlaps [addr, addr + size). A function's
  // symbol covers the engine's least size for one from its entry: on ARM, the address a Thumb
  // function's pointer holds, one past its entry, is in it.
  void declare_range(const Address &addr, int4 size) const {
    LazyScope *self = const_cast<LazyScope *>(this);
    uintb reach = glb->min_funcsymbol_size - 1;
    Address first(addr.getSpace(), addr.getOffset() - min(addr.getOffset(), reach));
    for (auto at = self->pending.lower_bound(first);
         at != self->pending.end() && at->first.getSpace() == addr.getSpace() && at->first.getOffset() - first.getOffset() < (uintb)size + reach;
         at = self->pending.lower_bound(first))
      self->declare(at);
  }

  // The pending function of no name of its own that goes by `nm`, the name the engine gives it:
  // `func_` and its address as the engine prints one, such as `func_0x00401000`. A function
  // given that same name outright is declared in its own turn, not by address with this one.
  map<Address, Pending>::iterator unnamed(const string &nm) const {
    LazyScope *self = const_cast<LazyScope *>(this);
    const string prefix = "func_0x";
    if (nm.compare(0, prefix.size(), prefix) != 0 || nm.size() == prefix.size()) return self->pending.end();
    char *end = nullptr;
    uintb offset = strtoull(nm.c_str() + prefix.size(), &end, 16);
    if (*end != 0) return self->pending.end();
    auto found = self->pending.find(Address(glb->getDefaultCodeSpace(), offset));
    if (found == self->pending.end() || !found->second.name.empty()) return self->pending.end();
    string generated;
    glb->nameFunction(found->first, generated);
    return generated == nm ? found : self->pending.end();
  }

 public:
  explicit LazyScope(Architecture *g) : ScopeInternal(0, "", g) {}

  void removeSymbol(Symbol *symbol) override {
    guesses.erase(symbol);
    ScopeInternal::removeSymbol(symbol);
  }

  // The engine names each global a function uses and gives it the type and size it has there, and
  // the next function that uses the global then takes both as declared. So what a decompilation
  // adds between `guess` and `forget_guesses` goes with it, and each function finds its own.
  void guess() {
    guessing = true;
    looked_up.clear();
  }
  void forget_guesses() {
    guessing = false;
    for (Symbol *symbol : set<Symbol *>(std::move(guesses))) ScopeInternal::removeSymbol(symbol);
    guesses.clear();
  }

  // Does `fact` to the function at `addr` as it is declared, and says so, if it is pending.
  bool when_declared(const Address &addr, std::function<void(Funcdata &)> &fact) {
    if (pending.count(addr) == 0) return false;
    facts.emplace(addr, std::move(fact));
    return true;
  }

  // Records a function to declare when it is looked for, under the name it is first given, as
  // a function declared at once keeps, and never returning if any declaration says so. One
  // already declared is only marked.
  void defer(const Address &addr, const string &name, bool noreturn) {
    if (Funcdata *fd = ScopeInternal::findFunction(addr)) {
      if (noreturn) fd->getFuncProto().setNoReturn(true);
      return;
    }
    auto found = pending.find(addr);
    if (found != pending.end()) {
      found->second.noreturn = found->second.noreturn || noreturn;
      return;
    }
    pending.emplace(addr, Pending{name, noreturn});
    if (!name.empty()) pending_names.emplace(name, addr);
  }

  MapEntry *findAddr(const Address &addr, const Address &usepoint) const override {
    declare_range(addr, 1);
    return ScopeInternal::findAddr(addr, usepoint);
  }
  MapEntry *findContainer(const Address &addr, int4 size, const Address &usepoint) const override {
    declare_range(addr, size);
    return ScopeInternal::findContainer(addr, size, usepoint);
  }
  MapEntry *findClosestFit(const Address &addr, int4 size, const Address &usepoint) const override {
    declare_range(addr, size);
    return ScopeInternal::findClosestFit(addr, size, usepoint);
  }
  MapEntry *findOverlap(const Address &addr, int4 size) const override {
    declare_range(addr, size);
    return ScopeInternal::findOverlap(addr, size);
  }
  Funcdata *findFunction(const Address &addr) const override {
    declare_range(addr, 1);
    Funcdata *fd = ScopeInternal::findFunction(addr);
    if (guessing && fd != nullptr) looked_up.push_back(fd->getAddress().getOffset());
    return fd;
  }
  const vector<uint64_t> &found() const { return looked_up; }
  // The nearest symbol wholly before `addr`, or starting after it, may be a pending function:
  // the nearest of those is declared, which the search then finds unless a symbol lies nearer.
  MapEntry *findSymbolBefore(const Address &addr, const Address &usepoint) const override {
    LazyScope *self = const_cast<LazyScope *>(this);
    uintb reach = glb->min_funcsymbol_size - 1;
    if (addr.getOffset() > reach) {
      auto after = self->pending.lower_bound(Address(addr.getSpace(), addr.getOffset() - reach));
      if (after != self->pending.begin() && prev(after)->first.getSpace() == addr.getSpace()) self->declare(prev(after));
    }
    return ScopeInternal::findSymbolBefore(addr, usepoint);
  }
  MapEntry *findSymbolAfter(const Address &addr, const Address &usepoint) const override {
    LazyScope *self = const_cast<LazyScope *>(this);
    auto after = self->pending.upper_bound(addr);
    if (after != self->pending.end() && after->first.getSpace() == addr.getSpace()) self->declare(after);
    return ScopeInternal::findSymbolAfter(addr, usepoint);
  }
  void findByName(const string &nm, vector<Symbol *> &res) const override {
    LazyScope *self = const_cast<LazyScope *>(this);
    // Every function of the name, the last by address taking those before it along.
    auto after = self->pending_names.lower_bound({nm, Address(Address::m_maximal)});
    if (after != self->pending_names.begin() && prev(after)->first == nm) self->declare(self->pending.find(prev(after)->second));
    auto generated = unnamed(nm);
    if (generated != self->pending.end()) self->declare(generated);
    ScopeInternal::findByName(nm, res);
  }
  bool isNameUsed(const string &nm, const Scope *op2) const override {
    auto named = pending_names.lower_bound({nm, Address(Address::m_minimal)});
    if (named != pending_names.end() && named->first == nm) return true;
    return unnamed(nm) != pending.end() || ScopeInternal::isNameUsed(nm, op2);
  }
};

// The members of a struct or a union.
static vector<const TypeField *> members_of(const Datatype *type) {
  vector<const TypeField *> out;
  if (type->getMetatype() == TYPE_STRUCT) {
    const TypeStruct *whole = static_cast<const TypeStruct *>(type);
    for (auto it = whole->beginField(); it != whole->endField(); ++it) out.push_back(&*it);
  } else if (type->getMetatype() == TYPE_UNION) {
    for (int4 i = 0; i < type->numDepend(); ++i) out.push_back(static_cast<const TypeUnion *>(type)->getField(i));
  }
  return out;
}

// Whether a member is a struct or union without a name inside another, which debug information's
// readers call `anon_` and its offset: see `btf.rs` and `dwarf.rs`.
static bool is_unnamed(const TypeField &field) {
  if (field.name.compare(0, 5, "anon_") != 0) return false;
  ostringstream name;
  name << "anon_" << hex << field.offset;
  const type_metatype kind = field.type->getMetatype();
  return field.name == name.str() && (kind == TYPE_STRUCT || kind == TYPE_UNION) && field.type->getName().compare(0, 5, "anon_") == 0;
}

// How far a walk goes into the unnamed members of a struct: this deep, and over this many members
// in all. Malformed debug information can hold an unnamed struct in itself, or twice at each level.
struct UnnamedWalk {
  int4 depth = 16;
  int4 members = 2000;
};

// Whether each name C finds in a struct or union, those in unnamed members and of bitfields
// included, is there once. Not known, and so false, past the bounds of the walk.
static bool names_once(const Datatype *type, set<string> &names, UnnamedWalk &left) {
  if (left.depth == 0) return false;
  --left.depth;
  for (const TypeField *field : members_of(type))
    if (--left.members < 0 || (is_unnamed(*field) ? !names_once(field->type, names, left) : !names.insert(field->name).second)) return false;
  if (type->getMetatype() == TYPE_STRUCT) {
    const TypeStruct *whole = static_cast<const TypeStruct *>(type);
    for (int4 i = 0; i < whole->numBitFields(); ++i)
      if (--left.members < 0 || !names.insert(whole->getBitField(i).name).second) return false;
  }
  ++left.depth;
  return true;
}

// The address of bytes that `vn` always holds, or none. `reader` may put it in memory whose type
// nothing tells: then it is one in `strings`, where Go keeps only text.
static Address constant_bytes(const Architecture *arch, const Varnode *vn, const PcodeOp *reader, const pair<uintb, uintb> &strings) {
  while (vn->isWritten() && (vn->getDef()->code() == CPUI_COPY || vn->getDef()->code() == CPUI_CAST)) vn = vn->getDef()->getIn(0);
  if (vn->getType()->getMetatype() == TYPE_UNKNOWN) {
    const bool text = vn->isConstant() && vn->getOffset() >= strings.first && vn->getOffset() < strings.second;
    if (!text || reader == nullptr || reader->code() != CPUI_STORE) return Address();
  } else {
    if (vn->getType()->getMetatype() != TYPE_PTR) return Address();
    const Datatype *bytes = ((const TypePointer *)vn->getType())->getPtrTo();
    if (bytes->getMetatype() == TYPE_ARRAY) bytes = ((const TypeArray *)bytes)->getBase();
    if (bytes->getSize() != 1) return Address();
  }
  // The address of a symbol is a place past the start of its space.
  if (vn->isWritten() && vn->getDef()->code() == CPUI_PTRSUB && vn->getDef()->getIn(0)->isConstant()) vn = vn->getDef()->getIn(1);
  return vn->isConstant() ? Address(arch->getDefaultDataSpace(), vn->getOffset()) : Address();
}

// Whether two values are computed the same way, as the same element of an array is found again for each
// of its members. The engine's `functionalEquality` looks at one operation only.
static bool same_value(const Varnode *one, const Varnode *other, int depth) {
  if (one == other) return true;
  if (one->isConstant() && other->isConstant()) return one->getOffset() == other->getOffset();
  if (depth == 0 || !one->isWritten() || !other->isWritten()) return false;
  const PcodeOp *made = one->getDef(), *again = other->getDef();
  if (made->code() != again->code() || made->isMarker() || made->isCall() || made->code() == CPUI_LOAD || made->numInput() != again->numInput()) return false;
  for (int4 i = 0; i < made->numInput(); ++i)
    if (!same_value(made->getIn(i), again->getIn(i), depth - 1)) return false;
  return true;
}

// The constant that goes to the word after the one `op` puts `vn` in: in memory, in a struct or among
// the arguments of a call. Or 0.
static uintb set_beside(const PcodeOp *op, const Varnode *vn) {
  if (op->isCall()) {
    // `memequal` takes two pointers before the length.
    for (int4 next = op->getSlot(vn) + 1; next < op->numInput(); ++next)
      if (op->getIn(next)->isConstant()) return op->getIn(next)->getOffset();
    return 0;
  }
  const int4 value = op->code() == CPUI_STORE ? 2 : 0;
  if ((op->code() != CPUI_STORE && op->code() != CPUI_COPY) || op->getIn(value) != vn) return 0;
  // A pointer without the constants added to it, and their sum.
  auto place = [](const Varnode *at) {
    uintb offset = 0;
    while (const PcodeOp *def = at->getDef()) {
      if ((def->code() == CPUI_INT_ADD || def->code() == CPUI_PTRSUB) && def->getIn(1)->isConstant()) offset += def->getIn(1)->getOffset();
      else if (def->code() == CPUI_PTRADD && def->getIn(1)->isConstant()) offset += def->getIn(1)->getOffset() * def->getIn(2)->getOffset();
      else if (def->code() != CPUI_COPY && def->code() != CPUI_CAST) break;
      at = def->getIn(0);
    }
    return make_pair(at, offset);
  };
  const uintb word = vn->getSize();
  auto after = [&](const PcodeOp *other) {
    if (other->code() != op->code() || !other->getIn(value)->isConstant()) return false;
    if (value == 2) {
      auto here = place(op->getIn(1)), there = place(other->getIn(1));
      return there.second == here.second + word && same_value(here.first, there.first, 4);
    }
    // Registers lie side by side too, whatever they hold.
    const Varnode *out = op->getOut();
    return (out->isAddrTied() || out->isProtoPartial()) && other->getOut()->getAddr() == out->getAddr() + word;
  };
  // The last one before `op`, or else the first one after it. A write barrier may lie between. The
  // two are near each other, and a function that fills a table has blocks of thousands of operations.
  const int near = 200;
  const auto last_before = [&](const BlockBasic *block, list<PcodeOp *>::const_iterator at) -> uintb {
    for (int left = near; left > 0 && at != block->beginOp(); --left)
      if (after(*--at)) return (*at)->getIn(value)->getOffset();
    return 0;
  };
  const BlockBasic *block = op->getParent();
  if (uintb length = last_before(block, op->getBasicIter())) return length;
  list<PcodeOp *>::const_iterator at = op->getBasicIter();
  for (int left = near; left > 0 && at != block->endOp(); --left, ++at)
    if (after(*at)) return (*at)->getIn(value)->getOffset();
  const FlowBlock *before = block->getImmedDom();
  if (before == nullptr || before->getType() != FlowBlock::t_basic) return 0;
  return last_before((const BlockBasic *)before, ((const BlockBasic *)before)->endOp());
}

static bool has_go_convention(const Funcdata *fd) {
  return fd->getFuncProto().hasModel() && fd->getFuncProto().getModelName() == "golang";
}

// Finds the bytes of a string constant that has no end but its length: `vn` is a struct of both, or
// the pointer, with the length beside it where `reader` puts it.
static bool counted_string(const Architecture *arch, const Varnode *vn, const PcodeOp *reader, const pair<uintb, uintb> &strings, Address &at, int4 &size) {
  const PcodeOp *def = vn->getDef();
  // Code of C in the program has strings that end in zero.
  const PcodeOp *user = reader != nullptr ? reader : def;
  if (user == nullptr) return false;
  if (!has_go_convention(user->getParent()->getFuncdata())) return false;
  const bool joined = def != nullptr && (def->code() == CPUI_PIECE || def->code() == CPUI_INT_ZEXT);
  uintb length = 0;
  if (joined) {
    const Datatype *type = vn->getType();
    if (type->getMetatype() != TYPE_STRUCT || type->numDepend() != 2 || !def->getIn(0)->isConstant()) return false;
    const Datatype *pointer = type->getDepend(0);
    if (pointer->getMetatype() != TYPE_PTR || ((const TypePointer *)pointer)->getPtrTo()->getSize() != 1 || type->getSize() != 2 * pointer->getSize()) return false;
    length = def->getIn(0)->getOffset();
    // Both halves of the empty string are zero.
    vn = def->getIn(def->numInput() - 1);
    if (length == 0 && vn->isConstant() && vn->getOffset() == 0) {
      size = 0;
      return true;
    }
  } else if (reader == nullptr || (!vn->isConstant() && !vn->isImplied()) || vn->getSize() != (int4)arch->getDefaultDataSpace()->getAddrSize()) {
    return false;
  }
  at = constant_bytes(arch, vn, reader, strings);
  if (at.isInvalid() || !arch->symboltab->getGlobalScope()->isReadOnly(at, 1, Address())) return false;
  if (!joined) length = set_beside(reader, vn);
  // As long as the engine prints a string that ends in zero.
  if (length == 0 || length > 2048) return false;
  size = length;
  vector<uint1> bytes(size);
  try {
    arch->loader->loadFill(bytes.data(), size, at);
  } catch (const DataUnavailError &) {
    return false;
  }
  for (int4 i = 0, skip = 1; i < size; i += skip)
    if (StringManager::getCodepoint(bytes.data() + i, size - i, 1, false, skip) < 0) return false;
  return true;
}

class SectionArchitecture : public SleighArchitecture {
  SectionImage *image;  // owned by Architecture::loader once buildLoader has run

  Scope *buildDatabase(DocumentStorage &) override {
    symboltab = new Database(this, true);
    Scope *global = new LazyScope(this);
    symboltab->attachScope(global, nullptr);
    return global;
  }

  void buildLoader(DocumentStorage &) override {
    collectSpecFiles(*errorstream);
    loader = image;
  }

  // SleighArchitecture keeps one translator per language in a static map and re-points it at
  // whichever Architecture was built last. A translator per session is what makes sessions
  // independent of each other.
  Translate *buildTranslator(DocumentStorage &) override { return new SectionSleigh(image, context); }

  void postSpecFile() override {
    Architecture::postSpecFile();
    image->space = getDefaultCodeSpace();
    image->constant = translate->getConstantSpace();
    image->first_operation = userops.getOp(OPERATIONS[0])->getIndex();
    for (const char *name : {"CallHyperVisor", "CallSecureMonitor"}) {
      const UserPcodeOp *call = userops.getOp(name);
      if (call != nullptr) image->monitor_calls.push_back(call->getIndex());
    }
    for (int4 i = 0; i < 8 && !image->monitor_calls.empty(); ++i) image->monitor_registers[i] = translate->getRegister("x" + to_string(i));
    // A number, as what the function loaded was: without a type, more arrays take the slot in.
    Datatype *canary = types->getBase(8, TYPE_UINT);
    userops.registerOp(new DatatypeUserOp(OPERATIONS[STACK_CANARY], this, image->first_operation + STACK_CANARY, canary));
    userops.registerOp(new DatatypeUserOp(OPERATIONS[STACK_CANARY_CHECK], this, image->first_operation + STACK_CANARY_CHECK, types->getTypeVoid(), canary));
    image->assist_place = {translate->getUniqueSpace(), translate->getUniqueStart(Translate::RUNTIME_RETURN_LOCATION), image->space->getAddrSize()};
  }

 public:
  SectionArchitecture(SectionImage *img, ostream *errs)
      : SleighArchitecture("recore", img->language, errs), image(img) {}

  // Adds the prototypes of a <specextensions> document, which the engine itself reads only along with
  // the compiler spec.
  void add_prototypes(const Element *extensions) {
    XmlDecode decoder(this, extensions);
    uint4 id = decoder.openElement(ELEM_SPECEXTENSIONS);
    while (decoder.peekElement() != 0) decodeProto(decoder);
    decoder.closeElement(id);
  }

  // ~SleighArchitecture forgets the translator instead of freeing it, so the session does.
  const Translate *translator() const { return translate; }

  // Takes back what the instructions decoded so far said of how the ones after them decode.
  void forget_context() const { static_cast<const SectionSleigh *>(translate)->forgetContext(); }

  // The addresses of the text of Go's strings, from the first to the one after the last.
  pair<uintb, uintb> go_strings;

  // What the session does when the engine starts typing a function: see `recover_structs`.
  std::function<void(Funcdata &)> start_types;
  void startTypes(Funcdata &data) override {
    if (start_types) start_types(data);
  }

  bool isAtomicLoad(const PcodeOp *op) const override {
    return image->folds && image->atomic_loads.count(op->getAddr().getOffset()) != 0;
  }
  bool runsOtherCode(const PcodeOp *op) const override {
    if (image->is_monitor_call(op->getIn(0)->getOffset())) return true;
    uintb operation = op->getIn(0)->getOffset() - image->first_operation;
    return image->folds && operation >= STACK_CANARY_CHECK && operation <= UBSAN_TRAP;
  }
  bool neverReturns(const PcodeOp *op) const override {
    uintb operation = op->getIn(0)->getOffset() - image->first_operation;
    return image->folds && (operation == BUG || operation == TRAP || operation == UBSAN_TRAP);
  }
  bool isLeftOver(const PcodeOp *op) const override {
    // Nor is a second result of a `hvc` meant for the next call when nothing here reads it.
    uintb operation = op->getIn(0)->getOffset() - image->first_operation;
    return operation == LEFT_OVER || operation == SMCCC_RESULT;
  }
  bool isAtomicStore(const PcodeOp *op) const override {
    if (!image->folds || image->atomic_stores.count(op->getAddr().getOffset()) == 0) return false;
    // A copy into a register that the engine placed here is no store.
    return op->code() == CPUI_STORE || (op->getOut() != nullptr && op->getOut()->isAddrTied());
  }

  // What the session does when a function's own code shows no value returned: see
  // `returns_what_callers_read`.
  std::function<bool(Funcdata &, ParamActive &)> returns_no_value;
  bool returnsNoValue(Funcdata &data, ParamActive &active) override {
    return returns_no_value && returns_no_value(data, active);
  }

  bool returns_as_entered = false;  // see rd_returns_as_entered

  // What the session makes of the registers at a function's returns first: see `drop_cleared`.
  std::function<void(Funcdata &, ParamActive &)> judged_returns;
  void judgedReturns(Funcdata &data, ParamActive &active) override;
  // The register the function being decompiled returns its value in, where it is one the engine
  // found. The prototype has the register the value was last copied from instead, as `ecx` for
  // `mov eax, ecx; ret`.
  Address result_at;
  void foundReturn(Funcdata &data, ParamActive &active) override;

  // Whether the C leaves out the member `field` of `holder` on the way to a member inside it: it
  // is an unnamed struct or union, and no name it holds is also that of another member of `holder`.
  // Said anew for each function, since a rename can change what is ambiguous.
  map<const Datatype *, bool> unambiguous;
  bool isLeftOut(const Datatype *holder, const TypeField &field) override {
    if (!is_unnamed(field)) return false;
    auto known = unambiguous.find(holder);
    if (known == unambiguous.end()) {
      set<string> names;
      UnnamedWalk left;
      known = unambiguous.emplace(holder, names_once(holder, names, left)).first;
    }
    return known->second;
  }

  // The names to print in front of a call's arguments: see `argument_names`.
  std::function<vector<string>(const FuncCallSpecs &)> argument_names;
  bool countedString(const Varnode *vn, const PcodeOp *reader, Address &at, int4 &size) override { return counted_string(this, vn, reader, go_strings, at, size); }
  vector<string> argumentNames(const FuncCallSpecs &call) override {
    return argument_names ? argument_names(call) : vector<string>();
  }
};

void fail(char *err, size_t errlen, const string &message) {
  if (errlen == 0) return;
  size_t count = min(errlen - 1, message.size());
  memcpy(err, message.data(), count);
  err[count] = 0;
}

// Runs `body`, turning any C++ exception into an error string. Nothing may unwind into Rust.
template <typename F>
bool guarded(char *err, size_t errlen, F body) {
  try {
    body();
    return true;
  } catch (const LowlevelError &e) {
    fail(err, errlen, e.explain);
  } catch (const DecoderError &e) {
    fail(err, errlen, e.explain);
  } catch (const std::exception &e) {
    fail(err, errlen, e.what());
  } catch (...) {
    fail(err, errlen, "unknown C++ exception");
  }
  return false;
}

}  // namespace

// What the code after the calls to a function may show of the result it leaves in a register.
enum class Shows {
  READ,               // some call's result is read
  UNREAD,             // none is, and recore sees every call
  UNREAD_WHERE_SEEN,  // none is that recore sees
};
struct Question {
  VarnodeData result;
  int4 enough;
  Shows shows;
};

struct RdSession {
  ostringstream messages;  // warnings the engine prints while loading specs
  DocumentStorage store;   // parsed .pspec/.cspec; the architecture keeps pointers into it
  SectionImage *image = nullptr;  // owned by `arch`
  SectionArchitecture *arch = nullptr;
  const Translate *translator = nullptr;
  bool print_c = true;
  bool keep_prototypes = false;
  bool kept_are_lower_bounds = true;  // see rd_keep_prototypes_exact
  bool result_in_first_argument = false;  // see rd_result_in_first_argument
  bool stack_aggregates = false;  // see rd_stack_aggregates
  bool pushes_scratch_register = false;  // see rd_pushes_scratch_register
  bool variadic_on_stack = false;  // see rd_variadic_on_stack
  bool want_flow = false;
  bool want_addresses = false;
  // Whether the C names the arguments of a call: see `argument_names`.
  bool name_arguments = true;
  bool want_members = false;
  // Functions whose learned prototypes hold parameters that were recovered, not declared.
  set<uint64_t> kept;
  // Functions rd_takes_variable_arguments named: those of the program that take a format and
  // the arguments it asks for.
  set<uint64_t> saves_arguments;
  // Functions rd_saves_argument_registers named: those that save their argument registers
  // where va_arg reads them, whose prototypes are kept as the least a call passes.
  set<uint64_t> variadic;
  // Functions rd_leave_unexplained named, whose arguments are printed without their names.
  set<string> unexplained;
  // Calls whose arguments rd_format_call settled before their function was decompiled.
  set<pair<uint64_t, uint64_t>> format_calls;
  // Names given to variables, per function: the variable's place and its name.
  map<uint64_t, vector<pair<string, string>>> local_names;
  // Where and as what each function learned so far returns its value, if it returns one.
  map<RdLearned, ParameterPieces> outputs;
  // Functions the debug information says return a value and not of what size.
  set<uint64_t> returns_value;
  // The parameters debug information gives no more than room for, by function and index, each with
  // a number for its type: see `narrow_parameters`.
  map<uint64_t, map<int4, uint64_t>> open_parameters;
  // The function rd_returns_like named last, and what it returns.
  pair<uint64_t, ParameterPieces> returns_like = {0, {Address(), nullptr, 0}};
  // Whether the function being decompiled returns that, as far as is known.
  bool settled = false;
  // Whether the decompilation under way is for the function's callers: see rd_decompile.
  bool learning = false;
  // As what: its address and a depth.
  RdLearned as = {0, 0};
  // The prototypes learned of functions, for the callers that rd_see lets see them.
  map<RdLearned, FuncProto> learned;
  // Those of them that a decompilation sees.
  vector<RdLearned> seen;
  // What learning a function would have asked its callers.
  map<RdLearned, vector<Question>> asked;
  // The function rd_callers named and the calls to it it gave, for its next decompilation, and
  // what other calls there may be: RD_NO_OTHERS, RD_OTHERS_UNSEEN or RD_OTHERS_SEEN.
  pair<uint64_t, vector<uint64_t>> callers;
  int other_callers = RD_OTHERS_SEEN;
  // How many bytes of a result register the callers of a function read, of those whose callers were
  // read, by the function, the register's offset and how many were enough: see `bytes_callers_read`.
  map<tuple<uint64_t, uintb, int4>, int4> read_by_callers;
  // Whether the function being decompiled returns what its callers read, not what its code shows.
  bool result_from_callers = false;
  // The registers rd_keep_registers named for each function.
  map<uint64_t, vector<VarnodeData>> kept_registers;
  // recore's side of struct recovery, which plans the structs: see rd_set_struct_hooks.
  RdPlanHook plan = nullptr;
  RdWrappedHook wrapped = nullptr;
  void *structs = nullptr;
  // What rd_set_record and rd_set_current said, as pointers to the structs.
  map<uint64_t, Datatype *> records;
  Datatype *current = nullptr;
  // Every struct recovery defined, each with whether it is the element of an array.
  map<const Datatype *, bool> recovered;

  // Backing storage for the last RdDecompiled, listing and type layout.
  string c_text, return_type, flow, locals, members, text;
  vector<string> strings;
  vector<RdParam> params;
  vector<RdGlobal> globals;
  vector<uint64_t> jump_addrs, jump_targets;
  vector<size_t> jump_counts;

  // The operations that p-code names for a `lock` prefix, which touch no register.
  set<uintb> lock_prefixes;

  // Imported functions have no code in the image, so each gets a made-up address outside it.
  uint64_t next_external = 0;  // set once the address space is known
  map<string, uint64_t> externals;  // import name to its made-up address
  map<uint64_t, uint64_t> slots;    // GOT slot to the made-up address of its import

  ~RdSession() {
    delete arch;
    delete translator;
  }

  // Address spaces besides the one the code is in, each with the address recore gives its
  // first byte. Those addresses lie above every address of code.
  vector<pair<uint64_t, AddrSpace *>> spaces;

  // The engine's address for one of recore's.
  Address address(uint64_t offset) const {
    for (const pair<uint64_t, AddrSpace *> &mapped : spaces)
      if (offset >= mapped.first && offset - mapped.first <= mapped.second->getHighest())
        return Address(mapped.second, offset - mapped.first);
    return Address(arch->getDefaultCodeSpace(), offset);
  }

  // recore's address for one of the engine's.
  uint64_t offset(const Address &addr) const {
    for (const pair<uint64_t, AddrSpace *> &mapped : spaces)
      if (addr.getSpace() == mapped.second) return mapped.first + addr.getOffset();
    return addr.getOffset();
  }

  // Does `fact` to the function at `offset`: now, created if it is new, or as it is declared if
  // it is pending, so that saying something of every function declares none.
  void with_function(uint64_t offset, std::function<void(Funcdata &)> fact) {
    if (!static_cast<LazyScope *>(arch->symboltab->getGlobalScope())->when_declared(address(offset), fact)) fact(*function(offset));
  }

  // The function at `offset`, created if it is new: under `name`, or a generated name if empty.
  Funcdata *function(uint64_t offset, string name = "") {
    Address addr = address(offset);
    Scope *global = arch->symboltab->getGlobalScope();
    Funcdata *fd = global->queryFunction(addr);
    if (fd != nullptr) return fd;
    if (name.empty()) arch->nameFunction(addr, name);
    image->entries.insert(offset);
    return global->addFunction(addr, name)->getFunction();
  }
};

// Whether a value goes nowhere except through copies and merges into storage that nothing reads
// directly. A read after a call that may have written the storage is not a read of the value.
// Storage that outlasts the function, such as a global, is read by whoever reads it next.
static bool never_read(const Varnode *vn, set<const Varnode *> &seen) {
  if (vn->isPersist()) return false;
  if (!seen.insert(vn).second) return true;
  for (auto it = vn->beginDescend(); it != vn->endDescend(); ++it) {
    const PcodeOp *op = *it;
    switch (op->code()) {
      case CPUI_INDIRECT:
        break;
      case CPUI_COPY:
      case CPUI_CAST:
      case CPUI_MULTIEQUAL:
        if (!never_read(op->getOut(), seen)) return false;
        break;
      default:
        return false;
    }
  }
  return true;
}

// The parameters a function takes on the stack beyond those the engine recovered, as 8-byte
// slots from the first it reads to the last, or none. The System V convention for x86-64 puts a
// structure of more than 16 bytes on the stack whatever registers are free; the engine's rule
// that stack arguments come only after all six integer registers leaves such a structure out,
// reading its fields as `in_stack_...` and dropping it from every call.
static vector<ParameterPieces> stack_aggregate(Funcdata *fd) {
  vector<ParameterPieces> slots;
  AddrSpace *stack = fd->getArch()->getStackSpace();
  const FuncProto &proto = fd->getFuncProto();
  if (stack == nullptr) return slots;
  for (int4 i = 0; i < proto.numParams(); ++i)
    if (proto.getParam(i)->getAddress().getSpace() == stack) return slots;  // it already takes the stack
  const int4 word = 8;  // the return address, and the size of a slot
  intb end = -1;
  for (auto it = fd->beginDef(Varnode::input); it != fd->endDef(Varnode::input); ++it) {
    const Varnode *vn = *it;
    if (vn->getSpace() != stack) continue;
    intb offset = sign_extend((intb)vn->getOffset(), 8 * stack->getAddrSize() - 1);
    if (offset >= word) end = max(end, offset + vn->getSize());
  }
  if (end < 0 || end - word > 16 * word) return slots;
  for (intb at = word; at < end; at += word) {
    ParameterPieces piece;
    piece.addr = Address(stack, (uintb)at);
    piece.type = fd->getArch()->types->getBase(word, TYPE_UNKNOWN);
    piece.flags = 0;
    slots.push_back(piece);
  }
  return slots;
}

// The stack slots a function pops as it returns that none of the parameters the engine recovered
// covers, as parameters of a slot each, under a convention that leaves the popping to the callee.
// Such a function pops all its caller pushed, so an argument it never reads is still one of its
// parameters, and a call to it still passes it.
static vector<ParameterPieces> purged_slots(Funcdata *fd) {
  vector<ParameterPieces> slots;
  AddrSpace *stack = fd->getArch()->getStackSpace();
  const FuncProto &proto = fd->getFuncProto();
  if (stack == nullptr || proto.getModelExtraPop() != ProtoModel::extrapop_unknown ||
      proto.getExtraPop() == ProtoModel::extrapop_unknown)
    return slots;
  const int4 word = stack->getAddrSize();  // the return address, and the size of a slot
  for (uintb at = word; at < (uintb)proto.getExtraPop(); at += word) {
    bool covered = false;
    for (int4 i = 0; i < proto.numParams() && !covered; ++i) {
      Address addr = proto.getParam(i)->getAddress();
      covered = addr.getSpace() == stack && addr.getOffset() < at + word && at < addr.getOffset() + proto.getParam(i)->getSize();
    }
    if (covered) continue;
    ParameterPieces piece;
    piece.addr = Address(stack, at);
    piece.type = fd->getArch()->types->getBase(word, TYPE_UNKNOWN);
    piece.flags = 0;
    slots.push_back(piece);
  }
  return slots;
}

// Whether the function's one register parameter exists only because the register is pushed.
// MSVC reserves four bytes of stack with `push ecx`; when the address of that slot is passed on,
// the engine cannot tell that the pushed value is never used, and reports ECX as a parameter.
static bool only_spills_register_param(Funcdata *fd) {
  const FuncProto &proto = fd->getFuncProto();
  // Only where the default convention is the stack-only alternative to the one recovered.
  if (proto.isModelLocked() || proto.getModelName() == fd->getArch()->defaultfp->getName()) return false;
  const ProtoParameter *spilled = nullptr;
  for (int4 i = 0; i < proto.numParams(); ++i) {
    ProtoParameter *param = proto.getParam(i);
    if (param->getAddress().getSpace()->getType() == IPTR_SPACEBASE) continue;
    if (spilled != nullptr) return false;
    spilled = param;
  }
  if (spilled == nullptr) return false;
  const Varnode *vn = fd->findVarnodeInput(spilled->getSize(), spilled->getAddress());
  set<const Varnode *> seen;
  return vn != nullptr && !vn->hasNoDescend() && never_read(vn, seen);
}

// Whether `vn` goes nowhere but into the arguments that calls take on the stack, through copies
// and merges, and does go into one.
static bool only_stack_argument(Funcdata *fd, const Varnode *vn, set<const Varnode *> &seen, bool &passed) {
  if (!seen.insert(vn).second) return true;
  AddrSpace *stack = fd->getArch()->getStackSpace();
  for (auto it = vn->beginDescend(); it != vn->endDescend(); ++it) {
    PcodeOp *op = *it;
    switch (op->code()) {
      case CPUI_INDIRECT:
        // The value as it stands after a call that may change its storage: the call is free to
        // leave it as it was, as it does a pushed slot.
        if (op->getIn(0) == vn && !only_stack_argument(fd, op->getOut(), seen, passed)) return false;
        break;
      case CPUI_COPY:
      case CPUI_MULTIEQUAL:
        if (!only_stack_argument(fd, op->getOut(), seen, passed)) return false;
        break;
      case CPUI_CALL:
      case CPUI_CALLIND: {
        // The call's prototype may not be settled, so where the argument goes is where the
        // value stands as the call reads it. A callee whose parameters are known takes what
        // the caller stores for it, which may be the caller's own register parameter.
        FuncCallSpecs *fc = fd->getCallSpecs(op);
        if (op->getSlot(vn) < 1 || vn->getSpace() != stack || (fc != nullptr && fc->isInputLocked())) return false;
        passed = true;
        break;
      }
      default:
        return false;
    }
  }
  return true;
}

// The prototype without the register parameters that exist only because the prologue pushes
// the register to keep the stack aligned, as GCC's `push {r3, lr}` does on 32-bit ARM. The
// pushed value sits where a call's first stack argument goes, so every call whose callee is not
// known passes it, and the engine takes the register for a parameter. A function that passes its
// own argument on to an unknown callee passes it in the register it came in, so a register that
// only ever becomes such a stack argument was not one. The registers before it that the
// function does not read go too, as they were parameters only because it was.
static bool pushed_for_alignment(Funcdata *fd, PrototypePieces &pieces) {
  const FuncProto &proto = fd->getFuncProto();
  AddrSpace *stack = fd->getArch()->getStackSpace();
  int4 keep = proto.numParams();
  for (int4 i = 0; i < proto.numParams(); ++i)
    if (proto.getParam(i)->getAddress().getSpace() == stack) return false;
  bool pushed = false;
  while (keep > 1) {
    const ProtoParameter *param = proto.getParam(keep - 1);
    const Varnode *vn = fd->findVarnodeInput(param->getSize(), param->getAddress());
    set<const Varnode *> seen;
    bool passed = false;
    if (vn != nullptr && !vn->hasNoDescend() && !(only_stack_argument(fd, vn, seen, passed) && passed)) break;
    pushed |= passed;
    keep -= 1;
  }
  if (!pushed) return false;
  pieces.model = nullptr;  // the one recovered
  pieces.name = fd->getName();
  pieces.outtype = proto.getOutputType();
  pieces.firstVarArgSlot = -1;
  for (int4 i = 0; i < keep; ++i) {
    pieces.intypes.push_back(proto.getParam(i)->getType());
    pieces.innames.push_back("");
  }
  return true;
}

// Whether a register parameter exists only because the function stores the register and never
// reads the value: a variadic function saves every argument register so that va_arg can find
// them, and unoptimized code saves them all whether it has that many parameters or not. How many
// of them are parameters cannot be told, so the prototype says too much to pass on to callers.
static bool spills_a_register_param(Funcdata *fd) {
  // 32-bit conventions pass on the stack; the one register that is pushed there is
  // `only_spills_register_param`'s to tell.
  if (fd->getArch()->getDefaultCodeSpace()->getAddrSize() < 8) return false;
  const FuncProto &proto = fd->getFuncProto();
  for (int4 i = 0; i < proto.numParams(); ++i) {
    ProtoParameter *param = proto.getParam(i);
    if (param->getAddress().getSpace()->getType() == IPTR_SPACEBASE) continue;
    const Varnode *vn = fd->findVarnodeInput(param->getSize(), param->getAddress());
    set<const Varnode *> seen;
    if (vn != nullptr && !vn->hasNoDescend() && never_read(vn, seen)) return true;
  }
  return false;
}

// The address a varnode holds, when it is a constant or the address of a global.
static bool constant_address(const Varnode *vn, uint64_t &addr, int depth = 0) {
  if (vn->isConstant()) {
    addr = vn->getOffset();
    return true;
  }
  if (!vn->isWritten() || depth > 3) return false;
  const PcodeOp *def = vn->getDef();
  switch (def->code()) {
    case CPUI_COPY:
    case CPUI_CAST:
      return constant_address(def->getIn(0), addr, depth + 1);
    case CPUI_PTRSUB:
      if (!def->getIn(1)->isConstant()) return false;
      addr = def->getIn(1)->getOffset();
      return true;
    default:
      return false;
  }
}

// The size of what an integer conversion of a printf format takes, by its length modifier: an
// `int` for none, as the default promotions widen a `char` or a `short` to one, and for `c`, and
// otherwise the type the modifier names. Zero for a modifier that names none.
static int4 integer_argument_size(const string &length, char conversion, const TypeFactory *types, int4 word) {
  if (length.empty() || length == "h" || length == "hh" || conversion == 'c' || conversion == 'C') return types->getSizeOfInt();
  if (length == "l") return types->getSizeOfLong();
  if (length == "ll" || length == "q" || length == "L" || length == "j" || length == "I64") return 8;
  if (length == "z" || length == "t" || length == "I") return word;
  if (length == "I32") return 4;
  return 0;
}

// What a format takes after it, the type of each argument. That is a double for a
// floating-point conversion, a word for a string or a pointer, and an integer as wide as the
// conversion's type for the rest: each travels in a whole register or stack slot, but the callee
// reads only that many bytes of it. Empty for text that is no format, and for one whose
// conversions cannot be read. A printf format takes an `int` for each `*`, where a scanf format,
// which `scans` says it is, reads and stores nothing for a conversion marked with one. With
// `words`, every integer is a word: see rd_variadic_on_stack.
static vector<Datatype *> format_arguments(const string &format, bool scans, bool words, TypeFactory *types, int4 word) {
  vector<Datatype *> arguments;
  Datatype *pointer = types->getBase(word, TYPE_UNKNOWN);
  for (size_t i = 0; i < format.size(); ++i) {
    if (format[i] != '%') continue;
    size_t j = i + 1;
    if (j < format.size() && format[j] == '%') {
      i = j;
      continue;
    }
    size_t stars = 0;
    while (j < format.size() && strchr("-+ #0'", format[j]) != nullptr) ++j;
    for (; j < format.size() && (isdigit((unsigned char)format[j]) || format[j] == '*' || format[j] == '.'); ++j)
      stars += format[j] == '*';
    // Length: hh h l ll z j t L, and Microsoft's I, I32, I64 and w.
    size_t length = j;
    if (format.compare(j, 3, "I64") == 0 || format.compare(j, 3, "I32") == 0) j += 3;
    while (j < format.size() && strchr("hlzjtLIwq", format[j]) != nullptr) ++j;
    if (j >= format.size()) return {};
    if (scans && format[j] == '[') {
      // A set of characters, which may open with the bracket that would close it.
      j = format.find(']', j + 2);
      if (j == string::npos) return {};
    } else if (strchr("diouxXeEfFgGaAcCsSpn", format[j]) == nullptr) {
      return {};
    }
    if (scans) {
      // Every argument of a scan is a pointer, whatever it points to.
      if (stars == 0) arguments.push_back(pointer);
    } else {
      arguments.insert(arguments.end(), stars, words ? pointer : types->getBase(types->getSizeOfInt(), TYPE_UNKNOWN));
      if (strchr("eEfFgGaA", format[j]) != nullptr) {
        arguments.push_back(types->getBase(8, TYPE_FLOAT));
      } else if (strchr("sSpn", format[j]) != nullptr) {
        arguments.push_back(pointer);
      } else {
        int4 size = words ? 0 : integer_argument_size(format.substr(length, j - length), format[j], types, word);
        arguments.push_back(size != 0 ? types->getBase(size, TYPE_UNKNOWN) : pointer);
      }
    }
    i = j;
  }
  return arguments;
}

// Whether a format takes a floating-point number, which travels in a register of its own.
static bool takes_float(const vector<Datatype *> &arguments) {
  return any_of(arguments.begin(), arguments.end(), [](Datatype *type) { return type->getMetatype() == TYPE_FLOAT; });
}

// Gives the slot of the canary a variable of its own where the engine made it an element of an array
// or a member of a structure below it. Returns whether it did, which shows once the function is
// decompiled again.
static bool part_canary(const SectionImage &image, Funcdata *fd) {
  if (!image.folds || image.canary_loads.empty()) return false;
  ScopeLocal *scope = fd->getScopeLocal();
  bool changed = false;
  for (auto it = fd->beginOp(CPUI_CALLOTHER); it != fd->endOp(CPUI_CALLOTHER); ++it) {
    const Varnode *canary = (*it)->getOut();
    if ((*it)->isDead() || canary == nullptr || (*it)->getIn(0)->getOffset() != image.first_operation + STACK_CANARY) continue;
    // The variable it is stored in, which a cast can come before.
    HighVariable *high = canary->getHigh();
    const PcodeOp *use = canary->loneDescend();
    if (use != nullptr && (use->code() == CPUI_CAST || use->code() == CPUI_COPY)) high = use->getOut()->getHigh();
    for (int4 i = 0; i < high->numInstances(); ++i) {
      Address at = high->getInstance(i)->getAddr();
      if (at.getSpace() != scope->getSpaceId()) continue;
      SymbolEntry *entry = scope->findContainer(at, 1, Address());
      if (entry == nullptr || entry->getSize() == canary->getSize() || entry->getSymbol()->isTypeLocked()) continue;
      scope->removeSymbol(entry->getSymbol());
      entry = scope->addSymbol("", fd->getArch()->types->getBase(8, TYPE_UINT), at, Address());
      scope->setAttribute(entry->getSymbol(), Varnode::typelock);
      changed = true;
      break;
    }
  }
  return changed;
}

// Whether the function uses what an idiom left in a register, which is no value of the program's: it
// can return that on one way out and on another what a function it ends with a jump to returns.
static bool uses_left_over(const SectionImage &image, Funcdata *fd) {
  if (!image.folds || image.left_over.empty()) return false;
  return any_of(fd->beginOp(CPUI_CALLOTHER), fd->endOp(CPUI_CALLOTHER), [&](const PcodeOp *op) {
    return !op->isDead() && op->getOut() != nullptr && op->getIn(0)->getOffset() == image.first_operation + LEFT_OVER && !op->getOut()->hasNoDescend();
  });
}

// Gives each call that passes a printf format to a function taking a variable number of
// arguments the arguments its format asks for, where the call was recovered with another
// number. The engine decides what a call passes from the registers and stack around it, and
// leaves out a register that the caller also reads, and takes in one it merely happens to
// have written. The format says how many there are. Returns whether any call was changed,
// which shows once the function is decompiled again.
static bool follow_formats(RdSession *session, Funcdata *fd) {
  /// A format asking for more than this is not believed.
  const size_t most = 12;
  Architecture *arch = session->arch;
  int4 word = arch->getDefaultCodeSpace()->getAddrSize();
  bool changed = false;
  for (int4 i = 0; i < fd->numCalls(); ++i) {
    FuncCallSpecs *call = fd->getCallSpecs(i);
    PcodeOp *op = call->getOp();
    uint64_t callee = call->getEntryAddress().isInvalid() ? ~(uint64_t)0 : call->getEntryAddress().getOffset();
    // Declared with `...`, or seen to save its argument registers as such a function does.
    if (session->format_calls.count({fd->getAddress().getOffset(), op->getAddr().getOffset()}) != 0) continue;
    bool declared = call->isInputLocked() && call->isDotdotdot() && session->kept.count(callee) == 0;
    if (!declared && session->saves_arguments.count(callee) == 0) continue;
    int4 passed = op->numInput() - 1;
    for (int4 at = 1; at <= passed; ++at) {
      uint64_t addr;
      if (!constant_address(op->getIn(at), addr)) continue;
      uint1 bytes[256];
      try {
        session->image->loadFill(bytes, sizeof(bytes), session->address(addr));
      } catch (LowlevelError &) {
        continue;
      }
      const uint1 *end = (const uint1 *)memchr(bytes, 0, sizeof(bytes));
      if (end == nullptr) continue;
      vector<Datatype *> arguments = format_arguments(string((const char *)bytes, end - bytes), call->getName().find("scanf") != string::npos, session->variadic_on_stack, arch->types, word);
      if (arguments.empty()) continue;
      // The first argument that is a format settles it, whatever the later ones are. A
      // floating-point argument travels in a register of its own, and a call of unknown
      // prototype may list it before the format: with one in play, where the format stands
      // does not say how many parameters come before it, and the call is left as it is.
      if (at + arguments.size() == (size_t)passed || arguments.size() > most || takes_float(arguments)) break;
      size_t fixed = at - 1;
      PrototypePieces pieces;
      pieces.model = arch->getModel(call->getModelName());
      pieces.name = call->getName();
      pieces.outtype = call->getOutputType();
      // As a function of exactly these parameters: marked as taking more, the call would
      // again collect whatever else the registers around it hold.
      pieces.firstVarArgSlot = -1;
      pieces.intypes.assign(fixed + 1, arch->types->getBase(word, TYPE_UNKNOWN));
      pieces.intypes.insert(pieces.intypes.end(), arguments.begin(), arguments.end());
      pieces.innames.assign(pieces.intypes.size(), "");
      FuncProto *proto = new FuncProto();
      proto->setInternal(pieces.model, arch->types->getTypeVoid());
      proto->setPieces(pieces);
      proto->setOutputLock(false);
      proto->setNoReturn(call->isNoReturn());
      fd->getOverride().insertProtoOverride(op->getAddr(), proto);
      changed = true;
      break;
    }
  }
  return changed;
}

// Whether all the function does with the pointer in x18 is to save its return address there, as
// arm64 code built with the shadow call stack does. The platform passes that pointer from function to
// function, so it is no parameter.
static bool saves_to_shadow_stack(const Funcdata *fd, const MapEntry *x18) {
  const Varnode *pointer = fd->findVarnodeInput(x18->getSize(), x18->getAddr());
  if (pointer == nullptr) return false;
  const VarnodeData &link = fd->getArch()->translate->getRegister("x30");
  return all_of(pointer->beginDescend(), pointer->endDescend(), [&](const PcodeOp *op) {
    return op->code() == CPUI_STORE && op->getIn(1) == pointer && op->getIn(2)->isInput() && op->getIn(2)->getAddr() == link.getAddr();
  });
}

// Whether the function reads a register that its recovered prototype does not account for. Such
// a prototype is incomplete, and Ghidra's parameter analysis does not pass it on to callers either.
static bool reads_unexplained_register(Funcdata *fd) {
  ScopeLocal *scope = fd->getScopeLocal();
  for (MapIterator it = scope->begin(); it != scope->end(); ++it) {
    const SymbolEntry *entry = *it;
    const string &name = entry->getSymbol()->getName();
    if (name.compare(0, 3, "in_") != 0 || name == "in_FS_OFFSET") continue;
    if (entry->isDynamic()) continue;
    const MapEntry *mapped = static_cast<const MapEntry *>(entry);
    if (name == "in_x18" && saves_to_shadow_stack(fd, mapped)) continue;
    if (mapped->getAddr().getSpace()->getType() != IPTR_SPACEBASE) return true;
  }
  return false;
}

// One operand of raw p-code, written the way Ghidra's listing shows it.
static void print_operand(ostream &s, const Translate *translate, const VarnodeData &vn) {
  if (vn.space->getType() == IPTR_CONSTANT) {
    s << "0x" << hex << vn.offset << dec;
    return;
  }
  string reg = translate->getRegisterName(vn.space, vn.offset, vn.size);
  if (!reg.empty()) {
    s << reg;
    return;
  }
  if (vn.space->getType() == IPTR_INTERNAL)
    s << "$U" << hex << vn.offset << dec;
  else
    s << vn.space->getName() << "[0x" << hex << vn.offset << dec << "]";
  s << ":" << vn.size;
}

class ListingAssembly : public AssemblyEmit {
 public:
  string text;
  void dump(const Address &, const string &mnem, const string &body) override {
    text = body.empty() ? mnem : mnem + " " + body;
  }
};

// One operand of raw p-code for a program to read: its space, offset and size.
static void print_raw_operand(ostream &s, const VarnodeData &vn) {
  s << vn.space->getName() << ":" << hex << vn.offset << dec << ":" << vn.size;
}

// Raw p-code, one operation a line: as Ghidra's listing shows it, or with `raw` as a program
// reads it, `OPNAME out-or-'-' input ...` with each operand as `space:offset:size`. The first
// input of a LOAD or STORE is the name of its space, and that of a CALLOTHER the name of the
// processor operation.
class ListingPcode : public PcodeEmit {
  const Translate *translate;
  ostream &out;
  bool raw;
  vector<string> userops;

 public:
  ListingPcode(const Translate *t, ostream &o, bool r) : translate(t), out(o), raw(r) {
    if (raw) t->getUserOpNames(userops);
  }
  void dump(const Address &, OpCode opc, VarnodeData *outvar, VarnodeData *vars, int4 isize) override {
    out << "\t";
    if (raw) {
      out << get_opname(opc) << " ";
      if (outvar != nullptr)
        print_raw_operand(out, *outvar);
      else
        out << "-";
      for (int4 i = 0; i < isize; ++i) {
        out << " ";
        if (i == 0 && (opc == CPUI_LOAD || opc == CPUI_STORE))
          out << ((AddrSpace *)(uintp)vars[i].offset)->getName();
        else if (i == 0 && opc == CPUI_CALLOTHER && vars[i].offset < userops.size() && !userops[vars[i].offset].empty())
          out << userops[vars[i].offset];
        else
          print_raw_operand(out, vars[i]);
      }
      out << "\n";
      return;
    }
    if (outvar != nullptr) {
      print_operand(out, translate, *outvar);
      out << " = ";
    }
    out << get_opname(opc);
    for (int4 i = 0; i < isize; ++i) {
      out << (i == 0 ? " " : ", ");
      // The first input of a load or store names the address space, not a value.
      if (i == 0 && (opc == CPUI_LOAD || opc == CPUI_STORE))
        out << ((AddrSpace *)(uintp)vars[i].offset)->getName();
      else
        print_operand(out, translate, vars[i]);
    }
    out << "\n";
  }
};

// Prints C as the engine's plain emitter does, and notes for each line the address of the first
// operation a token on it was printed for: the instruction that line of C came from.
class EmitAddressed : public EmitNoMarkup {
  ostringstream line;  // the line being printed, which the base class writes to
  ostream *out = nullptr;
  vector<pair<uint8, string>> lines;  // finished lines, each with its address or ~0 for none
  uint8 at = ~(uint8)0;

  void note(const PcodeOp *op) {
    if (op != nullptr && at == ~(uint8)0) at = op->getAddr().getOffset();
  }
  void finish() {
    lines.push_back({at, line.str()});
    line.str("");
    at = ~(uint8)0;
  }

 public:
  EmitAddressed() { EmitNoMarkup::setOutputStream(&line); }
  virtual void setOutputStream(ostream *t) { out = t; }
  virtual ostream *getOutputStream(void) const { return out; }
  virtual void tagLine(void) {
    finish();
    EmitNoMarkup::tagLine();
  }
  virtual void tagLine(int4 indent) {
    finish();
    EmitNoMarkup::tagLine(indent);
  }
  virtual void tagVariable(const string &name, syntax_highlight hl, const Varnode *vn, const PcodeOp *op) {
    note(op);
    EmitNoMarkup::tagVariable(name, hl, vn, op);
  }
  virtual void tagOp(const string &name, syntax_highlight hl, const PcodeOp *op) {
    note(op);
    EmitNoMarkup::tagOp(name, hl, op);
  }
  virtual void tagFuncName(const string &name, syntax_highlight hl, const Funcdata *fd, const PcodeOp *op) {
    note(op);
    EmitNoMarkup::tagFuncName(name, hl, fd, op);
  }
  // Writes the lines out, each after its address in a column as wide as the longest.
  void flush() {
    finish();
    size_t width = 0;
    for (const auto &entry : lines) {
      if (entry.first == ~(uint8)0) continue;
      ostringstream digits;
      digits << hex << entry.first;
      width = max(width, digits.str().size());
    }
    for (const auto &entry : lines) {
      // The base class starts each line with a line feed, which stays in front of the column.
      size_t start = entry.second.find_first_not_of('\n');
      if (start == string::npos) start = entry.second.size();
      // An empty line stays empty.
      if (start == entry.second.size()) {
        *out << entry.second;
        continue;
      }
      ostringstream digits;
      if (entry.first != ~(uint8)0) digits << hex << entry.first;
      *out << entry.second.substr(0, start) << string(width - digits.str().size(), ' ') << digits.str() << "| "
           << entry.second.substr(start);
    }
    lines.clear();
  }
};

// Whether a symbol of a function's own scope is one of its variables, not a label or a constant.
static bool is_variable(const Symbol *symbol) {
  return symbol->getCategory() <= Symbol::function_parameter &&
         dynamic_cast<const LabSymbol *>(symbol) == nullptr &&
         dynamic_cast<const FunctionSymbol *>(symbol) == nullptr;
}

// Where a variable lives, in a form that names the same variable when the function is
// decompiled again: `<space>:<offset>:<size>`, and for a variable that holds its storage only
// from one instruction on, `@` and that instruction's address. All numbers are hexadecimal.
static string local_place(const MapEntry *entry) {
  ostringstream s;
  s << entry->getAddr().getSpace()->getName() << ':' << hex << entry->getAddr().getOffset() << ':'
    << entry->getSize();
  Address use = entry->getFirstUseAddress();
  if (!use.isInvalid()) s << '@' << use.getOffset();
  return s.str();
}

// The variable at a place written by `local_place`, or null if the function has none there now.
static Symbol *local_at(Funcdata *fd, const string &place) {
  char space_name[64];
  unsigned long long offset = 0, use_offset = 0;
  unsigned size = 0;
  int fields = sscanf(place.c_str(), "%63[^:]:%llx:%x@%llx", space_name, &offset, &size, &use_offset);
  if (fields < 3) return nullptr;
  AddrSpace *space = fd->getArch()->getSpaceByName(space_name);
  if (space == nullptr) return nullptr;
  Address addr(space, offset);
  Address use = fields == 4 ? Address(fd->getArch()->getDefaultCodeSpace(), use_offset) : Address();
  ScopeLocal *scope = fd->getScopeLocal();
  MapEntry *entry = scope->findAddr(addr, use);
  if (entry != nullptr && entry->getSize() == (int4)size) return entry->getSymbol();
  // The variable may be recorded from another of its assignments this time.
  Varnode *vn = fields == 4 ? fd->findVarnodeWritten(size, addr, use) : nullptr;
  if (vn == nullptr || vn->getHigh()->getSymbolOffset() > 0) return nullptr;
  Symbol *symbol = vn->getHigh()->getSymbol();
  return symbol != nullptr && symbol->getScope() == scope ? symbol : nullptr;
}

// Keeps what stands in for an idiom without being part of the program out of the C: the marks
// before atomic loads, and what an idiom leaves in a register, whose variable gets no name, so that
// the printer declares none. And the results of a `hvc` or `smc` that nothing reads.
static void hide_folded(const SectionImage &image, Funcdata *fd) {
  for (auto it = fd->beginOp(CPUI_CALLOTHER); it != fd->endOp(CPUI_CALLOTHER); ++it) {
    PcodeOp *op = *it;
    uintb operation = op->getIn(0)->getOffset() - image.first_operation;
    if (operation != ATOMIC_LOAD && operation != LEFT_OVER && (operation != SMCCC_RESULT || op->getOut() != nullptr)) continue;
    fd->opMarkNonPrinting(op);
    HighVariable *left = op->getOut() == nullptr ? nullptr : op->getOut()->getHigh();
    if (left != nullptr && left->numInstances() == 1 && left->getSymbol() != nullptr) fd->getScopeLocal()->renameSymbol(left->getSymbol(), "");
  }
}

// Gives the variables of a decompiled function the names rd_name_local recorded, then lists
// every variable under the name it now has.
static string name_locals(RdSession *session, uint64_t addr, Funcdata *fd) {
  ScopeLocal *scope = fd->getScopeLocal();
  auto named = session->local_names.find(addr);
  if (named != session->local_names.end()) {
    for (const pair<string, string> &local : named->second) {
      Symbol *symbol = local_at(fd, local.first);
      if (symbol != nullptr && is_variable(symbol)) scope->renameSymbol(symbol, local.second);
    }
  }
  ostringstream out;
  for (MapIterator it = scope->begin(); it != scope->end(); ++it) {
    const MapEntry *entry = *it;
    const Symbol *symbol = entry->getSymbol();
    if (is_variable(symbol) && !symbol->getName().empty() && symbol->getFirstWholeMap() == entry)
      out << symbol->getName() << '\t' << local_place(entry) << '\n';
  }
  return out.str();
}

// The name of a data type as C spells it. getName() is empty for pointers and arrays.
static string type_name(const Datatype *type) {
  ostringstream s;
  type->printRaw(s);
  return s.str();
}

// A member as C declares it where it points to functions, `int8 (*unlocked_ioctl)(file *, uint4)`,
// and otherwise its type and its name. A function type that a typedef names keeps that name, and
// one that takes itself, as Go can declare, is spelled out `depth` deep.
static string declared(const Datatype *type, const string &name, int4 depth = 3) {
  string stars, counts;
  const Datatype *base = type;
  for (; base->getMetatype() == TYPE_ARRAY; base = static_cast<const TypeArray *>(base)->getBase())
    counts += '[' + to_string(static_cast<const TypeArray *>(base)->numElements()) + ']';
  for (; base->getMetatype() == TYPE_PTR; base = static_cast<const TypePointer *>(base)->getPtrTo()) stars += '*';
  const FuncProto *proto = base->getMetatype() == TYPE_CODE ? static_cast<const TypeCode *>(base)->getPrototype() : nullptr;
  if (stars.empty() || proto == nullptr || depth == 0 || base->getName().compare(0, 6, "_func_") != 0)
    return type_name(type) + (name.empty() ? "" : " ") + name;
  string params;
  // Past a thousand characters the rest are not spelled out, which bounds the work.
  for (int4 i = 0; i < proto->numParams(); ++i) params += (i == 0 ? "" : ", ") + declared(proto->getParam(i)->getType(), "", params.size() < 1000 ? depth - 1 : 0);
  if (proto->isDotdotdot()) params += params.empty() ? "..." : ", ...";
  return declared(proto->getOutputType(), "", depth - 1) + " (" + stars + name + counts + ")(" + (params.empty() ? "void" : params) + ')';
}

// Which RD_KIND_* a value of a data type is. A typedef has the metatype of what it names.
static uint32_t kind_of(const Datatype *type) {
  switch (type->getMetatype()) {
    case TYPE_INT:
    case TYPE_UINT:
    case TYPE_BOOL:
    case TYPE_ENUM_INT:
    case TYPE_ENUM_UINT:
    case TYPE_PARTIALENUM:
      return RD_KIND_INT;
    case TYPE_FLOAT:
      return RD_KIND_FLOAT;
    case TYPE_PTR:
    case TYPE_PTRREL:
      return RD_KIND_POINTER;
    case TYPE_ARRAY:
    case TYPE_STRUCT:
    case TYPE_UNION:
    case TYPE_PARTIALSTRUCT:
    case TYPE_PARTIALUNION:
      return RD_KIND_AGGREGATE;
    default:
      return RD_KIND_UNKNOWN;
  }
}

// The globals `fd` reads or writes, by address, each as its widest use types it. One whose
// address the function only takes is not among them: nothing there says what it holds.
static vector<RdGlobal> globals_of(const RdSession *session, const Funcdata *fd) {
  map<uint64_t, RdGlobal> found;
  AddrSpace *data = session->arch->getDefaultDataSpace();
  for (VarnodeLocSet::const_iterator it = fd->beginLoc(); it != fd->endLoc(); ++it) {
    const Varnode *vn = *it;
    if (!vn->isPersist() || vn->isAnnotation() || vn->getSpace() != data) continue;
    const Datatype *type;
    try {
      type = vn->getHigh()->getType();
    } catch (const LowlevelError &) {
      continue;
    }
    uint64_t addr = session->offset(vn->getAddr());
    auto at = found.find(addr);
    if (at == found.end() || at->second.size < (uint32_t)vn->getSize())
      found[addr] = {addr, (uint32_t)vn->getSize(), kind_of(type)};
  }
  vector<RdGlobal> out;
  for (const pair<const uint64_t, RdGlobal> &global : found) out.push_back(global.second);
  return out;
}

// Whether the C of `vn` is the variable `name`, a cast in front of it or not.
static bool prints_as(const Varnode *vn, const string &name) {
  while (vn->isImplied() && vn->isWritten()) {
    const PcodeOp *op = vn->getDef();
    const OpCode code = op->code();
    if (code != CPUI_COPY && code != CPUI_CAST && code != CPUI_INT_ZEXT && code != CPUI_INT_SEXT && !(code == CPUI_SUBPIECE && op->getIn(1)->getOffset() == 0)) return false;
    vn = op->getIn(0);
  }
  if (vn->isConstant()) return false;
  const Symbol *symbol = vn->getHigh()->getSymbol();
  return symbol != nullptr && symbol->getDisplayName() == name;
}

// A name for each number `call` passes to a function that takes several, such as the flags and the
// size of an allocation, if one of them is a constant: a reader takes such parameters for each
// other. None unless the prototype was given names, not the engine's own `param_1`, and none for
// a variable that has the parameter's name itself.
static vector<string> argument_names(const RdSession *session, const FuncCallSpecs &call) {
  const Funcdata *callee = call.getFuncdata();
  if (!session->name_arguments || callee == nullptr || session->unexplained.count(call.getName()) != 0) return {};
  const FuncProto &proto = callee->getFuncProto();
  const PcodeOp *op = call.getOp();
  vector<string> names(proto.numParams());
  int4 numbers = 0;
  bool constant = false;
  for (int4 i = 0; i < proto.numParams(); ++i) {
    const ProtoParameter *param = proto.getParam(i);
    const uint32_t kind = kind_of(param->getType());
    if ((kind != RD_KIND_INT && kind != RD_KIND_FLOAT) || !param->isNameLocked() || param->getName().compare(0, 6, "param_") == 0) continue;
    ++numbers;
    if (i + 1 >= op->numInput()) continue;
    constant |= op->getIn(i + 1)->isConstant();
    if (!prints_as(op->getIn(i + 1), param->getName())) names[i] = param->getName();
  }
  if (numbers < 2 || !constant) names.clear();
  return names;
}

// The decompiler's name for an operation. The four that only exist after analysis share their
// numbers with operations of the processor specs, whose names get_opname gives.
static const char *flow_opname(OpCode code) {
  switch (code) {
    case CPUI_MULTIEQUAL: return "MULTIEQUAL";
    case CPUI_INDIRECT: return "INDIRECT";
    case CPUI_PTRADD: return "PTRADD";
    case CPUI_PTRSUB: return "PTRSUB";
    default: return get_opname(code);
  }
}

// Writes the function's simplified p-code as lines of tab-separated fields:
//   B <index> <start> <stop> <successor indices, comma-separated>
//   V <id> <size> <kind> <text>     kind: const, param, global, local or temp
//   O <address> <block> <opcode> <output id or -> <input ids, comma-separated> <callee address and name, or ->
// A value is one SSA varnode, defined by at most one operation. A parameter's text is its
// position and name; a constant's is its value; a global's is its address.
static void dump_flow(const RdSession *session, Funcdata *fd, ostream &out) {
  const BlockGraph &blocks = fd->getBasicBlocks();
  out << hex;
  for (int4 i = 0; i < blocks.getSize(); ++i) {
    const FlowBlock *block = blocks.getBlock(i);
    out << "B\t" << i << "\t" << block->getStart().getOffset() << "\t" << block->getStop().getOffset() << "\t";
    for (int4 j = 0; j < block->sizeOut(); ++j) out << (j == 0 ? "" : ",") << block->getOut(j)->getIndex();
    out << "\n";
  }
  set<uint4> seen;
  auto value = [&](const Varnode *vn) {
    uint4 id = vn->getCreateIndex();
    if (!seen.insert(id).second) return id;
    out << "V\t" << id << "\t" << vn->getSize() << "\t";
    Symbol *symbol = nullptr;
    try {
      symbol = vn->getHigh()->getSymbol();
    } catch (const LowlevelError &) {
    }
    if (vn->isConstant())
      out << "const\t" << vn->getOffset();
    else if (symbol != nullptr && symbol->getCategory() == Symbol::function_parameter)
      out << "param\t" << symbol->getCategoryIndex() << " " << symbol->getName();
    else if (vn->isPersist() && vn->getSpace()->getType() == IPTR_PROCESSOR)
      out << "global\t" << session->offset(vn->getAddr()) << (symbol != nullptr ? " " + symbol->getName() : "");
    else if (symbol != nullptr)
      out << "local\t" << symbol->getName();
    else {
      // The engine can leave its stream in decimal, as it does after an offset into a register.
      ostringstream place;
      vn->printRawNoMarkup(place);
      out << "temp\t" << place.str();
    }
    out << "\n";
    return id;
  };
  for (int4 index = 0; index < blocks.getSize(); ++index) {
    const BlockBasic *block = static_cast<const BlockBasic *>(blocks.getBlock(index));
    for (auto it = block->beginOp(); it != block->endOp(); ++it) {
    const PcodeOp *op = *it;
    uint4 output = op->getOut() != nullptr ? value(op->getOut()) : 0;
    vector<uint4> inputs;
    // The first input of a call is its target, of a load or store the address space, and of a
    // return the place the return address was read from: none of them is a value passed on.
    bool skip_first = op->isCall() || op->code() == CPUI_LOAD || op->code() == CPUI_STORE || op->code() == CPUI_RETURN;
    for (int4 i = skip_first ? 1 : 0; i < op->numInput(); ++i)
      if (!op->getIn(i)->isAnnotation()) inputs.push_back(value(op->getIn(i)));
    out << "O\t" << op->getAddr().getOffset() << "\t" << index << "\t" << flow_opname(op->code()) << "\t";
    if (op->getOut() != nullptr) out << output; else out << "-";
    out << "\t";
    for (size_t i = 0; i < inputs.size(); ++i) out << (i == 0 ? "" : ",") << inputs[i];
    out << "\t";
    FuncCallSpecs *call = op->code() == CPUI_CALL ? fd->getCallSpecs(op) : nullptr;
    if (call != nullptr && !call->getEntryAddress().isInvalid())
      out << call->getEntryAddress().getOffset() << " " << call->getName();
    else
      out << "-";
    out << "\n";
    }
  }
}

// The name of a struct or union the C shows, behind the typedefs that give a named one another
// name. One without a name goes by its typedef's.
static string struct_name(const Datatype *type) {
  string name = type->getDisplayName();
  for (const Datatype *under = type->getTypedef(); under != nullptr; under = under->getTypedef())
    if (under->getDisplayName().compare(0, 5, "anon_") != 0) name = under->getDisplayName();
  return name;
}

// A struct or union on the way to the bytes a load or store reaches, and where in it they are.
// A `width` other than 0 says that an index known only at run time puts them somewhere in the
// `width` bytes from there.
struct Within {
  string name;
  int8 offset;
  int8 width;
};

// What the C names where `op`, a load or store, reaches: the structs its pointer goes through,
// as `->`, `.` and `[]` print them, from the variable the expression starts at. It ends where
// the text does, at a value the C keeps in a variable, and at arithmetic that leaves the member
// it starts from.
struct Naming {
  vector<Within> structs;  // the innermost first
  string member;           // the innermost member's name, empty where the C names none
  bool stepped = false;    // the outermost struct is one an index steps to from a pointer
};

// The bitfield the C prints for `op`, a load or store, as PrintC::opZpullOp and
// PrintC::emitBitFieldStore pick it. A load that only keeps a store's other bits goes by the
// store's. False where there is none.
static bool bitfield(const PcodeOp *op, BitFieldExpression &out) {
  if (op->code() == CPUI_STORE) {
    out = InsertStoreExpression(op);
    return out.isValid();
  }
  const Varnode *loaded = op->getOut();
  for (auto reader = loaded->beginDescend(); reader != loaded->endDescend(); ++reader) {
    if ((*reader)->code() == CPUI_ZPULL || (*reader)->code() == CPUI_SPULL) {
      out = PullExpression(*reader);
      if (out.isValid()) return true;
    } else if ((*reader)->code() == CPUI_INSERT && (*reader)->getIn(0) == loaded) {
      const PcodeOp *store = (*reader)->getOut()->loneDescend();
      if (store != nullptr && store->code() == CPUI_STORE && bitfield(store, out)) return true;
    }
  }
  return false;
}

static Naming naming(const Funcdata *fd, const PcodeOp *op) {
  Naming out;
  int8 past = 0, slack = 0; // from where the pointer at hand points to the bytes reached
  bool open = false;        // an index known only at run time is part of `past`
  BitFieldExpression bits;
  bool in_bits = bitfield(op, bits);
  // At the start of its struct a bitfield takes no step from the pointer.
  if (in_bits && bits.byteRangeOffset == 0) {
    out.member = bits.bitfield->name;
    out.structs.push_back({struct_name(bits.theStruct), -bits.offsetToBitStruct, 0});
  }
  for (const Varnode *vn = op->getIn(1); vn->isImplied() && vn->isWritten();) {
    const PcodeOp *def = vn->getDef();
    const Varnode *from = def->getIn(0);
    if (def->code() == CPUI_INT_ADD || def->code() == CPUI_PTRADD) {
      const Varnode *by = def->getIn(1);
      int8 unit = def->code() == CPUI_PTRADD ? (int8)def->getIn(2)->getOffset() : 1;
      if (by->isConstant())
        past += sign_extend((intb)by->getOffset(), 8 * by->getSize() - 1) * unit;
      else if (def->code() == CPUI_PTRADD)
        open = true;
      else
        break;
      if (def->code() == CPUI_PTRADD && !out.structs.empty()) {
        // Over elements that are the struct, not over bytes.
        const Datatype *pointer = from->getHighTypeReadFacing(def);
        const Datatype *element = pointer->getMetatype() == TYPE_PTR ? ((const TypePointer *)pointer)->getPtrTo() : pointer;
        out.stepped |= element->getMetatype() == TYPE_STRUCT || element->getMetatype() == TYPE_UNION;
      }
    } else if (def->code() == CPUI_PTRSUB) {
      // As PrintC::opPtrsub takes it apart.
      int8 constant = sign_extend((intb)def->getIn(1)->getOffset(), 8 * def->getIn(1)->getSize() - 1);
      TypePointer *pointer = (TypePointer *)from->getHighTypeReadFacing(def);
      if (pointer->getMetatype() != TYPE_PTR) break;
      Datatype *whole = pointer->getPtrTo();
      int8 at = constant;
      bool parent = pointer->isFormalPointerRel() && ((TypePointerRel *)pointer)->evaluateThruParent(constant);
      if (parent) {
        whole = ((TypePointerRel *)pointer)->getParent();
        at += ((TypePointerRel *)pointer)->getByteOffset();
      }
      const TypeField *field = nullptr;
      int8 into = 0;
      if (whole->getMetatype() == TYPE_UNION) {
        const ResolvedUnion *resolved = fd->getUnionField(pointer, def, -1);
        if (resolved == nullptr || resolved->getFieldNum() < 0) break;
        field = ((TypeUnion *)whole)->getField(resolved->getFieldNum());
      } else if (whole->getMetatype() == TYPE_STRUCT) {
        field = whole->findTruncation(at, 0, def, 0, into);
      } else if (whole->getMetatype() != TYPE_ARRAY) {
        break;
      }
      if (whole->getMetatype() != TYPE_ARRAY && !(parent && at == 0)) {
        int8 size = field != nullptr ? field->type->getSize() : 8;
        if (open) {
          past = -into;
          slack = size;
          open = false;
        }
        // Past the member's end, or before its start, the member names other bytes.
        if (into + past < 0 || into + past + max<int8>(slack, 1) > size) break;
        if (out.structs.empty()) {
          ostringstream name;
          if (field != nullptr) name << field->name;
          else if (in_bits) name << bits.bitfield->name;
          else name << "field_0x" << hex << at;
          out.member = name.str();
        }
        out.structs.push_back({struct_name(whole), at + past, slack});
        out.stepped = false;
      }
      past += constant;
    } else if (def->code() != CPUI_COPY && def->code() != CPUI_CAST) {
      break;
    }
    vn = from;
  }
  return out;
}

// The engine allocates and frees small objects by the million: tree nodes for every varnode and
// operation. These replace the C++ allocation functions for the whole program with mimalloc,
// which the Rust side links.
extern "C" {
void *mi_malloc(size_t size);
void mi_free(void *block);
}

void *operator new(size_t size) {
  void *block = mi_malloc(size);
  if (block == nullptr) throw std::bad_alloc();
  return block;
}
void *operator new[](size_t size) { return operator new(size); }
void *operator new(size_t size, const std::nothrow_t &) noexcept { return mi_malloc(size); }
void *operator new[](size_t size, const std::nothrow_t &) noexcept { return mi_malloc(size); }
void operator delete(void *block) noexcept { mi_free(block); }
void operator delete[](void *block) noexcept { mi_free(block); }
void operator delete(void *block, size_t) noexcept { mi_free(block); }
void operator delete[](void *block, size_t) noexcept { mi_free(block); }

// The engine's XML parser keeps its state in globals. Sessions are created under this lock,
// since that parses the language files, and so is every other document parsed.
static mutex xml_lock;

// The engine's C parser keeps its state in globals too: `parse` in grammar.cc and bison's own.
// Every call into it, parse_C or parse_type, takes this one lock, whatever the session.
static mutex parse_lock;

extern "C" {

static void recover_structs(RdSession *session, Funcdata &fd);
static void type_kernel_values(RdSession *session, Funcdata &fd);
static bool returns_what_callers_read(RdSession *session, Funcdata &fd, ParamActive &active);
static void drop_cleared(RdSession *session, Funcdata &fd, ParamActive &active);
static void drop_leftover(RdSession *session, Funcdata &fd);

// `spec_dir` holds the .ldefs/.pspec/.cspec/.sla files. The first session fixes it for the
// whole process, because the engine caches its language list in static storage.
RdSession *rd_session_new(const char *spec_dir, const char *language, const RdSection *sections,
                          size_t count, char *err, size_t errlen) {
  // Spec loading goes through bison parsers with global state and fills static tables.
  static bool started = false;
  lock_guard<mutex> guard(xml_lock);

  RdSession *session = new RdSession;
  bool ok = guarded(err, errlen, [&] {
    if (!started) {
      AttributeId::initialize();
      ElementId::initialize();
      CapabilityPoint::initializeAll();
      ArchitectureCapability::sortCapabilities();
      SleighArchitecture::specpaths.addDir2Path(spec_dir);
      started = true;
    }
    session->image = new SectionImage(language, sections, count);
    session->arch = new SectionArchitecture(session->image, &session->messages);
    session->arch->init(session->store);
    vector<string> operations;
    session->arch->translate->getUserOpNames(operations);
    for (size_t i = 0; i < operations.size(); ++i)
      if (operations[i] == "LOCK" || operations[i] == "UNLOCK") session->lock_prefixes.insert(i);
    session->arch->start_types = [session](Funcdata &fd) {
      drop_leftover(session, fd);
      type_kernel_values(session, fd);
      recover_structs(session, fd);
    };
    session->arch->returns_no_value = [session](Funcdata &fd, ParamActive &active) { return returns_what_callers_read(session, fd, active); };
    session->arch->judged_returns = [session](Funcdata &fd, ParamActive &active) { drop_cleared(session, fd, active); };
    session->arch->argument_names = [session](const FuncCallSpecs &call) { return argument_names(session, call); };
    // Use the contents of read-only memory as constants, as Ghidra does by default. This is
    // what turns a call through a pointer table into a call to a known function.
    session->arch->readonlypropagate = true;
    // Every cut at another function's entry counts as a bad instruction, and a function with
    // several conditional tail calls has several. The engine's default gives up at four.
    session->arch->max_baddata = 32;
    // The top megabyte of the address space, which no image occupies, or of a space narrower
    // than 24 bits its top sixteenth.
    uintb highest = session->arch->getDefaultCodeSpace()->getHighest();
    session->next_external = highest & ~min<uintb>(0xfffff, highest >> 4);
  });
  if (session->arch != nullptr) session->translator = session->arch->translator();
  if (ok) return session;
  delete session;
  return nullptr;
}

void rd_session_free(RdSession *session) { delete session; }

// Says that recore's addresses from `base` on are those of the engine's address space `name`,
// from its first. Every address handed over afterwards is read so: without this each one is an
// address of code.
int rd_map_space(RdSession *session, uint64_t base, const char *name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    AddrSpace *space = session->arch->getSpaceByName(name);
    if (space == nullptr) throw LowlevelError(string("no address space named ") + name);
    session->spaces.push_back({base, space});
  });
}

// Says that the byte of memory at `addr` belongs to the function that runs, as a register does,
// and is no global variable: what a function keeps there, a called function leaves there.
int rd_register_at(RdSession *session, uint64_t addr, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Address at = session->address(addr);
    Database *symbols = session->arch->symboltab;
    symbols->removeRange(symbols->getGlobalScope(), at.getSpace(), at.getOffset(), at.getOffset());
    VarnodeData byte = {at.getSpace(), at.getOffset(), 1};
    session->arch->defaultfp->addEffect(EffectRecord(byte, EffectRecord::unaffected));
    // And in the convention that carries a function's own list of registers.
    ProtoModel *carrier = session->arch->getModel("__registers");
    if (carrier != nullptr) carrier->addEffect(EffectRecord(byte, EffectRecord::unaffected));
  });
}

// Gives the context variable `name` the value `value` over the code from `start` up to `end`,
// or to the end of the address space where `end` is 0: how the instructions there are decoded,
// as ARM's TMode says Thumb or A32.
int rd_set_context(RdSession *session, const char *name, uint64_t start, uint64_t end, uint32_t value, char *err,
                   size_t errlen) {
  return guarded(err, errlen, [&] {
    Address to = end == 0 ? Address() : session->address(end);
    session->arch->forget_context();
    session->arch->context->setVariableRegion(name, session->address(start), to, value);
  });
}

// Says that the `len` bytes of code at `addr` are those at `target`: reading them reads those,
// and a jump or call into them goes to the code at `target`.
void rd_mirror(RdSession *session, uint64_t addr, uint64_t len, uint64_t target) {
  vector<SectionImage::Mirror> &mirrors = session->image->mirrors;
  mirrors.push_back({addr, addr + len, target});
  sort(mirrors.begin(), mirrors.end(),
       [](const SectionImage::Mirror &a, const SectionImage::Mirror &b) { return a.start < b.start; });
}

// Says that a jump or call to `from` goes to `to`: the code at `from` only passes control on.
void rd_redirect(RdSession *session, uint64_t from, uint64_t to) { session->image->redirects[from] = to; }

// Says that the call at `call` does not come back: the routine it calls jumps on, to one of the
// places rd_override_jump_table gives for `call`, which it picks by the register `selector`.
// With `assist`, the places are not given: the jump assist of that name in the compiler spec
// finds them and the value of each case, from `count` cases listed at `list`.
int rd_call_switches(RdSession *session, uint64_t call, const char *selector, const char *assist, uint64_t count, uint64_t list, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    SectionImage::SwitchCall jump = {arch->translate->getRegister(selector), assist != nullptr, 0, count, list};
    if (assist != nullptr) {
      UserPcodeOp *op = arch->userops.getOp(assist);
      if (op == nullptr || op->getType() != UserPcodeOp::jumpassist) throw LowlevelError(string("no jump assist ") + assist);
      jump.assist = op->getIndex();
    }
    session->image->switch_calls[call] = jump;
  });
}

// Says that code which runs from the end of one function into the start of the next is meant
// to: the first function then ends in a call to the second and a return. Without this such
// flow is cut off, as what follows a call that was not known to never return.
void rd_functions_run_on(RdSession *session, int on) { session->image->functions_run_on = on != 0; }

// Says the same of the function at `function` alone: it comes back from a call into the start
// of the next function, as hand-written x86 code such as MSVC's `cos` does.
void rd_runs_on(RdSession *session, uint64_t function) { session->image->runs_on.insert(function); }

// Says what stands in for the instruction at `addr` in the C: `word` in its place,
// or by `kind` one of OPERATIONS. The listing shows the instruction that is there.
void rd_fold(RdSession *session, uint64_t addr, uint32_t kind, uint32_t word) {
  SectionImage &image = *session->image;
  image.folds = true;
  switch (kind) {
    case RD_FOLD_ATOMIC_LOAD:
      image.atomic_loads.insert(addr);
      image.operations[addr] = {ATOMIC_LOAD, 0};
      return;
    case RD_FOLD_OPENS_USER_ACCESS:
      image.operations[addr] = {OPENS_USER_ACCESS, 0};
      return;
    case RD_FOLD_CLOSES_USER_ACCESS:
      image.operations[addr] = {CLOSES_USER_ACCESS, 0};
      return;
    case RD_FOLD_ATOMIC_STORE:
      image.atomic_stores.insert(addr);
      break;
    case RD_FOLD_LEFT_OVER:
      image.left_over[addr] = word;
      return;
    case RD_FOLD_STACK_CANARY:
      image.canary_loads[addr] = word;
      return;
    case RD_FOLD_STACK_CANARY_CHECK:
      image.canary_checks[addr] = word;
      return;
    case RD_FOLD_BUG:
      image.operations[addr] = {BUG, 0};
      return;
    case RD_FOLD_WARN:
      image.operations[addr] = {WARN, 0};
      return;
    case RD_FOLD_CFI_FAILURE:
      image.operations[addr] = {CFI_FAILURE, 0};
      return;
    case RD_FOLD_TRAP:
      image.operations[addr] = {TRAP, 0};
      return;
    case RD_FOLD_UBSAN_TRAP:
      image.operations[addr] = {UBSAN_TRAP, word};
      return;
  }
  image.reads_as[addr] = word;
}

// Says that the convention returns a result in the register it passes the first argument in.
void rd_result_in_first_argument(RdSession *session, int shared) { session->result_in_first_argument = shared != 0; }

// Says that a function may return what its caller left in the result register, though the default
// convention passes no argument there.
void rd_returns_as_entered(RdSession *session) { session->arch->returns_as_entered = true; }

// Says that the loader fills [start, end) with zeros, for which the file holds no bytes.
void rd_zero_filled(RdSession *session, uint64_t start, uint64_t end) { session->image->zero_filled.push_back({start, end}); }

// Says that `len` bytes of data follow the call at `call`, and that it returns past them.
void rd_call_skips(RdSession *session, uint64_t call, uint64_t len) { session->image->data_after[call] = (int4)len; }

// Declares a function start. Calls to it become calls to a known symbol, and with `noreturn`
// flow stops after every call to it. A non-empty `name` is used if the function is new; the
// engine keeps a function's name in more places than a rename reaches. The engine sees the
// function once it looks for it.
int rd_add_function(RdSession *session, uint64_t addr, const char *name, int noreturn, char *err,
                    size_t errlen) {
  return guarded(err, errlen, [&] {
    session->image->entries.insert(addr);
    static_cast<LazyScope *>(session->arch->symboltab->getGlobalScope())->defer(session->address(addr), name, noreturn != 0);
  });
}

// Declares that the pointer stored at `slot` (a GOT entry) refers to the imported function
// `name`. An indirect call through the slot then becomes a direct call to `name`; if it is
// `noreturn` the engine restarts flow analysis with that call ending the path.
int rd_add_import(RdSession *session, uint64_t slot, const char *name, int noreturn, char *err,
                  size_t errlen) {
  return guarded(err, errlen, [&] {
    Scope *global = session->arch->symboltab->getGlobalScope();
    auto found = session->externals.find(name);
    if (found == session->externals.end()) {
      found = session->externals.emplace(name, session->next_external).first;
      session->next_external += 16;
      Funcdata *fd = global->addFunction(session->address(found->second), name)->getFunction();
      fd->setNoCode(true);
      if (noreturn) fd->getFuncProto().setNoReturn(true);
    }
    global->addExternalRef(session->address(slot), session->address(found->second), "");
    session->slots[slot] = found->second;
  });
}

// Declares that the import behind `slot` is __stdcall and takes `count` arguments of a word
// each, which it pops, as the `@n` of a decorated export name says. What it returns is left
// for each call to show.
int rd_set_import_stdcall_words(RdSession *session, uint64_t slot, size_t count, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    auto found = session->slots.find(slot);
    if (found == session->slots.end()) throw LowlevelError("no import declared at this slot");
    Architecture *arch = session->arch;
    ProtoModel *stdcall = arch->getModel("__stdcall");
    if (stdcall == nullptr) throw LowlevelError("the target has no __stdcall convention");
    Funcdata *fd = session->function(found->second);
    PrototypePieces pieces;
    pieces.model = stdcall;
    pieces.name = fd->getName();
    pieces.outtype = arch->types->getBase(4, TYPE_UNKNOWN);
    pieces.firstVarArgSlot = -1;
    for (size_t i = 0; i < count; ++i) {
      pieces.intypes.push_back(arch->types->getBase(4, TYPE_UNKNOWN));
      pieces.innames.push_back("");
    }
    fd->getFuncProto().setPieces(pieces);
    fd->getFuncProto().setOutputLock(false);
    fd->getFuncProto().resolveExtraPop();
  });
}

// Says that the function `name`, whose prototype is declared, pops the stack arguments that
// prototype gives it, as a callee-cleanup convention such as __stdcall does. The engine works
// that out only for a prototype it decodes, and otherwise has a call pop just its return address.
// A prototype declared with no convention gets the default one, __stdcall on 32-bit Windows, so
// the engine cannot tell for itself which prototypes really are callee-cleanup.
int rd_pops_its_arguments(RdSession *session, const char *name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Funcdata *fd = session->arch->symboltab->getGlobalScope()->queryFunction(name);
    if (fd == nullptr) throw LowlevelError("no function of this name");
    FuncProto &proto = fd->getFuncProto();
    if (proto.getExtraPop() == ProtoModel::extrapop_unknown) proto.resolveExtraPop();
  });
}

// Leaves what the declared function `name` returns for each call to show.
int rd_open_return(RdSession *session, const char *name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Funcdata *fd = session->arch->symboltab->getGlobalScope()->queryFunction(name);
    if (fd == nullptr) throw LowlevelError("no function of this name");
    fd->getFuncProto().setOutputLock(false);
  });
}

// Prints calls to the function `name` without the names of its arguments.
void rd_leave_unexplained(RdSession *session, const char *name) { session->unexplained.insert(name); }

// Declares that the code at `addr` only forwards to the import behind `slot`: a PLT stub or an
// import thunk. It gets the import's name and, if one was declared, its prototype, so calls
// to it read like calls to the import.
int rd_alias_import(RdSession *session, uint64_t addr, uint64_t slot, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    auto found = session->slots.find(slot);
    if (found == session->slots.end()) throw LowlevelError("no import declared at this slot");
    Funcdata *import = session->function(found->second);
    Funcdata *alias = session->function(addr, import->getName());
    const FuncProto &proto = import->getFuncProto();
    if (proto.isInputLocked()) {
      PrototypePieces pieces;
      proto.getPieces(pieces);
      pieces.name = alias->getName();
      alias->getFuncProto().setPieces(pieces);
      alias->getFuncProto().setOutputLock(proto.isOutputLocked());
      if (proto.getExtraPop() != ProtoModel::extrapop_unknown) alias->getFuncProto().setExtraPop(proto.getExtraPop());
    }
    if (proto.isNoReturn()) alias->getFuncProto().setNoReturn(true);
  });
}

// Tells the engine up front that the indirect call at `call` inside `function` goes through the
// import slot `slot`. The engine finds this out by itself, but only after data-flow analysis,
// and for a non-returning callee it then throws the work away and restarts the function.
int rd_override_import_call(RdSession *session, uint64_t function, uint64_t call, uint64_t slot,
                            char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    auto found = session->slots.find(slot);
    if (found == session->slots.end()) throw LowlevelError("no import declared at this slot");
    Address at = session->address(call), import = session->address(found->second);
    session->with_function(function, [at, import](Funcdata &fd) { fd.getOverride().insertDeindirect(at, import); });
  });
}

// Fixes the destinations of the indirect jump at `jump` inside `function`, so the decompiler
// does not try to recover the table itself. Survives repeated decompilation.
int rd_override_jump_table(RdSession *session, uint64_t function, uint64_t jump,
                           const uint64_t *targets, size_t count, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Funcdata *fd = session->function(function);
    vector<Address> table;
    for (size_t i = 0; i < count; ++i) table.push_back(session->address(targets[i]));
    // No normalized switch variable is supplied (invalid address, hash 0), so the output
    // labels cases by table position starting at 0.
    fd->installJumpTable(session->address(jump))->setOverride(table, Address(), 0, 0);
  });
}

// Lets flow from `function` pass through the entry of the declared function `entry`, which lies
// inside one of `function`'s own ranges.
int rd_allow_entry(RdSession *session, uint64_t function, uint64_t entry, char *err, size_t errlen) {
  return guarded(err, errlen, [&] { session->image->allowed.insert({function, entry}); });
}

// Tells the engine up front that the indirect call at `call` inside `function` reaches the
// local function `target`, as when it goes through a relocated pointer slot.
int rd_override_call(RdSession *session, uint64_t function, uint64_t call, uint64_t target, char *err,
                     size_t errlen) {
  return guarded(err, errlen, [&] {
    Address at = session->address(call), callee = session->address(target);
    session->with_function(function, [at, callee](Funcdata &fd) { fd.getOverride().insertDeindirect(at, callee); });
  });
}

// Parses one C declaration with the engine's own parser. `extern` declarations set the prototype
// of the function of that name, which must exist; `typedef` and struct declarations add types.
int rd_declare(RdSession *session, const char *declaration, char *err, size_t errlen) {
  lock_guard<mutex> guard(parse_lock);
  return guarded(err, errlen, [&] {
    istringstream text(declaration);
    parse_C(session->arch, text);
  });
}

// Declares a NUL-terminated string of `count` characters (terminator included) at `addr`, as a
// global of type char[count], or wchar2[count] if `wide`. A pointer to read-only data typed this
// way is printed as a string literal.
int rd_add_string(RdSession *session, uint64_t addr, const char *name, size_t count, int wide,
                  char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    Address where = session->address(addr);
    if (global->findAddr(where, Address()) != nullptr) return;  // already declared
    Datatype *element = arch->types->getTypeChar(wide ? 2 : 1);
    global->addSymbol(name, arch->types->getTypeArray(count, element), where, Address());
  });
}

// Declares the function at `addr` as a stub that sends one Objective-C message: it takes the
// receiver and `count - 1` arguments, each as wide as a pointer and of unknown type. What it
// returns is left for each call to show. A selector's colons count its arguments.
int rd_set_param_count(RdSession *session, uint64_t addr, size_t count, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    Funcdata *fd = session->function(addr);
    int4 size = arch->getDefaultCodeSpace()->getAddrSize();
    PrototypePieces pieces;
    pieces.model = arch->defaultfp;
    pieces.name = fd->getName();
    pieces.outtype = arch->types->getBase(size, TYPE_UNKNOWN);
    pieces.firstVarArgSlot = -1;
    // The convention's second register carries the selector, which the function at `addr`
    // loads itself. Laying out one parameter more and dropping the second leaves the
    // arguments in the registers the caller really uses.
    for (size_t i = 0; i < count + 1; ++i) {
      pieces.intypes.push_back(arch->types->getBase(size, TYPE_UNKNOWN));
      pieces.innames.push_back(i == 0 ? "self" : i == 1 ? "_cmd" : "arg" + to_string(i - 1));
    }
    fd->getFuncProto().setPieces(pieces);
    fd->getFuncProto().removeParam(1);
    fd->getFuncProto().setOutputLock(false);
  });
}

// Where a value is: a register by name, several joined with `:`, most significant first, or
// `<space>:<offset>/<size>` as a parameter's storage is reported, with its size.
static ParameterPieces stored_in(Architecture *arch, const string &place) {
  ParameterPieces piece;
  int4 size = 0;
  size_t sized = place.find('/');
  if (sized != string::npos) {
    size_t colon = place.find(':');
    AddrSpace *space = arch->getSpaceByName(place.substr(0, colon));
    if (colon == string::npos || space == nullptr) throw LowlevelError("no such storage: " + place);
    piece.addr = Address(space, stoull(place.substr(colon + 1, sized - colon - 1), nullptr, 16));
    size = stoi(place.substr(sized + 1));
  } else {
    vector<VarnodeData> registers;
    istringstream names(place);
    for (string name; getline(names, name, ':');) {
      registers.push_back(arch->translate->getRegister(name));
      size += registers.back().size;
    }
    piece.addr = registers.size() == 1 ? registers[0].getAddr() : arch->findAddJoin(registers, 0)->getUnified().getAddr();
  }
  piece.type = arch->types->getBase(size, TYPE_UNKNOWN);
  piece.flags = 0;
  return piece;
}

// Says that the function of the prototype `proto` takes its arguments and leaves its result at
// `storage`: see rd_set_storage.
static void set_storage(RdSession *session, FuncProto &proto, const char *storage) {
  Architecture *arch = session->arch;
  string text(storage);
  size_t open = text.find('('), close = text.rfind(')');
  if (open == string::npos || close == string::npos) throw LowlevelError("storage is `result(arguments)`: " + text);
  string result = text.substr(0, open);
  if (result != "void" && result != "?") proto.setOutput(stored_in(arch, result));
  istringstream arguments(text.substr(open + 1, close - open - 1));
  proto.clearInput();
  int4 count = 0;
  for (string place; getline(arguments, place, ',');) proto.setParam(count++, "", stored_in(arch, place));
  proto.setInputLock(true);
  // With `?` what is known of the result stays as it is.
  if (result != "?") proto.setOutputLock(true);
  proto.setModelLock(true);
}

// Says where the function at `addr` takes its arguments and leaves its result, for one that
// keeps to no calling convention: `storage` is `ACC(R3:R2:R1,DPTR)` for a result in ACC and
// two arguments, `void(...)` for no result, and `?(...)` to leave the result to be found.
int rd_set_storage(RdSession *session, uint64_t addr, const char *storage, char *err, size_t errlen) {
  return guarded(err, errlen, [&] { set_storage(session, session->function(addr)->getFuncProto(), storage); });
}

// Says that the function at `addr` leaves the registers named in `kept`, separated by commas,
// as they were, whatever the calling convention says a call does to them: a value one of them
// holds before a call to the function is the value it holds after. To be said before anything
// else about the function's prototype, which this sets afresh: the engine takes what a single
// function does to registers only as part of a stored prototype. R0 to R7 are listed in runs,
// the ones left alone and the ones a call changes, so that two or four of them read as one
// value have one answer where they are all alike.
int rd_keep_registers(RdSession *session, uint64_t addr, const char *kept, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    const VarnodeData first = arch->translate->getRegister("R0");
    vector<VarnodeData> unaffected;
    bool bank[8] = {};
    istringstream names(kept);
    for (string name; getline(names, name, ',');) {
      VarnodeData reg = arch->translate->getRegister(name);
      if (reg.space == first.space && reg.offset - first.offset < 8 && reg.size == 1)
        bank[reg.offset - first.offset] = true;
      else
        unaffected.push_back(reg);
    }
    vector<VarnodeData> killed;
    for (int4 start = 0; start < 8;) {
      int4 end = start + 1;
      while (end < 8 && bank[end] == bank[start]) ++end;
      (bank[start] ? unaffected : killed).push_back({first.space, first.offset + start, (uint4)(end - start)});
      start = end;
    }
    auto list = [](ostream &xml, const char *tag, const vector<VarnodeData> &ranges) {
      xml << "<" << tag << ">";
      for (const VarnodeData &range : ranges)
        xml << "<varnode space=\"" << range.space->getName() << "\" offset=\"0x" << hex << range.offset << "\" size=\"" << dec << range.size << "\"/>";
      xml << "</" << tag << ">";
    };
    ostringstream xml;
    xml << "<prototype model=\"__registers\"><returnsym><addr/><void/></returnsym>";
    list(xml, "unaffected", unaffected);
    list(xml, "killedbycall", killed);
    xml << "</prototype>";
    unique_ptr<Document> document;
    {
      lock_guard<mutex> guard(xml_lock);
      istringstream text(xml.str());
      document.reset(xml_tree(text));
    }
    XmlDecode decoder(arch, document->getRoot());
    session->function(addr)->getFuncProto().decode(decoder, arch);
    // The convention that carries the list is no part of the function's declaration.
    arch->getModel("__registers")->setPrintInDecl(false);
    session->kept_registers[addr] = unaffected;
  });
}

// Says what a call to the function at `addr` does to the registers rd_keep_registers named for
// it: leaves them as they were, or with `as_convention` what the calling convention says. The
// second is for while the function itself is decompiled: a register it only reads is then one
// it is passed a value in, and no register its caller keeps a value in across the call.
static void set_kept_registers(RdSession *session, uint64_t addr, bool as_convention) {
  auto kept = session->kept_registers.find(addr);
  if (kept == session->kept_registers.end()) return;
  const FuncProto &proto = session->function(addr)->getFuncProto();
  for (auto effect = proto.effectBegin(); effect != proto.effectEnd(); ++effect) {
    for (const VarnodeData &reg : kept->second) {
      if (effect->getAddress() != reg.getAddr() || effect->getSize() != (int4)reg.size) continue;
      uint4 type = as_convention ? (uint4)EffectRecord::killedbycall : (uint4)EffectRecord::unaffected;
      // The engine has no call that changes one record of a prototype's list.
      const_cast<EffectRecord &>(*effect) = EffectRecord(reg, type);
    }
  }
}

// Says that the function at `function` is read as part of `caller` wherever that one calls it:
// its instructions stand in place of the call. To be said for every function that calls it.
int rd_inline(RdSession *session, uint64_t caller, uint64_t function, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    session->function(function)->getFuncProto().setInline(true);
    session->image->allowed.insert({caller, function});
  });
}

// Says that the function at `addr` returns nothing, whatever its registers hold when it does.
int rd_returns_nothing(RdSession *session, uint64_t addr, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    FuncProto &proto = session->function(addr)->getFuncProto();
    // Locking the output locks the calling convention with it, which is still to be recovered.
    bool model_locked = proto.isModelLocked();
    proto.setOutputLock(true);
    proto.setModelLock(model_locked);
  });
}

// Says that the function at `addr` pops `bytes` of arguments off the stack as it returns, as
// x86's `RET n` does: a call to it leaves the stack pointer that much higher, and it takes
// arguments in all of them, whether it reads them or not. The engine takes this from
// Ghidra's own analysis, which recore does not run, and otherwise guesses that a call pops only
// its return address.
int rd_set_purge(RdSession *session, uint64_t addr, uint16_t bytes, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    // The engine's count includes the return address.
    int4 address = session->arch->getDefaultCodeSpace()->getAddrSize();
    session->function(addr)->getFuncProto().setExtraPop(bytes + address);
  });
}

// Replaces every call to the function at `addr` with the p-code of the compiler spec's call
// fixup `fixup`. Compiler helpers such as the stack-cookie check and `_alloca_probe` break the
// calling convention, and their fixup says what they really do to the caller.
int rd_set_call_fixup(RdSession *session, uint64_t addr, const char *fixup, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    int4 id = session->arch->pcodeinjectlib->getPayloadId(InjectPayload::CALLFIXUP_TYPE, fixup);
    if (id < 0) throw LowlevelError(string("no call fixup named ") + fixup);
    session->function(addr)->getFuncProto().setInjectId(id);
  });
}

// Declares a table of `count` code pointers at `addr`, such as a vtable, as a global named
// `name`. Its address then prints as the name, and reads through it resolve to functions.
int rd_add_pointer_table(RdSession *session, uint64_t addr, const char *name, size_t count,
                         char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    Address where = session->address(addr);
    if (global->findAddr(where, Address()) != nullptr) return;  // already declared
    AddrSpace *space = arch->getDefaultCodeSpace();
    Datatype *pointer = arch->types->getTypePointer(space->getAddrSize(), arch->types->getTypeCode(), space->getWordSize());
    global->addSymbol(name, arch->types->getTypeArray(count, pointer), where, Address());
  });
}

// Marks the jump at `jump` inside `function` as a tail call: a call followed by a return.
// Without this the engine follows the jump and decompiles the target's body as part of
// `function`. Only unconditional jumps can be overridden.
int rd_override_tail_call(RdSession *session, uint64_t function, uint64_t jump, char *err,
                          size_t errlen) {
  return guarded(err, errlen, [&] {
    Address at = session->address(jump);
    session->with_function(function, [at](Funcdata &fd) { fd.getOverride().insertFlowOverride(at, "callreturn"); });
  });
}

// Marks the branch through a register at `jump` inside `function` as a return, which the engine
// cannot tell from the register alone when the code popped the return address into it.
int rd_override_return(RdSession *session, uint64_t function, uint64_t jump, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Address at = session->address(jump);
    session->with_function(function, [at](Funcdata &fd) { fd.getOverride().insertFlowOverride(at, "return"); });
  });
}

// Locks what a function returns. That locks the calling convention with it, which may still have to
// be recovered, so it stays as it was.
static void lock_output(FuncProto &proto, const ParameterPieces &piece) {
  bool model_locked = proto.isModelLocked();
  proto.setOutput(piece);
  proto.setOutputLock(true);
  proto.setModelLock(model_locked);
}

// Declares that the function at `function` returns what the function at `callee` returns, as it
// does when it ends by jumping there: the engine sees a call followed by a return and does not
// connect the two. That holds until this or rd_see is called again. `callee` must be a function
// that rd_see let be seen, or an import with a declared prototype if `import_slot` is set, in which case
// `callee` is the slot. Answers 1 if the callee returns a value, which `function` then returns too,
// and 0 if it does not.
int rd_returns_like(RdSession *session, uint64_t function, uint64_t callee, int import_slot, char *err,
                    size_t errlen) {
  bool returns = false;
  bool ok = guarded(err, errlen, [&] {
    ParameterPieces piece;
    if (import_slot) {
      auto found = session->slots.find(callee);
      if (found == session->slots.end()) return;
      const FuncProto &proto = session->function(found->second)->getFuncProto();
      if (!proto.isOutputLocked() || proto.getOutputType()->getMetatype() == TYPE_VOID) return;
      piece.addr = proto.getOutput()->getAddress();
      piece.type = proto.getOutputType();
      piece.flags = 0;
    } else {
      auto seen = find_if(session->seen.begin(), session->seen.end(), [&](const RdLearned &learned) { return learned.function == callee; });
      if (seen == session->seen.end()) return;
      auto found = session->outputs.find(*seen);
      if (found == session->outputs.end()) return;
      // A call fixup stands in for the callee, and what the function returns shows in that.
      if (session->function(callee)->getFuncProto().getInjectId() >= 0) return;
      piece = found->second;
    }
    // The caller or an edit has said what it returns.
    if (session->function(function)->getFuncProto().isOutputLocked()) return;
    session->returns_like = {function, piece};
    returns = true;
  });
  return ok && returns;
}

// The raw p-code of one instruction, each operation with its output and inputs.
class CollectPcode : public PcodeEmit {
 public:
  struct Op {
    OpCode code;
    bool has_output;
    VarnodeData output;
    size_t first, count;  // its inputs, in `inputs`
  };
  vector<Op> ops;
  vector<VarnodeData> inputs;
  void dump(const Address &, OpCode code, VarnodeData *output, VarnodeData *in, int4 count) override {
    ops.push_back({code, output != nullptr, output != nullptr ? *output : VarnodeData(), inputs.size(), (size_t)count});
    inputs.insert(inputs.end(), in, in + count);
  }
  void clear() {
    ops.clear();
    inputs.clear();
  }
};

// Writes a line of tab-separated fields for each load and store the function is left with, those
// of one instruction in the order it does them: the instruction's address, `L` or `S`, the size
// of the value in bytes, which of the instruction's loads it is or -1 where that is not known,
// whether an index steps to the outermost struct, the innermost member, and then for each struct
// from the outermost its name, the offset and the width.
static void dump_members(const RdSession *session, const Funcdata *fd, ostream &out) {
  if (!fd->isHighOn()) return;
  AddrSpace *data = session->arch->getDefaultDataSpace();
  vector<const PcodeOp *> ops;
  for (auto it = fd->beginOpAlive(); it != fd->endOpAlive(); ++it)
    if (((*it)->code() == CPUI_LOAD || (*it)->code() == CPUI_STORE) && (*it)->getIn(0)->getSpaceFromConst() == data) ops.push_back(*it);
  sort(ops.begin(), ops.end(), [](const PcodeOp *a, const PcodeOp *b) { return a->getTime() < b->getTime(); });
  CollectPcode lifted;
  for (const PcodeOp *op : ops) {
    // A load keeps the place its instruction leaves the value in, or hands it to the cast of what
    // it loads.
    int4 part = -1;
    if (op->code() == CPUI_LOAD) {
      const Varnode *loaded = op->getOut();
      const PcodeOp *use = loaded->loneDescend();
      if (use != nullptr && use->code() == CPUI_CAST) loaded = use->getOut();
      lifted.clear();
      session->arch->translate->oneInstruction(lifted, op->getAddr());
      int4 loads = 0;
      for (const CollectPcode::Op &raw : lifted.ops) {
        if (raw.code != CPUI_LOAD) continue;
        if (raw.output.getAddr() == op->getOut()->getAddr() || raw.output.getAddr() == loaded->getAddr()) part = loads;
        loads += 1;
      }
    }
    Naming found;
    try {
      found = naming(fd, op);
    } catch (const LowlevelError &) {
    }
    const Varnode *value = op->code() == CPUI_LOAD ? op->getOut() : op->getIn(2);
    out << hex << session->offset(op->getAddr()) << (op->code() == CPUI_LOAD ? "\tL\t" : "\tS\t") << dec << value->getSize() << '\t'
        << part << '\t'
        << found.stepped << '\t' << found.member;
    for (auto within = found.structs.rbegin(); within != found.structs.rend(); ++within)
      out << '\t' << within->name << '\t' << within->offset << '\t' << within->width;
    out << '\n';
  }
}

// How far into `reg` the varnode `vn` reaches, in bytes from the low end: 4 for EAX in RAX, 2
// for AH. 0 where the two do not overlap.
static int4 low_bytes(const VarnodeData &reg, const VarnodeData &vn) {
  if (vn.space != reg.space || vn.offset >= reg.offset + reg.size || vn.offset + vn.size <= reg.offset) return 0;
  if (reg.space->isBigEndian()) return (int4)(reg.offset + reg.size - max(vn.offset, reg.offset));
  return (int4)(min(vn.offset + vn.size, reg.offset + reg.size) - reg.offset);
}

// Operations whose result does not depend on what the register holds: those whose two inputs are
// the same, as `XOR EAX,EAX` clears EAX without reading it, and those with a constant input that
// settles the result, as `OR EAX,-1` and `AND EAX,0`.
static bool gives_a_constant(const CollectPcode &emit, const CollectPcode::Op &op) {
  if (op.count != 2) return false;
  const VarnodeData &a = emit.inputs[op.first], &b = emit.inputs[op.first + 1];
  auto is = [](const VarnodeData &vn, uintb value) { return vn.space->getType() == IPTR_CONSTANT && vn.offset == (value & calc_mask(vn.size)); };
  switch (op.code) {
    case CPUI_INT_XOR:
    case CPUI_INT_SUB:
    case CPUI_INT_SBORROW:
    case CPUI_INT_LESS:
    case CPUI_INT_SLESS:
    case CPUI_INT_LESSEQUAL:
    case CPUI_INT_SLESSEQUAL:
    case CPUI_INT_EQUAL:
    case CPUI_INT_NOTEQUAL:
    case CPUI_BOOL_XOR:
      return a == b;
    case CPUI_INT_OR:
      return is(a, ~(uintb)0) || is(b, ~(uintb)0);
    case CPUI_INT_AND:
    case CPUI_INT_MULT:
      return is(a, 0) || is(b, 0);
    default:
      return false;
  }
}

// What `bytes_read_after` and `bytes_callers_read` answer where nothing is seen to read a result:
// 0 says that nothing does, and these that something may.
static const int4 UNDECIDED = -1;      // the code after some call does not show it
static const int4 OTHERS_UNSEEN = -2;  // no call recore sees reads it, and there may be others

// Which bytes of `reg`, one bit each from its lowest offset, are part of `vn`.
static uint8_t bytes_in(const VarnodeData &reg, const VarnodeData &vn) {
  uint8_t bytes = 0;
  if (vn.space != reg.space) return bytes;
  for (uint4 i = 0; i < reg.size && i < 8; ++i)
    if (reg.offset + i >= vn.offset && reg.offset + i < vn.offset + vn.size) bytes |= 1 << i;
  return bytes;
}

// Code to read on from.
struct ReadOn {
  uint64_t at;
  bool jumped;               // whether a jump or a branch went there
  uint8_t left;              // the bytes of the result still in its register, as `bytes_in` has them
  vector<uint64_t> returns;  // where the calls that led there come back to, the last one last
  bool operator==(const ReadOn &other) const { return at == other.at && left == other.left && returns == other.returns; }
};

// How many of the low bytes of `result` the code at `from` reads of what a call left there, 0 where
// it reads none, or UNDECIDED. It follows the code over jumps, into the functions it calls and out
// again, and stops at the first read of the register and once all of it was written. An import and a
// function called through a pointer are taken to overwrite it, as the convention says, but for the
// kernel's `__put_user_4` and kin, which read it. One called directly need not: a compiler that sees both keeps a value in a register that the callee leaves alone, or passes an
// argument in one the convention does not name. Where the convention passes an argument in the
// register, the next call or jump to another function may read it and leaves the call undecided. So do
// a return, which may pass the result on, an operation the p-code only names, as a system call is, a
// read once a part was overwritten, bytes that do not decode and the end of `steps`, the instructions
// it may still read. Where a branch goes is added to `branches`. A read counts where what was read
// reaches a register, memory, a branch or a call: an address worked out from the register and used for
// nothing, as a long `NOP` does, is no read. A push leaves the call undecided: compilers push a register
// to keep the stack aligned as often as to pass it or to have it back later.
static int4 bytes_read_from(RdSession *session, ReadOn from, const VarnodeData &result, CollectPcode &emit, int4 &steps, vector<ReadOn> &branches) {
  const Translate *translate = session->arch->translate;
  AddrSpace *unique = translate->getUniqueSpace();
  AddrSpace *stack = session->arch->getStackSpace();
  const VarnodeData *pointer = stack != nullptr && stack->numSpacebase() > 0 ? &stack->getSpacebase(0) : nullptr;
  const bool argument = session->arch->defaultfp->possibleInputParam(Address(result.space, result.offset), result.size);
  const auto &entries = session->image->entries;
  // Temporaries of an instruction that hold something of the result, with how many of its bytes.
  vector<pair<uintb, int4>> holding;
  // Whether `from` is the entry of a function that was called or jumped to.
  bool entered = false;
  while (steps-- > 0) {
    // Code that runs on into another function, past no branch, follows a call that never comes
    // back, whatever recore's analysis made of the callee. The next function's code says nothing
    // of the result.
    if (!entered && entries.count(from.at) != 0) return from.jumped || !from.returns.empty() ? UNDECIDED : 0;
    emit.clear();
    uint64_t next;
    try {
      next = from.at + translate->oneInstruction(emit, session->address(from.at));
    } catch (const LowlevelError &) {
      return UNDECIDED;
    }
    from.at = next;
    entered = false;
    holding.clear();
    uint8_t written = 0;
    bool pushes = pointer != nullptr && any_of(emit.ops.begin(), emit.ops.end(), [&](const CollectPcode::Op &op) {
      return op.has_output && op.output.space == pointer->space && op.output.offset == pointer->offset;
    });
    bool moved = false;
    for (size_t at = 0; at < emit.ops.size() && !moved; ++at) {
      const CollectPcode::Op &op = emit.ops[at];
      const uint8_t left = from.left & ~written;
      int4 read = 0;
      bool reads = false;
      if (!gives_a_constant(emit, op)) {
        for (size_t i = op.first; i < op.first + op.count; ++i) {
          const VarnodeData &input = emit.inputs[i];
          int4 direct = (bytes_in(result, input) & left) != 0 ? low_bytes(result, input) : 0;
          int4 through = 0;
          if (input.space == unique)
            for (const pair<uintb, int4> &held : holding)
              if (held.first == input.offset) through = max(through, held.second);
          if (direct > 0 || through > 0) reads = true;
          read = max(read, max(direct, through));
        }
      }
      if (reads) {
        if (op.code == CPUI_STORE && pushes) return UNDECIDED;
        if (!op.has_output || op.output.space != unique) return from.returns.empty() && from.left == bytes_in(result, result) ? read : UNDECIDED;
        holding.push_back({op.output.offset, read});
      }
      if (op.has_output) written |= bytes_in(result, op.output);
      const bool gone = (from.left & ~written) == 0;
      switch (op.code) {
        case CPUI_CALLIND:
          return gone || !argument ? 0 : UNDECIDED;
        case CPUI_CALLOTHER:
          if (!gone && session->lock_prefixes.count(emit.inputs[op.first].offset) == 0) return UNDECIDED;
          break;
        case CPUI_CALL:
          if (gone) return 0;
          if (argument) return UNDECIDED;
          from.returns.push_back(from.at);
          from.at = session->offset(emit.inputs[op.first].getAddr());
          entered = moved = true;
          break;
        case CPUI_BRANCH:
        case CPUI_CBRANCH: {
          if (gone) return 0;
          const VarnodeData &target = emit.inputs[op.first];
          if (target.space->getType() == IPTR_CONSTANT) return UNDECIDED;  // within the instruction
          ReadOn there = from;
          there.at = session->offset(target.getAddr());
          there.jumped = true;
          there.left &= ~written;
          if (op.code == CPUI_CBRANCH) {
            branches.push_back(there);
            break;
          }
          from = there;
          written = 0;
          entered = !argument && entries.count(from.at) != 0;
          moved = true;
          break;
        }
        case CPUI_RETURN:
          if (gone) return 0;
          if (from.returns.empty()) return UNDECIDED;
          from.at = from.returns.back();
          from.returns.pop_back();
          moved = true;
          break;
        case CPUI_BRANCHIND: {
          // The stub of an import jumps through its slot.
          bool stub = any_of(emit.inputs.begin(), emit.inputs.end(), [&](const VarnodeData &input) {
            if (input.space != session->arch->getDefaultDataSpace()) return false;
            auto slot = session->slots.find(session->offset(input.getAddr()));
            if (slot == session->slots.end()) return false;
            const string &name = session->function(slot->second)->getName();
            return name.compare(0, 11, "__put_user_") != 0 && name.compare(0, 11, "__get_user_") != 0;
          });
          return gone || (stub && !argument) ? 0 : UNDECIDED;
        }
        default:
          break;
      }
    }
    from.left &= ~written;
    if (from.left == 0) return 0;
  }
  return UNDECIDED;
}

// How many of the low bytes of `result` the code after the call at `call` reads of what the call
// left there, 0 where no path from it reads any, or UNDECIDED: see `bytes_read_from`. A read past a
// branch leaves it undecided, since the call may never come back on that path, as `error` does not
// where its first argument is not zero. It reads 80 instructions at most.
static int4 bytes_read_after(RdSession *session, uint64_t call, const VarnodeData &result, CollectPcode &emit) {
  // The call itself only for its length, with the data the callee skips: see
  // SectionSleigh::oneInstruction.
  auto data = session->image->data_after.find(call);
  uint64_t after = call + (data != session->image->data_after.end() ? data->second : 0);
  try {
    after += session->arch->translate->instructionLength(session->address(call));
  } catch (const LowlevelError &) {
    return UNDECIDED;
  }
  vector<ReadOn> paths = {{after, false, bytes_in(result, result), {}}};
  int4 steps = 80;
  for (size_t i = 0; i < paths.size(); ++i) {
    if (find(paths.begin(), paths.begin() + i, paths[i]) != paths.begin() + i) continue;
    int4 read = bytes_read_from(session, ReadOn(paths[i]), result, emit, steps, paths);
    if (read != 0) return paths.size() == 1 ? read : UNDECIDED;
  }
  return 0;
}

// How many low bytes of `result`, a register the default convention returns a value in, the
// callers of the function at `function` read after their calls to it, as `bytes_read_after`
// decides it for the calls rd_callers gave: 0 if none reads it and nothing else calls the function,
// OTHERS_UNSEEN if something else may, and UNDECIDED if a call is, or rd_callers left one out or gave
// none for the function. Reading stops once a caller reads `enough`. Each function's callers are read
// once a session.
static int4 bytes_callers_read(RdSession *session, uint64_t function, const VarnodeData &result, int4 enough) {
  auto known = session->read_by_callers.find({function, result.offset, enough});
  if (known != session->read_by_callers.end()) return known->second;
  if (session->callers.first != function) return UNDECIDED;
  // The callers' code is read whole, as it is outside a decompilation: see SectionImage::hidden.
  uint64_t current = session->image->current;
  session->image->current = ~(uint64_t)0;
  CollectPcode emit;
  int4 bytes = 0;
  int4 none = session->other_callers == RD_NO_OTHERS ? 0 : session->other_callers == RD_OTHERS_UNSEEN ? OTHERS_UNSEEN : UNDECIDED;
  for (size_t i = 0; i < session->callers.second.size() && bytes < enough; ++i) {
    int4 read = bytes_read_after(session, session->callers.second[i], result, emit);
    if (read == UNDECIDED) none = UNDECIDED;
    bytes = max(bytes, read);
  }
  if (bytes == 0) bytes = none;
  session->image->current = current;
  session->read_by_callers[{function, result.offset, enough}] = bytes;
  return bytes;
}

// Whether the callers of `function` show that of what it leaves in the register `result`, reading on
// until one reads `enough` bytes. A function learned for its callers does not depend on them, so that
// asks nothing and notes the question: see rd_callers_decide. Without callers none is answered yes.
static bool callers_show(RdSession *session, uint64_t function, const VarnodeData &result, int4 enough, Shows shows) {
  if (session->learning) {
    session->asked[session->as].push_back({result, enough, shows});
    return false;
  }
  int4 read = bytes_callers_read(session, function, result, enough);
  switch (shows) {
    case Shows::READ: return read > 0;
    case Shows::UNREAD: return read == 0;
    case Shows::UNREAD_WHERE_SEEN: return read == 0 || read == OTHERS_UNSEEN;
  }
  return false;
}

// The register the default convention returns a pointer-sized integer in, or a double, and in `whole`
// whether it also passes an argument. Where it does, an integer narrower than it would have the
// engine split the argument the function takes there into pieces, and type neither as a pointer.
static bool result_register(Architecture *arch, type_metatype kind, VarnodeData &result, bool &whole) {
  // 32-bit x86 returns a double in ten bytes of x87, and ARM in two registers.
  if (kind == TYPE_FLOAT && arch->types->getSizeOfPointer() < 8) return false;
  PrototypePieces pieces;
  pieces.model = arch->defaultfp;
  pieces.outtype = arch->types->getBase(kind == TYPE_FLOAT ? 8 : arch->types->getSizeOfPointer(), kind);
  pieces.firstVarArgSlot = -1;
  vector<ParameterPieces> storage;
  arch->defaultfp->assignParameterStorage(pieces, storage, true);
  if (storage.empty() || storage[0].addr.isInvalid() || storage[0].addr.getSpace()->getType() != IPTR_PROCESSOR) return false;
  result = {storage[0].addr.getSpace(), storage[0].addr.getOffset(), (uint4)pieces.outtype->getSize()};
  whole = kind != TYPE_FLOAT && arch->defaultfp->possibleInputParam(storage[0].addr, result.size);
  return true;
}

// Whether `vn` is, on every path, what the storage at `low` of `size` bytes held as the function
// was entered, passed on through copies, merges and the low end of a wider register.
static bool entry_value(const Varnode *vn, const Address &low, int4 size, set<const Varnode *> &seen) {
  if (!seen.insert(vn).second) return true;
  if (vn->isInput()) {
    if (vn->getSpace() != low.getSpace() || vn->getSize() < size) return false;
    return (low.isBigEndian() ? vn->getOffset() + vn->getSize() - size : vn->getOffset()) == low.getOffset();
  }
  if (!vn->isWritten()) return false;
  const PcodeOp *op = vn->getDef();
  switch (op->code()) {
    case CPUI_COPY:
    case CPUI_INDIRECT:
      return entry_value(op->getIn(0), low, size, seen);
    case CPUI_SUBPIECE:
      return op->getIn(1)->getOffset() == 0 && entry_value(op->getIn(0), low, size, seen);
    case CPUI_MULTIEQUAL:
      for (int4 i = 0; i < op->numInput(); ++i)
        if (!entry_value(op->getIn(i), low, size, seen)) return false;
      return true;
    default:
      return false;
  }
}

// Whether each return of `fd` leaves the register of the trial `index` of `active` as the function
// found it. With no trial the function's code never names the register, and only a call changes it.
static bool leaves_as_found(Funcdata &fd, ParamActive &active, int4 index) {
  if (index == active.getNumTrials()) {
    for (int4 i = 0; i < fd.numCalls(); ++i)
      if (!fd.getCallSpecs(i)->getOp()->isDead()) return false;
    return true;
  }
  const ParamTrial &trial(active.getTrial(index));
  set<const Varnode *> seen;
  for (auto op = fd.beginOp(CPUI_RETURN); op != fd.endOp(CPUI_RETURN); ++op) {
    if ((*op)->isDead() || (*op)->getHaltType() != 0) continue;
    if (trial.getSlot() >= (*op)->numInput() || !entry_value((*op)->getIn(trial.getSlot()), trial.getAddress(), trial.getSize(), seen)) return false;
  }
  return true;
}

// Whether `address` is the stack pointer the function was entered with plus a constant, which goes
// to `offset`.
static bool in_frame(const Funcdata &fd, const Varnode *address, uintb &offset) {
  offset = 0;
  while (address->isWritten()) {
    const PcodeOp *op = address->getDef();
    if (op->code() == CPUI_INT_ADD || op->code() == CPUI_INT_SUB) {
      if (!op->getIn(1)->isConstant()) return false;
      offset += op->code() == CPUI_INT_ADD ? op->getIn(1)->getOffset() : -op->getIn(1)->getOffset();
    } else if (op->code() != CPUI_COPY) {
      return false;
    }
    address = op->getIn(0);
  }
  offset &= calc_mask(address->getSize());
  const AddrSpace *stack = fd.getArch()->getStackSpace();
  if (!address->isInput() || stack == nullptr || stack->numSpacebase() == 0) return false;
  const VarnodeData &pointer = stack->getSpacebase(0);
  return address->getAddr() == Address(pointer.space, pointer.offset);
}

// The value the only store to the stack slot at `offset` puts there, or null. Null too where a call
// or a store is given an address in the frame, through which other code may fill the slot.
static const Varnode *only_stored(const Funcdata &fd, uintb offset) {
  uintb at;
  for (int4 i = 0; i < fd.numCalls(); ++i) {
    const PcodeOp *call = fd.getCallSpecs(i)->getOp();
    for (int4 slot = 1; slot < call->numInput(); ++slot)
      if (in_frame(fd, call->getIn(slot), at)) return nullptr;
  }
  const Varnode *value = nullptr;
  for (auto op = fd.beginOp(CPUI_STORE); op != fd.endOp(CPUI_STORE); ++op) {
    if ((*op)->isDead()) continue;
    if (in_frame(fd, (*op)->getIn(2), at)) return nullptr;
    if (!in_frame(fd, (*op)->getIn(1), at) || at != offset) continue;
    if (value != nullptr) return nullptr;
    value = (*op)->getIn(2);
  }
  return value;
}

// Whether on some path `vn` is what the register at `low` held as the function was entered.
static bool may_be_entry_value(const Funcdata &fd, const Varnode *vn, const Address &low, set<const Varnode *> &seen) {
  if (!seen.insert(vn).second) return false;
  if (vn->isInput()) return vn->getAddr() == low;
  if (!vn->isWritten()) return false;
  const PcodeOp *op = vn->getDef();
  switch (op->code()) {
    case CPUI_INDIRECT:
    case CPUI_COPY:
      return may_be_entry_value(fd, op->getIn(0), low, seen);
    case CPUI_SUBPIECE:
      return op->getIn(1)->getOffset() == 0 && may_be_entry_value(fd, op->getIn(0), low, seen);
    case CPUI_MULTIEQUAL:
      for (int4 i = 0; i < op->numInput(); ++i)
        if (may_be_entry_value(fd, op->getIn(i), low, seen)) return true;
      return false;
    case CPUI_LOAD: {
      // A register the function pushed and popped: the stack is not yet part of the SSA here.
      uintb offset;
      const Varnode *stored = in_frame(fd, op->getIn(1), offset) ? only_stored(fd, offset) : nullptr;
      return stored != nullptr && stored->getSize() == vn->getSize() && may_be_entry_value(fd, stored, low, seen);
    }
    default:
      return false;
  }
}

// Whether a return of `fd` passes, on some path, what the register of `trial` held as the function
// was entered.
static bool may_be_as_entered(const Funcdata &fd, const ParamTrial &trial) {
  set<const Varnode *> seen;
  return any_of(fd.beginOp(CPUI_RETURN), fd.endOp(CPUI_RETURN), [&](const PcodeOp *op) {
    return !op->isDead() && op->getHaltType() == 0 && trial.getSlot() < op->numInput() && may_be_entry_value(fd, op->getIn(trial.getSlot()), trial.getAddress(), seen);
  });
}

// Counts how many of the low bytes of a value its code can set to anything but zero.
struct SetBytes {
  const SectionImage &image;
  // Whether what a call left in the register counts as nothing: a function that passes on a call's
  // result says nothing of the registers above it.
  bool upper;
  set<const Varnode *> seen;

  // 0 for a value met before.
  int4 of(const Varnode *vn) {
    if (!seen.insert(vn).second) return 0;
    if (vn->isConstant()) {
      // An address of the program is a pointer, also where it fits half a register.
      return vn->getOffset() == 0 ? 0 : vn->getOffset() >> 32 == 0 && !image.mapped(vn->getOffset()) ? 4 : 8;
    }
    if (!vn->isWritten()) return vn->getSize();
    const PcodeOp *op = vn->getDef();
    if (upper && op->isIndirectCreation()) return 0;
    switch (op->code()) {
      case CPUI_COPY:
      case CPUI_INT_ZEXT:
        return of(op->getIn(0));
      case CPUI_INT_XOR:  // `xor edx, edx`, which nothing has simplified yet
        return functionalEquality(const_cast<Varnode *>(op->getIn(0)), const_cast<Varnode *>(op->getIn(1))) ? 0 : vn->getSize();
      case CPUI_SUBPIECE: {
        if (op->getIn(1)->getOffset() != 0) return vn->getSize();
        const Varnode *whole = op->getIn(0);
        while (whole->isWritten() && whole->getDef()->code() == CPUI_PIECE && whole->getDef()->getIn(1)->getSize() >= vn->getSize()) whole = whole->getDef()->getIn(1);
        return min(vn->getSize(), of(whole));
      }
      case CPUI_PIECE: {
        int4 high = of(op->getIn(0));
        return high == 0 ? of(op->getIn(1)) : op->getIn(1)->getSize() + high;
      }
      case CPUI_MULTIEQUAL: {
        int4 most = 0;
        for (int4 i = 0; i < op->numInput(); ++i) most = max(most, of(op->getIn(i)));
        return most;
      }
      default:
        return vn->getSize();
    }
  }
};

// How many of the low bytes of what the returns of `fd` pass for `trial` its code can set, as
// `SetBytes` counts them.
static int4 bytes_returned(const Funcdata &fd, const ParamTrial &trial, bool upper) {
  int4 most = 0;
  SetBytes bytes{*static_cast<const SectionImage *>(fd.getArch()->loader), upper, {}};
  for (auto op = fd.beginOp(CPUI_RETURN); op != fd.endOp(CPUI_RETURN); ++op)
    if (!(*op)->isDead() && (*op)->getHaltType() == 0 && trial.getSlot() < (*op)->numInput()) most = max(most, bytes.of((*op)->getIn(trial.getSlot())));
  return most;
}

// The register the default convention returns the second of two words in, on a 64-bit target that
// returns them in registers.
static bool upper_result_register(Architecture *arch, VarnodeData &upper) {
  if (arch->types->getSizeOfPointer() != 8) return false;
  PrototypePieces pieces;
  pieces.model = arch->defaultfp;
  pieces.outtype = arch->types->getTypeArray(2, arch->types->getBase(8, TYPE_INT));
  pieces.firstVarArgSlot = -1;
  vector<ParameterPieces> storage;
  arch->defaultfp->assignParameterStorage(pieces, storage, true);
  if (storage.empty() || storage[0].addr.isInvalid() || storage[0].addr.getSpace()->getType() != IPTR_JOIN) return false;
  const JoinRecord *join = arch->findJoin(storage[0].addr.getOffset());
  if (join->numPieces() != 2) return false;
  upper = join->getPiece(0);
  return true;
}

// Whether the code clears the register `low` is in with the instruction right before the one that
// clears that of `high`, on each path.
static bool cleared_in_turn(const Funcdata &fd, const Varnode *low, const Varnode *high, set<const Varnode *> &seen) {
  if (!seen.insert(low).second) return true;
  if (!low->isWritten() || !high->isWritten()) return false;
  const PcodeOp *first = low->getDef(), *second = high->getDef();
  if (first->code() == CPUI_MULTIEQUAL && second->code() == CPUI_MULTIEQUAL && first->getParent() == second->getParent()) {
    for (int4 i = 0; i < first->numInput(); ++i)
      if (!cleared_in_turn(fd, first->getIn(i), second->getIn(i), seen)) return false;
    return true;
  }
  return second->getAddr() == first->getAddr() + fd.getArch()->translate->instructionLength(first->getAddr());
}

// Whether `fd` calls a function or writes to memory outside its stack frame.
static bool has_effect(const Funcdata &fd) {
  return any_of(fd.beginOpAlive(), fd.endOpAlive(), [&](const PcodeOp *op) {
    OpCode code = op->code();
    uintb at;
    return code == CPUI_CALL || code == CPUI_CALLIND || (code == CPUI_STORE && !in_frame(fd, op->getIn(1), at)) || (op->getOut() != nullptr && op->getOut()->isPersist());
  });
}

// Code built with -fzero-call-used-regs, as Debian's OpenSSH is, clears each register it used that
// holds no result before it returns, and gcc's check of the stack canary clears the one it used. So a
// zero in the upper result register at every return, or what a call left there, is no half of a
// result, unless a caller reads it. The lower register holds none either where it is cleared in turn
// with it: `returnsNoValue` finds from its callers a function that returns zero there. A function
// that does nothing but clear the two returns them, as Rust's `Default` of a struct of two words does.
static void drop_cleared(RdSession *session, Funcdata &fd, ParamActive &active) {
  VarnodeData lower, upper;
  bool whole;
  if (!upper_result_register(session->arch, upper) || !result_register(session->arch, TYPE_INT, lower, whole)) return;
  ParamTrial *low = nullptr, *high = nullptr, *result = nullptr;
  for (int4 i = 0; i < active.getNumTrials(); ++i) {
    ParamTrial &trial(active.getTrial(i));
    if (trial.getAddress() == Address(lower.space, lower.offset)) result = &trial;
    if (!trial.isActive()) continue;
    if (trial.getAddress() == Address(lower.space, lower.offset)) low = &trial;
    if (trial.getAddress() == Address(upper.space, upper.offset)) high = &trial;
  }
  if (high == nullptr || bytes_returned(fd, *high, true) != 0) return;
  if (callers_show(session, session->offset(fd.getAddress()), upper, 1, Shows::READ)) return;
  bool both = low != nullptr && bytes_returned(fd, *low, false) == 0;
  for (auto op = fd.beginOp(CPUI_RETURN); both && op != fd.endOp(CPUI_RETURN); ++op) {
    set<const Varnode *> seen;
    both = (*op)->isDead() || (*op)->getHaltType() != 0 || cleared_in_turn(fd, (*op)->getIn(low->getSlot()), (*op)->getIn(high->getSlot()), seen);
  }
  if (both && !has_effect(fd)) return;
  high->markInactive();
  if (both) low->markInactive();
  // Nor does the float register hold one where the function sets it to zero, as to clear memory, or
  // not at all.
  VarnodeData number;
  if (!result_register(session->arch, TYPE_FLOAT, number, whole)) return;
  for (int4 i = 0; i < active.getNumTrials(); ++i) {
    ParamTrial &trial(active.getTrial(i));
    if (trial.getAddress() != Address(number.space, number.offset)) continue;
    bool cleared = bytes_returned(fd, trial, false) == 0;
    if (cleared && !both && callers_show(session, session->offset(fd.getAddress()), number, 1, Shows::READ)) return;
    if (cleared || bytes_returned(fd, trial, true) == 0 || may_be_as_entered(fd, trial)) trial.markInactive();
    // Code that clears it and not the integer register nearly always returns what that holds, be it
    // a callee's result: 389 of 408 such functions of OpenSSH do. The others only call one that sets
    // it, which gcc does not count as a use.
    if (cleared && result != nullptr && !both && !may_be_as_entered(fd, *result)) result->markActive();
  }
}

// A register that passes no argument holds nothing the function's caller put there for it, so a
// function that comes back with it as it was on one path returns nothing in it on the others.
// x86-64 code pushes `rax` to align the stack and pops it before it returns a double in `xmm0`.
void SectionArchitecture::judgedReturns(Funcdata &fd, ParamActive &active) {
  if (judged_returns) judged_returns(fd, active);
  if (returns_as_entered) return;
  for (int4 i = 0; i < active.getNumTrials(); ++i) {
    ParamTrial &trial(active.getTrial(i));
    if (!trial.isActive() || trial.getAddress().isBigEndian() || defaultfp->possibleInputParam(trial.getAddress(), trial.getSize())) continue;
    if (may_be_as_entered(fd, trial)) trial.markInactive();
  }
}

// What a function's returns pass, each a bit of what `passed_on` finds.
static const int4 AS_ENTERED = 1;     // what the register held as the function was entered
static const int4 PRINTED = 2;        // what a function that prints by a format returned
static const int4 DECLARED_INT = 4;   // the `int` another function of a declared prototype returned
static const int4 OTHER_RESULT = 8;   // what any other call returned
static const int4 CONSTANT = 16;
static const int4 CALCULATED = 32;

// The functions that print by a format and return how many characters that made. Not those that
// write to memory, whose count says how much of it they used, nor any that says whether it worked.
static const set<string> PRINTERS = {
    "printf", "fprintf", "dprintf", "wprintf", "fwprintf", "__printf_chk", "__fprintf_chk", "__dprintf_chk", "__wprintf_chk", "__fwprintf_chk",
    "printf_s", "fprintf_s", "wprintf_s", "fwprintf_s", "_cprintf", "_cwprintf", "cprintf",
    "printk", "_printk", "printk_deferred", "_printk_deferred", "dev_printk_emit", "__trace_bprintk", "__trace_printk", "trace_array_printk"};

// What the result of the call `op` is: PRINTED, DECLARED_INT or OTHER_RESULT.
static int4 call_result(const RdSession *session, const Funcdata &fd, const PcodeOp *op) {
  const FuncCallSpecs *fc = fd.getCallSpecs(op);
  if (fc == nullptr || !fc->isInputLocked() || !fc->isOutputLocked() || fc->getEntryAddress().isInvalid() || session->kept.count(session->offset(fc->getEntryAddress())) != 0) return OTHER_RESULT;
  if (fc->getOutputType()->getMetatype() != TYPE_INT || fc->getOutputType()->getSize() != 4) return OTHER_RESULT;
  return PRINTERS.count(fc->getName()) != 0 ? PRINTED : DECLARED_INT;
}

// All that `vn`, which a return passes in the register at `low`, may be.
static int4 passed_on(const RdSession *session, const Funcdata &fd, const Varnode *vn, const Address &low, set<const Varnode *> &seen) {
  if (!seen.insert(vn).second) return 0;
  if (vn->isInput()) return vn->getAddr() == low ? AS_ENTERED : CALCULATED;
  if (vn->isConstant()) return CONSTANT;
  if (!vn->isWritten()) return CALCULATED;
  const PcodeOp *op = vn->getDef();
  switch (op->code()) {
    case CPUI_CALL:
    case CPUI_CALLIND:
      return call_result(session, fd, op);
    case CPUI_COPY:
    case CPUI_CAST:
    case CPUI_INDIRECT:
    case CPUI_INT_ZEXT:
    case CPUI_INT_SEXT:
      return passed_on(session, fd, op->getIn(0), low, seen);
    case CPUI_PIECE:
      return passed_on(session, fd, op->getIn(1), low, seen);
    case CPUI_SUBPIECE:
      return op->getIn(1)->getOffset() == 0 ? passed_on(session, fd, op->getIn(0), low, seen) : CALCULATED;
    case CPUI_MULTIEQUAL: {
      int4 found = 0;
      for (int4 i = 0; i < op->numInput(); ++i) found |= passed_on(session, fd, op->getIn(i), low, seen);
      return found;
    }
    case CPUI_LOAD: {
      set<const Varnode *> looked;
      return may_be_entry_value(fd, vn, low, looked) ? AS_ENTERED : CALCULATED;
    }
    default:
      return CALCULATED;
  }
}

// All that the returns of `fd` may pass in the register at `low`.
static int4 returned(const RdSession *session, const Funcdata &fd, const Address &low) {
  int4 found = 0;
  set<const Varnode *> seen;
  for (auto op = fd.beginOp(CPUI_RETURN); op != fd.endOp(CPUI_RETURN); ++op)
    if (!(*op)->isDead() && (*op)->getHaltType() == 0 && (*op)->numInput() > 1) found |= passed_on(session, fd, (*op)->getIn(1), low, seen);
  return found;
}

// A function that ends by jumping to another leaves that one's result in the register, whether it
// returns it or nothing: see rd_returns_like. It returns nothing where its callers ignore what it
// could return, and that is
// - on some path the register as it was. C lets a function return nothing on a path whose result its
//   caller leaves alone, but hardly any does,
// - or no more than the count a function like `printf` gives, which hardly any function returns,
// - or no more than the `int` of functions with a declared prototype, or whatever it last calculated.
//   An `int` of the C library or the kernel mostly says whether a call worked, which is often left
//   unread.
// Where the register also passes the first argument, a function of the first kind may be one that
// returns that argument, so there recore must see every call to it.
static void drop_leftover(RdSession *session, Funcdata &fd) {
  uint64_t function = session->offset(fd.getAddress());
  FuncProto &proto = fd.getFuncProto();
  VarnodeData result;
  bool whole;
  if (!session->settled || !proto.isOutputLocked() || proto.getOutputType()->getMetatype() == TYPE_VOID) return;
  if (!result_register(session->arch, TYPE_INT, result, whole) || proto.getOutput()->getAddress() != Address(result.space, result.offset)) return;
  int4 found = returned(session, fd, proto.getOutput()->getAddress());
  bool entered = (found & AS_ENTERED) != 0;
  bool hardly = (entered && !whole) || ((found & PRINTED) != 0 && (found & ~(PRINTED | AS_ENTERED)) == 0);
  bool pointer = proto.getOutputType()->getMetatype() == TYPE_PTR;
  bool unread = entered ? !pointer : (found & (PRINTED | DECLARED_INT)) != 0 && (found & (OTHER_RESULT | CONSTANT)) == 0;
  if ((!hardly && !unread) || !callers_show(session, function, result, 1, hardly ? Shows::UNREAD_WHERE_SEEN : Shows::UNREAD)) return;
  for (auto op = fd.beginOp(CPUI_RETURN); op != fd.endOp(CPUI_RETURN); ++op)
    while (!(*op)->isDead() && (*op)->numInput() > 1) fd.opRemoveInput(*op, (*op)->numInput() - 1);
  lock_output(proto, {Address(), session->arch->types->getTypeVoid(), 0});
}

// Has each return of `fd` pass the low `bytes` of what it held for `trial`, which are at `low`, as
// the engine's own guard does for storage wider than any output.
static void narrow_result(Funcdata &fd, ParamTrial &trial, const Address &low, int4 bytes) {
  for (auto op = fd.beginOp(CPUI_RETURN); op != fd.endOp(CPUI_RETURN); ++op) {
    if ((*op)->isDead() || (*op)->getHaltType() != 0 || trial.getSlot() >= (*op)->numInput()) continue;
    PcodeOp *piece = fd.newOp(2, (*op)->getAddr());
    fd.opSetOpcode(piece, CPUI_SUBPIECE);
    fd.opSetInput(piece, (*op)->getIn(trial.getSlot()), 0);
    fd.opSetInput(piece, fd.newConstant(4, 0), 1);
    fd.opInsertBefore(piece, *op);
    Varnode *out = fd.newVarnodeOut(bytes, low, piece);
    out->setWriteMask();  // not a write for the SSA to account for
    fd.opSetInput(*op, out, trial.getSlot());
  }
  trial.setAddress(low, bytes);
}

// A write to the lower half of a 64-bit register clears the upper one. So a function that sets no
// more than the lower half of its result returns an integer that wide, as `return 1;` of an `int` does.
static void narrow_integer(Funcdata &fd, ParamActive &active) {
  VarnodeData result;
  bool whole;
  if (fd.getArch()->types->getSizeOfPointer() != 8 || !result_register(fd.getArch(), TYPE_INT, result, whole)) return;
  ParamTrial *used = nullptr;
  for (int4 i = 0; i < active.getNumTrials(); ++i) {
    if (!active.getTrial(i).isUsed()) continue;
    if (used != nullptr) return;
    used = &active.getTrial(i);
  }
  if (used == nullptr || used->getAddress() != Address(result.space, result.offset) || used->getAddress().isBigEndian() || used->getSize() != 8) return;
  if (bytes_returned(fd, *used, false) <= 4) narrow_result(fd, *used, used->getAddress(), 4);
}

// A value returned in a float register is a float, also where nothing in the function calculates
// with it, as where it is loaded or a constant. A double or a float in a wider register leaves zeros
// above it, as every write to `d0` or `s0` does on arm64, and the function returns what is below them.
static void type_float(Funcdata &fd, ParamActive &active) {
  // The pieces of the register, from its low end, each with how many bytes the code can set.
  vector<pair<ParamTrial *, int4>> pieces;
  int4 size = 0;
  for (int4 i = 0; i < active.getNumTrials(); ++i) {
    ParamTrial &trial(active.getTrial(i));
    if (!trial.isUsed()) continue;
    if (trial.getEntry() == nullptr || trial.getEntry()->getType() != TYPECLASS_FLOAT || trial.getAddress().isBigEndian()) return;
    pieces.push_back({&trial, bytes_returned(fd, trial, !pieces.empty())});
    size += trial.getSize();
  }
  if (pieces.empty()) return;
  // Nothing but zeros is taken for a double, the more common of the two.
  bool zero = all_of(pieces.begin(), pieces.end(), [](const pair<ParamTrial *, int4> &piece) { return piece.second == 0; });
  int4 least = zero ? 8 : 4;
  while (pieces.size() > 1 && pieces.back().second == 0 && size - pieces.back().first->getSize() >= least) {
    size -= pieces.back().first->getSize();
    pieces.back().first->markNoUse();
    pieces.pop_back();
  }
  ParamTrial &first(*pieces[0].first);
  if (pieces.size() == 1) {
    int4 bytes = max(least, pieces[0].second <= 4 ? 4 : pieces[0].second <= 8 ? 8 : size);
    if (bytes < size) narrow_result(fd, first, first.getAddress(), bytes);
    size = min(size, bytes);
  }
  if (size != 4 && size != 8) return;
  ParameterPieces piece;
  piece.addr = first.getAddress();
  piece.type = fd.getArch()->types->getBase(size, TYPE_FLOAT);
  piece.flags = 0;
  fd.getFuncProto().setOutput(piece);
}

void SectionArchitecture::foundReturn(Funcdata &fd, ParamActive &active) {
  narrow_integer(fd, active);
  type_float(fd, active);
  int4 used = 0;
  for (int4 i = 0; i < active.getNumTrials(); ++i) {
    if (!active.getTrial(i).isUsed()) continue;
    result_at = active.getTrial(i).getAddress();
    ++used;
  }
  if (used != 1) result_at = Address();
}

// If a caller of `fd` reads the register that a result of `kind`, an integer or a double, comes back
// in after a call to it, or the debug information says that there is a value, makes that register the
// output: as wide as the widest read, or the whole register where it also passes an argument, and no
// wider than the part of it the function's code holds. It marks the register's trial in `active` and
// says it did. Where no return could pass the value, it sets the output of the prototype instead.
static bool returns_in_register(RdSession *session, Funcdata &fd, ParamActive &active, type_metatype kind) {
  Architecture *arch = session->arch;
  VarnodeData result;
  bool whole;
  if (!result_register(arch, kind, result, whole)) return false;
  bool big = result.space->isBigEndian();
  // The trial that holds the low end of the register, if the function's code touches it.
  int4 index = 0;
  for (; index < active.getNumTrials(); ++index) {
    const ParamTrial &trial(active.getTrial(index));
    const Address &at = trial.getAddress();
    if (at.getSpace() == result.space && (big ? at.getOffset() + trial.getSize() == result.offset + result.size : at.getOffset() == result.offset)) break;
  }
  bool returns = any_of(fd.beginOp(CPUI_RETURN), fd.endOp(CPUI_RETURN), [](PcodeOp *op) { return !op->isDead() && op->getHaltType() == 0; });
  // Most functions never name a float register, and reading the callers of each would cost more
  // than the few that pass on a callee's float are worth.
  if (kind == TYPE_FLOAT && (!returns || index == active.getNumTrials())) return false;
  // A function that leaves the register as it found it returns nothing there, whatever a caller
  // does with it after the call: a compiler that sees the callee knows that, and keeps using its
  // own value. Where the register also passes an argument, this takes a function that returns
  // that argument unchanged, as memcpy does, for one that returns nothing.
  uint64_t entry = session->offset(fd.getAddress());
  bool declared = session->returns_value.count(entry) != 0;
  if (returns && !declared && leaves_as_found(fd, active, index)) return false;
  int4 enough = whole ? 1 : (int4)result.size;
  bool read = callers_show(session, entry, result, enough, Shows::READ);
  if (!read && !declared) return false;
  int4 bytes = read ? bytes_callers_read(session, entry, result, enough) : result.size;
  if (whole || (kind == TYPE_FLOAT && bytes != 4)) bytes = result.size;
  Address low(result.space, big ? result.offset + result.size - bytes : result.offset);
  session->result_from_callers = true;
  if (!returns) {
    // No return to pass the value, as where the flow ran into bytes that do not decode. The
    // prototype says what the callers show, until the decompilation ends: see rd_decompile.
    ParameterPieces piece;
    piece.addr = low;
    // Of no type but its size, which locks the size and lets the decompilation find the type.
    piece.type = arch->types->getBase(bytes, TYPE_UNKNOWN);
    piece.flags = 0;
    bool model_locked = fd.getFuncProto().isModelLocked();
    fd.getFuncProto().setOutput(piece);
    fd.getFuncProto().setOutputLock(true);
    // Locking the output locks the calling convention with it, which is still to be recovered.
    fd.getFuncProto().setModelLock(model_locked);
    return false;
  }
  if (index == active.getNumTrials()) {
    // Code that never names the register, as `call [rdi]; ret` does, has no trial of it. Each
    // return reads it from here on, as it would a locked output, and the next pass of the SSA
    // finds what writes it: the call before the return, whose output that makes.
    active.registerTrial(low, bytes);
    int4 slot = active.getTrial(index).getSlot();
    for (auto op = fd.beginOp(CPUI_RETURN); op != fd.endOp(CPUI_RETURN); ++op)
      if (!(*op)->isDead() && (*op)->getHaltType() == 0 && (*op)->numInput() == slot) fd.opInsertInput(*op, fd.newVarnode(bytes, low), slot);
  }
  ParamTrial &trial(active.getTrial(index));
  if (trial.getSize() > bytes) narrow_result(fd, trial, low, bytes);
  trial.markActive();
  return true;
}

// Called where the engine found no value returned in the code of `fd`: looks for one its callers
// read or the debug information declares, as `returns_in_register` does.
static bool returns_what_callers_read(RdSession *session, Funcdata &fd, ParamActive &active) {
  return returns_in_register(session, fd, active, TYPE_INT) || returns_in_register(session, fd, active, TYPE_FLOAT);
}

// Gives the calls to the function at `function` from other functions that come back, `count` of
// them at `calls`, for its next decompilation: if its own code shows no value returned and the
// code after one of them reads the result register, it returns what that reads.
// `others` says what calls it there may be that are not among these.
void rd_callers(RdSession *session, uint64_t function, const uint64_t *calls, size_t count, int others) {
  session->callers = {function, vector<uint64_t>(calls, calls + count)};
  session->other_callers = others;
}

// Whether the callers that rd_callers gave for the function at `function` have it decompile otherwise
// than it did when it was learned, without them.
int rd_callers_decide(RdSession *session, RdLearned learned) {
  bool decide = false;
  guarded(nullptr, 0, [&] {
    for (const Question &question : session->asked[learned])
      decide = decide || callers_show(session, learned.function, question.result, question.enough, question.shows);
  });
  return decide;
}

// Points `functions` to the entries of the functions that the last decompilation looked up, some of them
// more than once, and returns how many. They stay until the next one.
size_t rd_looked_up(const RdSession *session, const uint64_t **functions) {
  const vector<uint64_t> &found = static_cast<const LazyScope *>(session->arch->symboltab->getGlobalScope())->found();
  *functions = found.data();
  return found.size();
}

// Has the decompilations from here on see the `count` things learned of functions at `learned`, and
// nothing of any other. What rd_returns_like said ends with it.
void rd_see(RdSession *session, const RdLearned *learned, size_t count) {
  session->seen.assign(learned, learned + count);
  session->returns_like.second.type = nullptr;
}

// With `keep` set, what rd_decompile learns of a function holds the parameters it recovered, so that
// decompilations of its callers that see it pass at least those.
void rd_keep_prototypes(RdSession *session, int keep) { session->keep_prototypes = keep != 0; }

// Says that the convention puts a large structure on the stack whatever registers are free, as
// x86-64 System V does: stack slots a function reads beyond its parameters become parameters.
void rd_stack_aggregates(RdSession *session, int on) { session->stack_aggregates = on != 0; }

// Whether compilers push an argument register only to keep the stack aligned, as GCC does on
// 32-bit ARM: see `pushed_for_alignment`.
void rd_pushes_scratch_register(RdSession *session, int on) { session->pushes_scratch_register = on != 0; }

// Says that the convention passes the arguments after a variadic function's fixed parameters on
// the stack, as Apple's arm64 one does. The engine still looks for them in registers, which hold
// whatever was last put there, so the integers a format asks for stay a word wide: read as an
// `int` at one call, a stale register is split from its other uses.
void rd_variadic_on_stack(RdSession *session, int on) { session->variadic_on_stack = on != 0; }

// Says that Go's compiler built the program. Its strings are a pointer and a length, with no zero at
// their end: see `counted_string`. `conventions` is the file of its calling conventions, which only
// such a session pays to read, or null for a processor that has none.
int rd_set_go(RdSession *session, const char *conventions, char *err, size_t errlen) {
  lock_guard<mutex> guard(xml_lock);
  return guarded(err, errlen, [&] {
    session->arch->counts_strings = true;
    if (conventions == nullptr) return;
    session->arch->add_prototypes(session->store.openDocument(conventions)->getRoot());
    // Every function of the program has it.
    session->arch->getModel("golang")->setPrintInDecl(false);
  });
}

// Puts a note on an instruction of `function`. The C of the function prints it as a comment
// where that instruction's code is, if the instruction has any left after simplification.
int rd_add_comment(RdSession *session, uint64_t function, uint64_t addr, const char *text, char *err,
                   size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    arch->commentdb->addComment(Comment::user2, session->address(function), session->address(addr), text);
    arch->print->setInstructionComment(arch->print->getInstructionComment() | Comment::user2);
  });
}

// Drops the comments rd_add_comment entered for `function`.
void rd_forget_comments(RdSession *session, uint64_t function) {
  session->arch->commentdb->clearType(session->address(function), Comment::user2);
}

// Says that the function at `addr` takes a format and a variable number of arguments for it:
// a call that passes it a printf format then gets the arguments the format asks for.
void rd_takes_variable_arguments(RdSession *session, uint64_t addr) { session->saves_arguments.insert(addr); }

void rd_saves_argument_registers(RdSession *session, uint64_t addr) { session->variadic.insert(addr); }

// Settles what the call at `call` in `function` passes, from the printf or scanf format at
// `format` that it passes as argument `position`, counted from zero: the parameters before the
// format, the format, and an argument for each conversion in it. Done before the function is
// decompiled, this costs nothing, where finding out afterwards costs decompiling it again.
// Nothing happens unless `callee`, a function's entry or with `import` an import's slot, takes a
// variable number of arguments, and unless the text is a format.
int rd_format_call(RdSession *session, uint64_t function, uint64_t call, uint64_t callee, int import,
                   size_t position, uint64_t format, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    int4 word = arch->getDefaultCodeSpace()->getAddrSize();
    Funcdata *target = nullptr;
    if (import != 0) {
      auto slot = session->slots.find(callee);
      if (slot == session->slots.end()) return;
      target = arch->symboltab->getGlobalScope()->queryFunction(session->address(slot->second));
      // An import is known to take a variable number of arguments only by its declaration,
      // which also says where its format stands.
      if (target == nullptr || !target->getFuncProto().isInputLocked() || !target->getFuncProto().isDotdotdot() ||
          (size_t)target->getFuncProto().numParams() != position + 1)
        return;
    } else {
      if (session->saves_arguments.count(callee) == 0) return;
      target = session->function(callee);
    }
    uint1 bytes[256];
    session->image->loadFill(bytes, sizeof(bytes), session->address(format));
    const uint1 *end = (const uint1 *)memchr(bytes, 0, sizeof(bytes));
    if (end == nullptr) return;
    string text((const char *)bytes, end - bytes);
    vector<Datatype *> arguments = format_arguments(text, target->getName().find("scanf") != string::npos, session->variadic_on_stack, arch->types, word);
    // recore: text without a `%` asks for nothing more, as firmware's linked `printf` is
    // called with it. Other text that asks for nothing is no format the parser read.
    if ((arguments.empty() && text.find('%') != string::npos) || arguments.size() > 12) return;

    const FuncProto &declared = target->getFuncProto();
    PrototypePieces pieces;
    pieces.model = arch->getModel(declared.getModelName());
    pieces.name = target->getName();
    pieces.outtype = declared.isOutputLocked() ? declared.getOutputType() : arch->types->getBase(word, TYPE_UNKNOWN);
    pieces.firstVarArgSlot = -1;
    for (size_t i = 0; i <= position; ++i)
      pieces.intypes.push_back(import != 0 ? declared.getParam(i)->getType() : arch->types->getBase(word, TYPE_UNKNOWN));
    pieces.intypes.insert(pieces.intypes.end(), arguments.begin(), arguments.end());
    pieces.innames.assign(pieces.intypes.size(), "");
    FuncProto *proto = new FuncProto();
    proto->setInternal(pieces.model, arch->types->getTypeVoid());
    proto->setPieces(pieces);
    proto->setOutputLock(declared.isOutputLocked());
    // What stands in for the function's prototype at this call says, as that does, whether
    // the call comes back.
    proto->setNoReturn(declared.isNoReturn());
    session->function(function)->getOverride().insertProtoOverride(session->address(call), proto);
    session->format_calls.insert({function, call});
  });
}

// Whether a kept prototype says everything a call passes, or only the least: a call then also
// passes whatever else the call site shows.
void rd_keep_prototypes_exact(RdSession *session, int exact) { session->kept_are_lower_bounds = exact == 0; }

// Selects the engine's root action: "decompile" (everything), "normalize" (stops before type
// recovery and structuring; what Ghidra's switch analysis uses) or "paramid" (what Ghidra's
// parameter-ID analysis uses). Only "decompile" structures control flow, so only it prints C.
int rd_set_style(RdSession *session, const char *name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    session->arch->allacts.setCurrent(name);
    session->print_c = strcmp(name, "decompile") == 0;
  });
}

// With `on`, each rd_decompile also fills RdDecompiled::flow.
void rd_set_flow(RdSession *session, int on) { session->want_flow = on != 0; }

// With `on`, each rd_decompile also fills RdDecompiled::members.
void rd_set_members(RdSession *session, int on) { session->want_members = on != 0; }

// Whether rd_decompile prints, before each line of C, the address of the instruction the line
// came from, where it came from one.
void rd_set_addresses(RdSession *session, int on) { session->want_addresses = on != 0; }

void rd_name_arguments(RdSession *session, int on) { session->name_arguments = on != 0; }

// Names the variable of `function` at `place`, as RdDecompiled::locals gives places. The name
// shows in every later decompilation of the function in which the variable is still there.
void rd_name_local(RdSession *session, uint64_t function, const char *place, const char *name) {
  session->local_names[function].push_back({place, name});
}

// Drops the names rd_name_local recorded for `function`.
void rd_forget_local_names(RdSession *session, uint64_t function) { session->local_names.erase(function); }

// Gives the function at `addr` the name `name` in place of the one it has, which `*old` then
// holds until the next call on the session. What the session knows of the function stays,
// its prototype included.
int rd_rename_function(RdSession *session, uint64_t addr, const char *name, const char **old, char *err,
                       size_t errlen) {
  return guarded(err, errlen, [&] {
    Funcdata *fd = session->function(addr);
    session->text = fd->getName();
    fd->getSymbol()->getScope()->renameSymbol(fd->getSymbol(), name);
    fd->setName(name);
    *old = session->text.c_str();
  });
}

// Disassembles `[start, end)` into `*out`, one line per instruction: its address and length in
// hex and its text, tab-separated. Bytes that do not decode give a line with the text `(bad)`.
// With `pcode`, each instruction is followed by its raw p-code, one operation per line, each
// starting with a tab: as Ghidra's listing shows it for 1, and for a program to read for 2, as
// ListingPcode writes it. The text stays valid until the next call on the session.
int rd_listing(RdSession *session, uint64_t start, uint64_t end, int pcode, const char **out,
               char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    const Translate *translate = session->arch->translate;
    ostringstream text;
    uint64_t step = max(1, translate->getAlignment());
    for (uint64_t addr = start; addr < end;) {
      ListingAssembly line;
      ostringstream ops;
      int4 length = 0;
      try {
        length = translate->printAssembly(line, session->address(addr));
        if (pcode) {
          ListingPcode emit(translate, ops, pcode == 2);
          translate->oneInstruction(emit, session->address(addr));
        }
      } catch (const UnimplError &) {
        // Decoded, but the processor spec gives it no semantics. A program reading the raw
        // p-code is told so, where it would take the empty listing for an instruction that does nothing.
        if (pcode == 2) ops << "\tUNIMPLEMENTED\n";
      } catch (const LowlevelError &) {
        length = 0;
      }
      if (length <= 0) {
        text << hex << addr << "\t" << step << "\t(bad)\n";
        addr += step;
        continue;
      }
      text << hex << addr << "\t" << length << "\t" << line.text << "\n" << ops.str();
      addr += length;
    }
    session->text = text.str();
    *out = session->text.c_str();
  });
}

// The place of the register `name`: the name of its space, its offset there and its size in
// bytes. The name stays valid as long as the session.
int rd_register(RdSession *session, const char *name, const char **space, uint64_t *offset, int32_t *size,
                char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    const VarnodeData &reg = session->arch->translate->getRegister(name);
    *space = reg.space->getName().c_str();
    *offset = reg.offset;
    *size = reg.size;
  });
}

// Declares a global variable `name` at `addr`. `type` is a C type the session knows, such as
// `int4`, `char *` or a declared struct; empty for a label on data of unknown type.
int rd_add_global(RdSession *session, uint64_t addr, const char *name, const char *type, char *err,
                  size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    Scope *global = arch->symboltab->getGlobalScope();
    Address where = session->address(addr);
    Datatype *datatype = arch->types->getBase(1, TYPE_UNKNOWN);
    if (type[0] != 0) {
      lock_guard<mutex> guard(parse_lock);
      istringstream text(type);
      string unused;
      datatype = parse_type(text, unused, arch);
    }
    // A string or vtable declared here before gives way to what the caller says it is.
    SymbolEntry *old = global->findAddr(where, Address());
    if (old != nullptr) global->removeSymbol(old->getSymbol());
    global->addSymbol(name, datatype, where, Address());
  });
}

// The value of an attribute of an XML element, or the empty string if it has none.
static string attribute(const Element *element, const char *name) {
  for (int4 i = 0; i < element->getNumAttributes(); ++i)
    if (element->getAttributeName(i) == name) return element->getAttributeValue(i);
  return "";
}

// The data type an element describes in the engine's own format: `<type>`, `<typeref>`, `<def>`
// or `<void>`.
static Datatype *decode_type(Architecture *arch, const Element *element) {
  XmlDecode decoder(arch, element);
  return arch->types->decodeType(decoder);
}

// Reads a prototype from the `<p>` children of `element`, each holding one type: the first is
// what the function returns, the others are its parameters, by `name`. A `dotdotdot`
// attribute makes it variadic and `model` names its calling convention.
static void decode_prototype(Architecture *arch, const Element *element, PrototypePieces &pieces) {
  string model = attribute(element, "model");
  pieces.model = model.empty() ? arch->defaultfp : arch->getModel(model);
  if (pieces.model == nullptr) throw LowlevelError("no calling convention " + model);
  const List &children = element->getChildren();
  if (children.empty()) throw LowlevelError("prototype without a return type");
  for (size_t i = 0; i < children.size(); ++i) {
    Datatype *type = decode_type(arch, children[i]->getChildren().at(0));
    if (i == 0) {
      pieces.outtype = type;
    } else {
      pieces.intypes.push_back(type);
      pieces.innames.push_back(attribute(children[i], "name"));
    }
  }
  pieces.firstVarArgSlot = attribute(element, "dotdotdot").empty() ? -1 : (int4)pieces.intypes.size();
}

// Adds data types, function prototypes and typed globals from the children of the XML element
// `xml`, in order:
//   <type>, <def>          a data type in the engine's own format, with exact field offsets
//   <functype name id>     a named function type, for pointers to it; children as below
//   <function addr returns> the prototype of the function at `addr` (hex), from <p> children;
//                          with `returns` "unknown", what it returns is left to find, and is
//                          something; the type of a <p> with `open` may be smaller than given,
//                          and is one type for all with the same number there
//   <global addr name>     a global variable; its one child is its type
//   <gostrings addr end>   where the text of Go's strings is
// A child the engine rejects costs only itself: the answer lists those, one line each.
static string add_types(RdSession *session, const char *xml) {
  SectionArchitecture *arch = session->arch;
  Scope *global = arch->symboltab->getGlobalScope();
  unique_ptr<Document> document;
  {
    lock_guard<mutex> guard(xml_lock);
    istringstream text(xml);
    document.reset(xml_tree(text));
  }
  ostringstream rejected;
  for (const Element *element : document->getRoot()->getChildren()) {
    const string &tag = element->getName();
    string name = attribute(element, "name");
    auto reject = [&](const string &why) { rejected << tag << " " << name << attribute(element, "addr") << ": " << why << "\n"; };
    try {
      if (tag == "functype") {
        PrototypePieces pieces;
        decode_prototype(arch, element, pieces);
        arch->types->getTypedef(arch->types->getTypeCode(pieces), name, stoull(attribute(element, "id")), 0);
      } else if (tag == "function" && element->getChildren().empty()) {
        ProtoModel *model = arch->getModel(attribute(element, "model"));
        if (model == nullptr) throw LowlevelError("no calling convention " + attribute(element, "model"));
        Funcdata *fd = session->function(stoull(attribute(element, "addr"), nullptr, 16));
        FuncProto &prototype = fd->getFuncProto();
        prototype.setModel(model);
        prototype.setModelLock(true);
        // How much of the stack is the function's depends on the convention.
        arch->clearAnalysis(fd);
      } else if (tag == "function") {
        PrototypePieces pieces;
        decode_prototype(arch, element, pieces);
        // A parameter the convention has no place for would be stored at no address at all. A result
        // of Go's that finds none is on the stack, where no prototype can say it is.
        vector<ParameterPieces> storage;
        pieces.model->assignParameterStorage(pieces, storage, pieces.model != arch->getModel("golang"));
        for (size_t i = 1; i < storage.size(); ++i)
          if (storage[i].addr.isInvalid()) throw LowlevelError("the calling convention has no place for a parameter");
        Funcdata *fd = session->function(stoull(attribute(element, "addr"), nullptr, 16));
        pieces.name = fd->getName();
        fd->getFuncProto().setPieces(pieces);
        const List &children = element->getChildren();
        // A result returned in memory puts a parameter of its own before these.
        int4 hidden = fd->getFuncProto().numParams() - (int4)pieces.intypes.size();
        for (size_t i = 1; i < children.size(); ++i) {
          string open = attribute(children[i], "open");
          if (!open.empty()) session->open_parameters[session->offset(fd->getAddress())][hidden + (int4)i - 1] = stoull(open);
        }
        if (attribute(element, "returns") == "unknown") {
          fd->getFuncProto().setOutputLock(false);
          session->returns_value.insert(session->offset(fd->getAddress()));
        }
      } else if (tag == "gostrings") {
        arch->go_strings = {stoull(attribute(element, "addr"), nullptr, 16), stoull(attribute(element, "end"), nullptr, 16)};
      } else if (tag == "global") {
        Address where = session->address(stoull(attribute(element, "addr"), nullptr, 16));
        Datatype *type = decode_type(arch, element->getChildren().at(0));
        SymbolEntry *old = global->findAddr(where, Address());
        if (old != nullptr) global->removeSymbol(old->getSymbol());
        SymbolEntry *entry = global->addSymbol(name, type, where, Address());
        // The type debug information gives holds; the engine would otherwise take one from the
        // code's uses.
        global->setAttribute(entry->getSymbol(), Varnode::typelock);
      } else {
        XmlDecode decoder(arch, element);
        arch->types->decodeType(decoder);
      }
    } catch (const LowlevelError &e) {
      reject(e.explain);
    } catch (const DecoderError &e) {
      reject(e.explain);
    } catch (const std::exception &e) {
      reject(e.what());
    }
  }
  return rejected.str();
}

static Datatype *pointer_to(Architecture *arch, const char *type_name) {
  Datatype *type = arch->types->findByName(type_name);
  if (type == nullptr) throw LowlevelError(string("no type ") + type_name);
  AddrSpace *data = arch->getDefaultDataSpace();
  return arch->types->getTypePointer(data->getAddrSize(), type, data->getWordSize());
}

int rd_add_types(RdSession *session, const char *xml, const char **out, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    session->text = add_types(session, xml);
    *out = session->text.c_str();
  });
}

// Says that the function at `function` is one TRACE_EVENT writes, whose record is the struct
// `type_name`: see `type_kernel_values`.
int rd_set_record(RdSession *session, uint64_t function, const char *type_name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] { session->records[function] = pointer_to(session->arch, type_name); });
}

// Says that the program is an arm64 kernel, whose `sp_el0` points to the struct `type_name`.
int rd_set_current(RdSession *session, const char *type_name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] { session->current = pointer_to(session->arch, type_name); });
}

// Describes the data type `name` in `*out`: its kind, size and alignment on the first line, then
// one line per field of a struct or union (offset, type, name) or per value of an enum.
int rd_type_layout(RdSession *session, const char *name, const char **out, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Architecture *arch = session->arch;
    Datatype *type = arch->types->findByName(name);
    if (type == nullptr) {
      lock_guard<mutex> guard(parse_lock);
      istringstream text(name);
      string unused;
      type = parse_type(text, unused, arch);
    }
    ostringstream s;
    auto header = [&](const char *kind) {
      s << kind << " " << type_name(type) << ", " << dec << type->getSize() << " bytes, alignment " << type->getAlignment() << "\n";
    };
    // The members of an unnamed struct or union follow it, one step further in, each at its offset
    // in the whole: the C names them as members of the whole.
    UnnamedWalk left;
    bool stopped = false;
    std::function<void(const TypeField &, int4, int4)> field = [&](const TypeField &f, int4 base, int4 depth) {
      s << string(2 * depth, ' ') << "+0x" << hex << base + f.offset << " " << declared(f.type, f.name) << dec << " (" << f.type->getSize() << " bytes)\n";
      if (!is_unnamed(f)) return;
      for (const TypeField *inner : members_of(f.type)) {
        stopped |= depth > left.depth || --left.members < 0;
        if (depth > left.depth || left.members < 0) return;
        field(*inner, base + f.offset, depth + 1);
      }
    };
    if (type->getTypedef() != nullptr) {
      header("typedef");
      s << "  of " << type_name(type->getTypedef()) << "\n";
    } else if (type->getMetatype() == TYPE_STRUCT) {
      header("struct");
      for (const TypeField *member : members_of(type)) field(*member, 0, 1);
    } else if (type->getMetatype() == TYPE_UNION) {
      header("union");
      for (const TypeField *member : members_of(type)) field(*member, 0, 1);
    } else if (type->isEnumType()) {
      header("enum");
      const TypeEnum *en = static_cast<const TypeEnum *>(type);
      for (auto it = en->beginEnum(); it != en->endEnum(); ++it) s << "  " << it->second << " = 0x" << hex << it->first << dec << "\n";
    } else if (type->getMetatype() == TYPE_PTR) {
      header("pointer");
      s << "  to " << type_name(static_cast<const TypePointer *>(type)->getPtrTo()) << "\n";
    } else if (type->getMetatype() == TYPE_ARRAY) {
      header("array");
      const TypeArray *array = static_cast<const TypeArray *>(type);
      s << "  of " << array->numElements() << " " << type_name(array->getBase()) << "\n";
    } else {
      header("type");
    }
    if (stopped) s << "  ... the members of unnamed structs and unions go on\n";
    session->text = s.str();
    *out = session->text.c_str();
  });
}

// The objects a function's parameters point to, as the engine will type them. Each object is a
// class of pointer-sized values, every one at a known offset from the others: the values the
// engine spreads one pointer type across once a parameter has it. The edges are the engine's
// own (TypeOp::propagateType): copies, merges and INDIRECTs in both directions, and an ADD of a
// constant or of an index times a constant from input to output. A value that comes back to
// its class at another offset, as a pointer stepped through a loop does, gives the class a
// stride. Values loaded from or stored to one field of a class are one class too, since the
// engine gives them all the field's type.
class Objects {
  unordered_map<const Varnode *, int> index;
  vector<int> parent;
  vector<int64_t> delta;  // a node's value is its parent's plus this

 public:
  vector<const Varnode *> nodes;
  map<int, set<uint64_t>> strides;  // by class

  bool has(const Varnode *vn) const { return index.count(vn) != 0; }

  int add(const Varnode *vn) {
    auto found = index.emplace(vn, (int)nodes.size());
    if (found.second) {
      nodes.push_back(vn);
      parent.push_back(found.first->second);
      delta.push_back(0);
    }
    return found.first->second;
  }

  // The class of node `i` and the node's offset from the class's value.
  pair<int, int64_t> find(int i) {
    int64_t offset = 0;
    int top = i;
    while (parent[top] != top) {
      offset += delta[top];
      top = parent[top];
    }
    for (int64_t rest = offset; parent[i] != i;) {
      int next = parent[i];
      int64_t step = delta[i];
      parent[i] = top;
      delta[i] = rest;
      rest -= step;
      i = next;
    }
    return {top, offset};
  }
  pair<int, int64_t> find(const Varnode *vn) { return find(add(vn)); }

  void stride(int cls, int64_t step) {
    if (step != 0) strides[cls].insert((uint64_t)(step < 0 ? -step : step));
  }

  // Says that `b` holds `a` plus `d`. Answers whether that was news.
  bool join(const Varnode *a, const Varnode *b, int64_t d) {
    pair<int, int64_t> x = find(a), y = find(b);
    if (x.first == y.first) {
      int64_t known = y.second - x.second;
      if (known == d) return false;
      int64_t step = d - known;
      size_t before = strides[x.first].size();
      stride(x.first, step);
      return strides[x.first].size() != before;
    }
    parent[y.first] = x.first;
    delta[y.first] = x.second + d - y.second;
    auto moved = strides.find(y.first);
    if (moved != strides.end()) {
      strides[x.first].insert(moved->second.begin(), moved->second.end());
      strides.erase(moved);
    }
    return true;
  }
};

// The struct with no layout that a parameter is declared to point to, as a kCFI hash or a DWARF
// declaration names one, or null. Such a lock says no more than the name, so struct recovery
// may give the parameter a struct of its own that prints under that name. A struct whose size
// is known, though none of its fields is, keeps the lock.
static const Datatype *declared_struct(const Varnode *vn) {
  if (!vn->isInput() || vn->getType()->getMetatype() != TYPE_PTR) return nullptr;
  const Datatype *to = static_cast<const TypePointer *>(vn->getType())->getPtrTo();
  return to->getMetatype() == TYPE_STRUCT && to->isIncomplete() && to->getSize() == 0 ? to : nullptr;
}

// Whether a parameter is declared to point to bytes, which says no more than that it is a pointer:
// struct recovery may give it a struct.
static bool declared_bytes(const Varnode *vn) {
  if (!vn->isInput() || vn->getType()->getMetatype() != TYPE_PTR) return false;
  const Datatype *to = static_cast<const TypePointer *>(vn->getType())->getPtrTo();
  return to->getMetatype() == TYPE_UNKNOWN && to->getSize() == 1;
}

// Whether a value can hold one of the pointers struct recovery follows.
static bool pointer_value(const Varnode *vn, int4 word) {
  return vn->getSize() == word && !vn->isConstant() && !vn->isAnnotation() && !vn->isSpacebase() && !vn->isFree();
}

// What the engine makes of a value from the operations around it, as RdAccess::kind says.
static uint8_t value_kind(const Varnode *vn) {
  bool blockup = false;
  Datatype *type;
  try {
    type = vn->getLocalType(blockup);
  } catch (const LowlevelError &) {
    return 0;
  }
  switch (type->getMetatype()) {
    case TYPE_INT: return 1;
    case TYPE_UINT: return 2;
    case TYPE_FLOAT: return 3;
    case TYPE_BOOL: return 4;
    default: return 0;
  }
}

// The address and value of a load or store from the data space, or null.
static const Varnode *accessed(const PcodeOp *op, AddrSpace *data, const Varnode *&value) {
  if (op->code() != CPUI_LOAD && op->code() != CPUI_STORE) return nullptr;
  if (op->getIn(0)->getSpaceFromConst() != data) return nullptr;
  value = op->code() == CPUI_LOAD ? op->getOut() : op->getIn(2);
  return op->getIn(1);
}

// The member of `type`, or of a struct in it, that starts at `offset` and is `size` bytes: one for
// each alternative of a union, and none where nothing starts there.
static vector<Datatype *> members_at(Datatype *type, int8 offset, int4 size) {
  while (type != nullptr && type->getSize() >= size) {
    if (type->getMetatype() == TYPE_UNION) {
      vector<Datatype *> all;
      for (int4 i = 0; i < type->numDepend(); ++i)
        for (Datatype *member : members_at(type->getDepend(i), offset, size)) all.push_back(member);
      return all;
    }
    if (type->getMetatype() != TYPE_STRUCT && type->getMetatype() != TYPE_ARRAY) {
      if (offset == 0 && type->getSize() == size) return {type};
      break;
    }
    type = type->getSubType(offset, &offset);
  }
  return {};
}

// The struct or union `type` points to, or null.
static Datatype *struct_behind(const Datatype *type) {
  if (type->getMetatype() != TYPE_PTR) return nullptr;
  Datatype *to = static_cast<const TypePointer *>(type)->getPtrTo();
  return to->getMetatype() == TYPE_STRUCT || to->getMetatype() == TYPE_UNION ? to : nullptr;
}

// Whether `type` says nothing of what a pointer of it points to.
static bool points_to_anything(const Datatype *type) {
  if (type->getMetatype() != TYPE_PTR) return type->getMetatype() == TYPE_UNKNOWN;
  type_metatype to = static_cast<const TypePointer *>(type)->getPtrTo()->getMetatype();
  return to == TYPE_VOID || to == TYPE_UNKNOWN;
}

// The evidence for one function, with the tables it points into and the values of each object
// that a plan's lock goes on: its parameters, and what comes from a `void *` member.
struct Gathered {
  RdEvidence evidence;
  vector<RdObject> objects;
  vector<RdRoot> roots;
  vector<RdAccess> accesses;
  vector<RdLink> links;
  vector<RdStride> strides;
  vector<RdPass> passed;
  deque<string> registers;      // the names RdRoot::reg and RdPass::reg point to
  vector<vector<Varnode *>> root_nodes;  // per object
};

// Builds the evidence for `fd`: the objects its parameters point to, and those that fields
// of them point to in turn.
static void gather(RdSession *session, Funcdata &fd, Gathered &out) {
  Architecture *arch = session->arch;
  AddrSpace *data = arch->getDefaultDataSpace();
  AddrSpace *stack = arch->getStackSpace();
  int4 word = data->getAddrSize();
  Objects objects;
  vector<Varnode *> roots;
  const FuncProto &proto = fd.getFuncProto();
  for (auto it = fd.beginDef(Varnode::input); it != fd.endDef(Varnode::input); ++it) {
    Varnode *vn = *it;
    AddrSpace *space = vn->getSpace();
    if (!pointer_value(vn, word) || vn->hasNoDescend()) continue;
    if (space->getType() != IPTR_PROCESSOR && space != stack) continue;
    if (!proto.possibleInputParam(vn->getAddr(), vn->getSize())) continue;
    objects.add(vn);
    roots.push_back(vn);
  }
  if (roots.empty()) return;
  // Values the code uses as numbers, not pointers: an object they belong to is no struct.
  vector<const Varnode *> numeric;
  vector<pair<const Varnode *, const Varnode *>> compared;
  const int64_t far = 0x10000;
  for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) {
    const PcodeOp *op = *it;
    auto input = [&](int4 slot) { return op->getIn(slot); };
    switch (op->code()) {
      case CPUI_INT_EQUAL:
      case CPUI_INT_NOTEQUAL:
      case CPUI_INT_LESS:
      case CPUI_INT_LESSEQUAL:
      case CPUI_INT_SLESS:
      case CPUI_INT_SLESSEQUAL:
        // A pointer is compared with null, or with another pointer.
        for (int4 slot = 0; slot < 2; ++slot)
          if (input(slot)->isConstant() && input(slot)->getOffset() != 0 && pointer_value(input(1 - slot), word))
            numeric.push_back(input(1 - slot));
        if ((op->code() == CPUI_INT_EQUAL || op->code() == CPUI_INT_NOTEQUAL) && pointer_value(input(0), word) && pointer_value(input(1), word)) compared.push_back({input(0), input(1)});
        continue;
      default:
        break;
    }
    const Varnode *result = op->getOut();
    if (result == nullptr || !pointer_value(result, word)) continue;
    switch (op->code()) {
      case CPUI_COPY:
      case CPUI_INDIRECT:
        if (pointer_value(input(0), word)) objects.join(input(0), result, 0);
        break;
      case CPUI_MULTIEQUAL:
        for (int4 i = 0; i < op->numInput(); ++i)
          if (pointer_value(input(i), word)) objects.join(input(i), result, 0);
        break;
      case CPUI_INT_ADD:
      case CPUI_PTRSUB:
        for (int4 slot = 1; slot >= 0; --slot) {
          const Varnode *base = input(1 - slot), *added = input(slot);
          if (!pointer_value(base, word)) continue;
          if (added->isConstant()) {
            int64_t offset = sign_extend((intb)added->getOffset(), 8 * added->getSize() - 1);
            // So far from a struct's start, the constant is the address of a table, and the
            // value an index into it.
            if (offset >= far || offset <= -far)
              numeric.push_back(base);
            else
              objects.join(base, result, offset);
            break;
          }
          // An index times the size of an element.
          if (op->code() == CPUI_INT_ADD && added->isWritten() && added->getDef()->code() == CPUI_INT_MULT &&
              added->getDef()->getIn(1)->isConstant()) {
            const Varnode *factor = added->getDef()->getIn(1);
            int64_t step = sign_extend((intb)factor->getOffset(), 8 * factor->getSize() - 1);
            if (step == -1) break;  // a difference of pointers
            objects.join(base, result, 0);
            objects.stride(objects.find(base).first, step);
            break;
          }
        }
        break;
      case CPUI_PTRADD:
        if (!pointer_value(input(0), word)) break;
        if (input(1)->isConstant()) {
          objects.join(input(0), result, sign_extend((intb)input(1)->getOffset(), 8 * input(1)->getSize() - 1) * (int64_t)input(2)->getOffset());
        } else {
          objects.join(input(0), result, 0);
          objects.stride(objects.find(input(0)).first, (int64_t)input(2)->getOffset());
        }
        break;
      default:
        break;
    }
  }
  // Fields: what is loaded from or stored to one place of a class is one class. Joining can
  // make two places one, so again until nothing changes.
  map<pair<int, int64_t>, const Varnode *> fields;
  bool settled = false;
  for (int round = 0; round < 8 && !settled; ++round) {
    bool changed = false;
    fields.clear();
    for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) {
      const Varnode *value = nullptr;
      const Varnode *addr = accessed(*it, data, value);
      if (addr == nullptr || !objects.has(addr) || !pointer_value(value, word)) continue;
      auto found = fields.emplace(objects.find(addr), value);
      if (found.second)
        objects.add(value);
      else
        changed |= objects.join(found.first->second, value, 0);
    }
    settled = !changed;
  }
  // Places found before the last join may name a class by a node that is no longer its own.
  if (!settled) fields.clear();
  // The classes to hand over: those of parameters, then those their fields point to.
  map<int, uint32_t> numbers;
  vector<int> classes;
  vector<int64_t> bases;
  auto number = [&](int cls, int64_t base) {
    auto found = numbers.emplace(cls, (uint32_t)classes.size());
    if (found.second) {
      classes.push_back(cls);
      bases.push_back(base);
    }
    return found.first->second;
  };
  for (Varnode *root : roots) {
    pair<int, int64_t> at = objects.find(root);
    number(at.first, at.second);
  }
  map<int, vector<pair<int64_t, const Varnode *>>> pointed;  // per class: field offset, a value
  for (const auto &field : fields) pointed[objects.find(field.first.first).first].push_back({field.first.second, field.second});
  for (size_t i = 0; i < classes.size(); ++i) {
    for (const auto &field : pointed[classes[i]]) {
      pair<int, int64_t> child = objects.find(field.second);
      uint32_t at = number(child.first, child.second);
      // A pointer into the middle of an object, as a tree node's link to the header inside the
      // tree, does not point to the object's struct.
      if (child.second != bases[at]) continue;
      out.links.push_back({(uint32_t)i, field.first - bases[i], at});
    }
  }
  out.objects.assign(classes.size(), RdObject{INT64_MAX, INT64_MIN, 0, 0, 0, nullptr});
  out.root_nodes.assign(classes.size(), {});
  // A `void *` member says nothing of its object, such as the struct a driver keeps in its device's
  // `driver_data`. So the object gets one as that of a parameter without a type does, unless a
  // declared type says elsewhere what it is, or the code calculates with it as with a number.
  struct Known {
    int cls;
    Datatype *type;
    int64_t start;  // where in the class the struct starts
  };
  vector<Known> known;
  set<int> typed;
  auto declare = [&](const Varnode *vn, const Datatype *type) {
    if (vn == nullptr || points_to_anything(type) || !objects.has(vn)) return;
    pair<int, int64_t> at = objects.find(vn);
    auto found = numbers.find(at.first);
    if (found == numbers.end() || at.second == bases[found->second]) typed.insert(at.first);
    Datatype *to = struct_behind(type);
    if (to == nullptr || to->isIncomplete()) return;
    if (none_of(known.begin(), known.end(), [&](const Known &other) { return other.cls == at.first && other.type == to && other.start == at.second; }))
      known.push_back({at.first, to, at.second});
  };
  auto takes = [&](const PcodeOp *call, const FuncProto &callee) {
    for (int4 i = 0; i < callee.numParams() && i + 1 < call->numInput(); ++i) {
      const Varnode *vn = call->getIn(i + 1);
      const Datatype *type = callee.getParam(i)->getType();
      declare(vn, type);
      // The address of a struct on the stack says what its members hold.
      const PcodeOp *def = vn->isWritten() ? vn->getDef() : nullptr;
      Datatype *to = struct_behind(type);
      if (to == nullptr || def == nullptr || (def->code() != CPUI_INT_ADD && def->code() != CPUI_PTRSUB) || !def->getIn(0)->isSpacebase() || !def->getIn(1)->isConstant()) continue;
      for (const Varnode *held : objects.nodes) {
        if (held->getSpace() != stack) continue;
        uintb offset = stack->wrapOffset(held->getOffset() - def->getIn(1)->getOffset());
        if (offset >= (uintb)to->getSize()) continue;
        for (Datatype *member : members_at(to, (int8)offset, word)) declare(held, member);
      }
    }
  };
  for (const Varnode *vn : objects.nodes)
    if (vn->isTypeLock()) declare(vn, vn->getType());
  for (int4 i = 0; i < fd.numCalls(); ++i) {
    const FuncCallSpecs *fc = fd.getCallSpecs(i);
    if (fc->isOutputLocked()) declare(fc->getOp()->getOut(), fc->getOutputType());
    if (fc->isInputLocked()) takes(fc->getOp(), *fc);
  }
  if (proto.isOutputLocked())
    for (auto it = fd.beginOp(CPUI_RETURN); it != fd.endOp(CPUI_RETURN); ++it)
      if (!(*it)->isDead() && (*it)->numInput() > 1) declare((*it)->getIn(1), proto.getOutputType());
  for (size_t i = 0; i < known.size(); ++i) {
    const Known at = known[i];
    for (const auto &field : pointed[at.cls]) {
      if (field.first < at.start) continue;
      for (const Datatype *type : members_at(at.type, field.first - at.start, word)) {
        declare(field.second, type);
        // A member that points to a function says what a call through it takes.
        const Datatype *to = type->getMetatype() == TYPE_PTR ? static_cast<const TypePointer *>(type)->getPtrTo() : type;
        const FuncProto *callee = to->getMetatype() == TYPE_CODE ? static_cast<const TypeCode *>(to)->getPrototype() : nullptr;
        for (int4 call = 0; callee != nullptr && call < fd.numCalls(); ++call) {
          const PcodeOp *op = fd.getCallSpecs(call)->getOp();
          if (op->code() == CPUI_CALLIND && objects.has(op->getIn(0)) && objects.find(op->getIn(0)) == objects.find(field.second)) takes(op, *callee);
        }
      }
    }
    // A pointer compared with one to a struct points to that struct too.
    for (const pair<const Varnode *, const Varnode *> &two : compared)
      for (const auto &sides : {two, make_pair(two.second, two.first)})
        if (objects.find(sides.first) == make_pair(at.cls, at.start)) declare(sides.second, arch->types->getTypePointer(word, at.type, data->getWordSize()));
  }
  for (const Varnode *vn : objects.nodes) {
    if (!vn->isWritten()) continue;
    switch (vn->getDef()->code()) {
      case CPUI_INT_LEFT:
      case CPUI_INT_RIGHT:
      case CPUI_INT_SRIGHT:
      case CPUI_INT_MULT:
      case CPUI_INT_DIV:
      case CPUI_INT_REM:
      case CPUI_INT_ZEXT:
      case CPUI_INT_SEXT:
        typed.insert(objects.find(vn).first);
      default:
        break;
    }
  }
  // The name of such an object's slot is the parameter's with the offsets of the members that lead
  // to the object, each from the first struct declared in the class it is a member of.
  map<int, int64_t> first;
  for (const Known &at : known) {
    auto found = first.emplace(at.cls, at.start).first;
    found->second = min(found->second, at.start);
  }
  map<int, string> slots;
  vector<int> reached;
  for (const Varnode *root : roots) {
    ostringstream slot;
    if (root->getSpace() == stack)
      slot << "stack" << hex << root->getOffset();
    else
      slot << arch->translate->getRegisterName(root->getSpace(), root->getOffset(), root->getSize());
    if (root->isTypeLock() && slots.emplace(objects.find(root).first, slot.str()).second) reached.push_back(objects.find(root).first);
  }
  map<int, string> starts;
  for (size_t i = 0; i < reached.size(); ++i) {
    for (const Known &at : known) {
      if (at.cls != reached[i]) continue;
      for (const auto &field : pointed[at.cls]) {
        if (field.first < at.start) continue;
        vector<Datatype *> types = members_at(at.type, field.first - at.start, word);
        if (types.empty()) continue;
        pair<int, int64_t> child = objects.find(field.second);
        ostringstream slot;
        slot << slots[at.cls] << '_' << hex << field.first - first[at.cls];
        if (!all_of(types.begin(), types.end(), points_to_anything)) {
          if (slots.emplace(child.first, slot.str()).second) reached.push_back(child.first);
        } else if (typed.count(child.first) == 0 && first.count(child.first) == 0 && child.second == bases[numbers[child.first]]) {
          starts.emplace(child.first, slot.str());
        }
      }
    }
  }
  vector<const Datatype *> declared(classes.size(), nullptr);
  for (const Varnode *vn : objects.nodes) {
    pair<int, int64_t> at = objects.find(vn);
    auto found = numbers.find(at.first);
    if (found == numbers.end()) continue;
    RdObject &object = out.objects[found->second];
    int64_t offset = at.second - bases[found->second];
    object.low = min(object.low, offset);
    object.high = max(object.high, offset);
    if (vn->isTypeLock() && !declared_bytes(vn)) {
      const Datatype *to = declared_struct(vn);
      const Datatype *&held = declared[found->second];
      if (to == nullptr || (held != nullptr && held != to))
        object.locked = 1;
      else
        held = to;
    }
    object.global |= vn->isPersist();
  }
  for (size_t i = 0; i < classes.size(); ++i)
    if (declared[i] != nullptr && out.objects[i].locked == 0) out.objects[i].label = declared[i]->getDisplayName().c_str();
  for (const Varnode *vn : numeric) {
    auto found = numbers.find(objects.find(vn).first);
    if (found != numbers.end()) out.objects[found->second].number = 1;
  }
  for (Varnode *root : roots) {
    pair<int, int64_t> at = objects.find(root);
    uint32_t object = numbers[at.first];
    string reg = root->getSpace() == stack ? "" : arch->translate->getRegisterName(root->getSpace(), root->getOffset(), root->getSize());
    out.registers.push_back(reg);
    out.roots.push_back({object, reg.empty() ? nullptr : out.registers.back().c_str(), root->getSpace() == stack ? root->getOffset() : 0, at.second - bases[object]});
    out.root_nodes[object].push_back(root);
  }
  for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) {
    const Varnode *value = nullptr;
    const Varnode *addr = accessed(*it, data, value);
    if (addr == nullptr || !objects.has(addr)) continue;
    pair<int, int64_t> at = objects.find(addr);
    auto found = numbers.find(at.first);
    if (found == numbers.end()) continue;
    out.accesses.push_back({found->second, at.second - bases[found->second], (uint32_t)value->getSize(), value_kind(value)});
  }
  // Members handed to calls, where the callee's parameters are settled: a holder of the
  // callee's slot names the struct it takes.
  for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) {
    PcodeOp *op = *it;
    if (op->code() != CPUI_CALL) continue;
    FuncCallSpecs *fc = fd.getCallSpecs(op);
    if (fc == nullptr || fc->isInputActive() || fc->getEntryAddress().isInvalid()) continue;
    for (int4 i = 0; i < fc->numParams() && i + 1 < op->numInput(); ++i) {
      const Varnode *vn = op->getIn(i + 1);
      if (!objects.has(vn)) continue;
      pair<int, int64_t> at = objects.find(vn);
      auto found = numbers.find(at.first);
      if (found == numbers.end()) continue;
      Address where = fc->getParam(i)->getAddress();
      bool on_stack = where.getSpace() == stack;
      if (!on_stack && where.getSpace()->getType() != IPTR_PROCESSOR) continue;
      string reg = on_stack ? "" : arch->translate->getRegisterName(where.getSpace(), where.getOffset(), fc->getParam(i)->getSize());
      if (!on_stack && reg.empty()) continue;
      out.registers.push_back(reg);
      out.passed.push_back({found->second, session->offset(fc->getEntryAddress()), on_stack ? nullptr : out.registers.back().c_str(),
                            on_stack ? where.getOffset() : 0, at.second - bases[found->second]});
    }
  }
  // No type reaches these objects from the member, so each value that is one is locked.
  set<int> below;
  vector<int> next;
  for (const auto &start : starts) {
    uint32_t object = numbers[start.first];
    out.registers.push_back(start.second);
    out.roots.push_back({object, out.registers.back().c_str(), 0, 0});
    for (const Varnode *vn : objects.nodes) {
      OpCode code = vn->isWritten() ? vn->getDef()->code() : CPUI_COPY;
      if ((code == CPUI_LOAD || code == CPUI_CALL || code == CPUI_CALLIND) && objects.find(vn) == make_pair(start.first, bases[object]))
        out.root_nodes[object].push_back(const_cast<Varnode *>(vn));
    }
    below.insert(start.first);
    next.push_back(start.first);
  }
  // Nor does a struct below one of them replace a declared type. One without a layout is no type to
  // replace: a recovered struct prints under its name.
  while (!next.empty()) {
    int cls = next.back();
    next.pop_back();
    for (const auto &field : pointed[cls]) {
      int child = objects.find(field.second).first;
      if (!below.insert(child).second) continue;
      RdObject &object = out.objects[numbers[child]];
      if (object.label != nullptr) continue;
      if (typed.count(child) != 0 || first.count(child) != 0)
        object.locked = 1;
      else
        next.push_back(child);
    }
  }
  for (const auto &steps : objects.strides) {
    auto found = numbers.find(objects.find(steps.first).first);
    if (found == numbers.end()) continue;
    for (uint64_t step : steps.second) out.strides.push_back({found->second, step});
  }
  out.evidence = {session->offset(fd.getAddress()), (uint32_t)word,
                  out.objects.data(), out.objects.size(), out.roots.data(), out.roots.size(),
                  out.accesses.data(), out.accesses.size(), out.links.data(), out.links.size(),
                  out.strides.data(), out.strides.size(), out.passed.data(), out.passed.size()};
}

static void rename_type(Architecture *arch, const char *old, const char *name) {
  Datatype *type = arch->types->findByName(old);
  if (type == nullptr) throw LowlevelError(string("no type ") + old);
  arch->types->setName(type, name);
}

// Gives the parameters of `fd` the structs recore plans for what they point to. Runs when the
// engine starts typing the function: its SSA is settled and nothing unlocked has a type yet.
static void recover_structs(RdSession *session, Funcdata &fd) {
  if (session->plan == nullptr) return;
  Gathered gathered;
  gather(session, fd, gathered);
  if (gathered.objects.empty()) return;
  RdPlan plan;
  if (session->plan(session->structs, &gathered.evidence, &plan) == 0) return;
  Architecture *arch = session->arch;
  for (size_t i = 0; i < plan.retired_count; ++i) rename_type(arch, plan.retired[2 * i], plan.retired[2 * i + 1]);
  if (plan.xml != nullptr) add_types(session, plan.xml);
  auto complete = [&](const char *name) -> Datatype * {
    Datatype *type = arch->types->findByName(name);
    return type != nullptr && type->getMetatype() == TYPE_STRUCT && !type->isIncomplete() ? type : nullptr;
  };
  for (size_t i = 0; i < plan.recovered_count; ++i) {
    Datatype *type = complete(plan.recovered[i]);
    // A named struct may be an array's element in one function and not in another.
    if (type != nullptr) session->recovered[type] = plan.arrays[i] != 0;
  }
  for (size_t i = 0; i < plan.warning_count; ++i) fd.warningHeader(plan.warnings[i]);
  AddrSpace *data = arch->getDefaultDataSpace();
  for (size_t i = 0; i < gathered.objects.size(); ++i) {
    Datatype *type = plan.names[i] != nullptr ? complete(plan.names[i]) : nullptr;
    if (type == nullptr) continue;
    Datatype *pointer = arch->types->getTypePointer(data->getAddrSize(), type, data->getWordSize());
    for (Varnode *root : gathered.root_nodes[i])
      if (!root->isTypeLock() || declared_struct(root) != nullptr || declared_bytes(root)) root->updateType(pointer, true, true);
  }
}

// Gives values of `fd`, a function of a kernel, the types its macros fix: what `sp_el0` holds, and
// in a function TRACE_EVENT writes, the event's record. That one the function gets from
// `trace_event_buffer_reserve` or `perf_trace_buf_alloc`, takes from its `trace_iterator`, or, where
// the allocation is inlined, hands to perf. Runs when the engine starts typing the function.
static void type_kernel_values(RdSession *session, Funcdata &fd) {
  auto found = session->records.find(session->offset(fd.getAddress()));
  Datatype *record = found == session->records.end() ? nullptr : found->second;
  // The hypervisor's own code runs with a `sp_el0` of its own.
  Datatype *current = fd.getName().compare(0, 11, "__kvm_nvhe_") == 0 ? nullptr : session->current;
  if (record == nullptr && current == nullptr) return;
  Architecture *arch = session->arch;
  auto set_type = [](Varnode *vn, Datatype *type) {
    for (;; vn = vn->getDef()->getIn(0)) {
      if (vn->isConstant() || vn->getSize() != type->getSize()) return;
      vn->updateType(type, true, true);
      if (!vn->isWritten() || vn->getDef()->code() != CPUI_COPY) return;
    }
  };
  // A variable that is `current` on one path only, as a slot of the stack is that two variables
  // share, would hand the type to what it is on the others.
  auto merges = [](const Varnode *vn) {
    vector<const Varnode *> copies{vn};
    for (size_t i = 0; i < copies.size(); ++i)
      for (auto use = copies[i]->beginDescend(); use != copies[i]->endDescend(); ++use) {
        if ((*use)->code() == CPUI_MULTIEQUAL) return true;
        if ((*use)->code() == CPUI_COPY) copies.push_back((*use)->getOut());
      }
    return false;
  };
  const VarnodeData *task = current != nullptr ? &arch->translate->getRegister("sp_el0") : nullptr;
  // Where in the `trace_iterator` a function takes first the record is.
  int8 entry = -1;
  if (record != nullptr && fd.getFuncProto().numParams() > 0) {
    Datatype *first = fd.getFuncProto().getParam(0)->getType();
    if (first->getMetatype() == TYPE_PTR) first = ((TypePointer *)first)->getPtrTo();
    if (first->getMetatype() == TYPE_STRUCT && first->getName() == "trace_iterator")
      for (auto field = ((TypeStruct *)first)->beginField(); field != ((TypeStruct *)first)->endField(); ++field)
        if (field->name == "ent") entry = field->offset;
  }
  for (auto it = fd.beginOpAlive(); it != fd.endOpAlive(); ++it) {
    PcodeOp *op = *it;
    Varnode *out = op->getOut();
    if (op->code() == CPUI_CALLOTHER) {
      if (task != nullptr && out != nullptr && op->numInput() == 2 && op->getIn(1)->getSpace() == task->space && op->getIn(1)->getOffset() == task->offset && dynamic_cast<VolatileReadOp *>(arch->userops.getOp((int4)op->getIn(0)->getOffset())) != nullptr && !merges(out))
        set_type(out, current);
    } else if (record != nullptr && op->code() == CPUI_CALL) {
      const FuncCallSpecs *call = fd.getCallSpecs(op);
      const string callee = call != nullptr ? call->getName() : "";
      if (out != nullptr && (callee == "trace_event_buffer_reserve" || callee == "perf_trace_buf_alloc")) set_type(out, record);
      if (callee == "perf_trace_run_bpf_submit" && op->numInput() > 1) set_type(op->getIn(1), record);
      if (callee == "perf_tp_event" && op->numInput() > 5 && call->numParams() > 4) {
        set_type(op->getIn(3), record);
        // For the event's programs the registers go where the record starts, whose type they would take.
        Datatype *registers = call->getParam(4)->getType();
        if (registers->getMetatype() == TYPE_PTR) set_type(op->getIn(5), registers);
      }
    } else if (entry >= 0 && op->code() == CPUI_LOAD && op->getIn(1)->isWritten()) {
      const PcodeOp *sum = op->getIn(1)->getDef();
      if ((sum->code() == CPUI_INT_ADD || sum->code() == CPUI_PTRSUB) && sum->getIn(1)->isConstant() && (int8)sum->getIn(1)->getOffset() == entry && sum->getIn(0)->isInput() &&
          sum->getIn(0)->getAddr() == fd.getFuncProto().getParam(0)->getAddress())
        set_type(out, record);
    }
  }
}

// Whether a data type is, or points to, a struct recovery defined.
static bool mentions_recovered(const RdSession *session, const Datatype *type) {
  for (int depth = 0; type != nullptr && depth < 8; ++depth) {
    if (session->recovered.count(type) != 0) return true;
    if (type->getMetatype() == TYPE_PTR)
      type = static_cast<const TypePointer *>(type)->getPtrTo();
    else if (type->getMetatype() == TYPE_ARRAY)
      type = static_cast<const TypeArray *>(type)->getBase();
    else
      return false;
  }
  return false;
}

// The recovered structs that `fd`'s code reaches past the end of: through a field at or past
// the end, or by stepping a pointer to one that is no element of an array. A constant step out of
// a struct is no longer among them, since the engine leaves that as bytes. Each means that
// `gather` missed a value the engine typed. The `paramid` style stops before there are high
// variables to type, so nothing wraps there.
static set<string> wrapped(const RdSession *session, Funcdata *fd) {
  set<string> names;
  if (!fd->isHighOn()) return names;
  for (auto it = fd->beginOpAlive(); it != fd->endOpAlive(); ++it) {
    const PcodeOp *op = *it;
    if (op->code() != CPUI_PTRSUB && op->code() != CPUI_PTRADD) continue;
    Datatype *type = op->getIn(0)->getHighTypeReadFacing(op);
    if (type->getMetatype() != TYPE_PTR) continue;
    Datatype *to = static_cast<TypePointer *>(type)->getPtrTo();
    auto found = session->recovered.find(to);
    if (found == session->recovered.end()) continue;
    bool past = op->code() == CPUI_PTRSUB ? op->getIn(1)->isConstant() && op->getIn(1)->getOffset() >= (uintb)to->getSize() : !found->second;
    if (past) names.insert(to->getName());
  }
  return names;
}

// Says how recore plans the structs of the functions this session decompiles: `plan` is asked
// with each function's evidence, and `wrapped` told of a struct that still wrapped. `ctx` goes
// with each call.
void rd_set_struct_hooks(RdSession *session, void *ctx, RdPlanHook plan, RdWrappedHook wrapped) {
  session->structs = ctx;
  session->plan = plan;
  session->wrapped = wrapped;
}

// Calls the type `old` `name` from now on, wherever it prints.
int rd_rename_type(RdSession *session, const char *old, const char *name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] { rename_type(session->arch, old, name); });
}

// Names the field at `offset` of the struct `type_name` `name` from now on, wherever it prints.
int rd_name_field(RdSession *session, const char *type_name, uint64_t offset, const char *name, char *err, size_t errlen) {
  return guarded(err, errlen, [&] {
    Datatype *type = session->arch->types->findByName(type_name);
    if (type == nullptr || type->getMetatype() != TYPE_STRUCT) throw LowlevelError(string("no struct ") + type_name);
    session->arch->types->setFieldName(static_cast<TypeStruct *>(type), (int4)offset, name);
  });
}

// Whether `vn` is only tested for its sign.
static bool only_sign(Varnode *vn) {
  for (auto it = vn->beginDescend(); it != vn->endDescend(); ++it) {
    PcodeOp *op = *it;
    if (op->code() == CPUI_COPY || (op->code() == CPUI_SUBPIECE && op->getIn(1)->getOffset() == 0)) {
      if (!only_sign(op->getOut())) return false;
    } else if (op->code() == CPUI_INT_SLESS || op->code() == CPUI_INT_SLESSEQUAL) {
      Varnode *other = op->getIn(1 - op->getSlot(vn));
      if (!other->isConstant() || (other->getOffset() != 0 && other->getOffset() != calc_mask(other->getSize()))) return false;
    } else {
      return false;
    }
  }
  return true;
}

// Gives the parameters of `fd` whose type debug information leaves open one byte or two, where that
// is what the code reads of that type, every bit of it and none above: code that tests some bits
// may do so of a larger number. Returns whether any changed, which shows once the function is
// decompiled again.
static bool narrow_parameters(RdSession *session, Funcdata *fd) {
  auto open = session->open_parameters.find(session->offset(fd->getAddress()));
  if (open == session->open_parameters.end()) return false;
  FuncProto &proto = fd->getFuncProto();
  // A declaration since may have given the function other parameters.
  auto is_open = [&](int4 index) { return index < proto.numParams() && proto.getParam(index)->isSizeTypeLocked(); };
  // The bits read, by type.
  map<uint64_t, uintb> read;
  for (const auto &entry : open->second) {
    if (!is_open(entry.first)) continue;
    ProtoParameter *param = proto.getParam(entry.first);
    for (auto it = fd->beginDef(Varnode::input); it != fd->endDef(Varnode::input); ++it) {
      int4 at = (*it)->getAddr().overlap(0, param->getAddress(), param->getSize());
      if (at < 0 || at >= (int4)sizeof(uintb)) continue;
      uintb used = (*it)->getConsume();
      // The engine has a test of the highest bit read them all.
      if (only_sign(*it)) used &= ~(used >> 1);
      read[entry.second] |= used << (8 * at);
    }
  }
  bool changed = false;
  for (const auto &entry : open->second) {
    uintb used = read[entry.second];
    int4 size = used == calc_mask(1) ? 1 : 2;
    if (used != calc_mask(size) || !is_open(entry.first)) continue;
    ProtoParameter *param = proto.getParam(entry.first);
    if (size >= param->getSize()) continue;
    ParameterPieces piece;
    piece.addr = param->getAddress();
    piece.type = session->arch->types->getBase(size, TYPE_UNKNOWN);
    piece.flags = ParameterPieces::typelock;
    proto.setParam(entry.first, param->getName(), piece);
    changed = true;
  }
  return changed;
}

// Holds a function's prototype as it was declared and the overrides it was given, and puts both back
// once it is decompiled, so that no decompilation of it depends on an earlier one.
class AsDeclared {
  Funcdata *fd;
  FuncProto declared;
  Override given;

 public:
  explicit AsDeclared(Funcdata *f) : fd(f) {
    declared.copyApart(fd->getFuncProto());
    given.copyFound(fd->getOverride());
  }
  ~AsDeclared() {
    fd->getFuncProto().restore(declared);
    fd->getOverride().copyFound(given);
    // The part of the stack that may hold its variables goes by the convention, which was the
    // recovered one when the analysis was cleared.
    fd->getScopeLocal()->resetLocalWindow();
  }
};

// Has the functions rd_see named wear their learned prototypes for as long as it lives.
class Worn {
  vector<pair<Funcdata *, FuncProto *>> worn;

 public:
  Worn(RdSession *session, uint64_t decompiled) {
    for (const RdLearned &seen : session->seen) {
      auto found = session->learned.find(seen);
      if (seen.function == decompiled || found == session->learned.end()) continue;
      worn.push_back({session->function(seen.function), &found->second});
    }
    // Only once all are found, since the destructor does not run for a constructor that throws.
    for (const auto &each : worn) each.first->getFuncProto().swap(*each.second);
  }
  ~Worn() {
    for (const auto &each : worn) each.first->getFuncProto().swap(*each.second);
  }
};

// Decompiles the function at `addr`, knowing of other functions what was declared and what was learned
// of those that rd_see named. With `learn` not negative that is for its callers' sake: they are asked
// nothing, and the session keeps what a call to the function passes and returns, as learned at the depth
// `learn`. `storage`, if not null, is where it takes its arguments, as for rd_set_storage, for this once.
int rd_decompile(RdSession *session, uint64_t addr, int learn, const char *storage, RdDecompiled *out, char *err, size_t errlen) {
  Funcdata *fd = nullptr;
  SectionArchitecture *arch = session->arch;
  LazyScope *global = static_cast<LazyScope *>(arch->symboltab->getGlobalScope());
  unique_ptr<AsDeclared> as_declared;
  unique_ptr<Worn> worn;
  // A prototype that was declared, not recovered, is the whole truth and stays as it is.
  bool declared = false;
  bool spills = false;
  bool inlined = false;
  session->learning = learn >= 0;
  session->as = {addr, learn};
  if (session->learning) {
    session->asked.erase(session->as);
    session->learned.erase(session->as);
  }
  session->settled = false;
  session->result_from_callers = false;
  session->arch->result_at = Address();
  global->guess();
  arch->forget_context();
  // It keeps what it read at an address, whichever type of character it read it as.
  arch->stringManager->clear();
  bool ok = guarded(err, errlen, [&] {
    fd = session->function(addr);
    as_declared.reset(new AsDeclared(fd));
    worn.reset(new Worn(session, addr));
    if (storage != nullptr) set_storage(session, fd->getFuncProto(), storage);
    declared = fd->getFuncProto().isInputLocked();
    if (session->returns_like.first == addr && session->returns_like.second.type != nullptr && !fd->getFuncProto().isOutputLocked()) {
      lock_output(fd->getFuncProto(), session->returns_like.second);
      session->settled = true;
    }
    set_kept_registers(session, addr, true);
    // A function read as part of its callers is decompiled as any other when asked for.
    inlined = fd->getFuncProto().isInline() && fd->getFuncProto().getInjectId() < 0;
    if (inlined) {
      // As part of a caller it was left holding its instructions.
      arch->clearAnalysis(fd);
      fd->getFuncProto().setInline(false);
    }
    Action *root = arch->allacts.getCurrent();
    root->reset(*fd);
    session->image->current = addr;
    // Follows flow from the entry point, then runs the whole simplification pipeline.
    if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
    if (only_spills_register_param(fd)) {
      // Run again with a convention that passes nothing in registers. The lock stays with the
      // function, so its callers stop passing the register too.
      arch->clearAnalysis(fd);
      fd->getFuncProto().setModel(arch->defaultfp);
      fd->getFuncProto().setModelLock(true);
      root->reset(*fd);
      if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
    }

    PrototypePieces aligned;
    if (session->pushes_scratch_register && !fd->getFuncProto().isInputLocked() && pushed_for_alignment(fd, aligned)) {
      arch->clearAnalysis(fd);
      fd->getFuncProto().setPieces(aligned);
      fd->getFuncProto().setOutputLock(false);
      root->reset(*fd);
      if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
    }

    // Once more with nothing folded in it, until its C is printed.
    struct Unfold {
      SectionImage &image;
      bool folds;
      ~Unfold() { image.folds = folds; }
    } unfold = {*session->image, session->image->folds};
    if (uses_left_over(*session->image, fd)) {
      session->image->folds = false;
      arch->clearAnalysis(fd);
      root->reset(*fd);
      if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
    }

    if (part_canary(*session->image, fd)) {
      arch->clearAnalysis(fd);
      root->reset(*fd);
      if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
    }

    bool narrowed = narrow_parameters(session, fd);
    if (follow_formats(session, fd) || narrowed) {
      arch->clearAnalysis(fd);
      root->reset(*fd);
      if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
    }
    if (!fd->getFuncProto().isInputLocked()) {
      vector<ParameterPieces> slots = purged_slots(fd);
      if (session->stack_aggregates) {
        vector<ParameterPieces> aggregate = stack_aggregate(fd);
        slots.insert(slots.end(), aggregate.begin(), aggregate.end());
      }
      if (!slots.empty()) {
        // The parameters recovered and the slots, registers first and then the stack in order,
        // as the prototype it keeps: its callers pass what is in them, and its own C reads them
        // as parameters.
        vector<ParameterPieces> params;
        const FuncProto &recovered = fd->getFuncProto();
        for (int4 i = 0; i < recovered.numParams(); ++i) {
          ParameterPieces piece;
          piece.addr = recovered.getParam(i)->getAddress();
          piece.type = recovered.getParam(i)->getType();
          piece.flags = 0;
          params.push_back(piece);
        }
        params.insert(params.end(), slots.begin(), slots.end());
        AddrSpace *stack = arch->getStackSpace();
        stable_sort(params.begin(), params.end(), [stack](const ParameterPieces &a, const ParameterPieces &b) {
          bool a_stack = a.addr.getSpace() == stack, b_stack = b.addr.getSpace() == stack;
          return a_stack != b_stack ? b_stack : a_stack && a.addr.getOffset() < b.addr.getOffset();
        });
        arch->clearAnalysis(fd);
        FuncProto &proto = fd->getFuncProto();
        proto.clearInput();
        for (size_t i = 0; i < params.size(); ++i) proto.setParam((int4)i, "", params[i]);
        proto.setInputLock(true);
        root->reset(*fd);
        if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
      }
    }
    set<string> wraps = wrapped(session, fd);
    if (!wraps.empty()) {
      // Once more without them: the walk in `gather` missed a value the engine typed.
      for (const string &name : wraps) session->wrapped(session->structs, session->offset(fd->getAddress()), name.c_str());
      arch->clearAnalysis(fd);
      root->reset(*fd);
      if (root->perform(*fd) < 0) throw LowlevelError("decompilation stopped at a breakpoint");
      for (const string &name : wrapped(session, fd)) session->wrapped(session->structs, session->offset(fd->getAddress()), name.c_str());
      string names;
      for (const string &name : wraps) names += (names.empty() ? "" : ", ") + name;
      fd->warningHeader("Decompiled again without recovered structs the code reaches past the end of: " + names);
    }
    hide_folded(*session->image, fd);
    session->locals = name_locals(session, addr, fd);
    arch->unambiguous.clear();
    ostringstream text;
    if (session->print_c) {
      // The pretty printer numbers its tokens from one unsynchronized static counter
      // (TokenSplit::countbase), the only engine global written after session creation.
      static mutex print_lock;
      lock_guard<mutex> guard(print_lock);
      arch->print->setOutputStream(&text);
      EmitAddressed *addressed = nullptr;
      if (session->want_addresses) arch->print->setLowLevel(addressed = new EmitAddressed);
      arch->print->docFunction(fd);
      if (addressed != nullptr) {
        addressed->flush();
        arch->print->setLowLevel(new EmitNoMarkup);
      }
    }
    session->c_text = text.str();
    ostringstream flow;
    if (session->want_flow) dump_flow(session, fd, flow);
    session->flow = flow.str();
    ostringstream members;
    if (session->want_members) dump_members(session, fd, members);
    session->members = members.str();

    const FuncProto &proto = fd->getFuncProto();
    session->return_type = type_name(proto.getOutputType());
    session->strings.clear();
    session->params.clear();
    int4 count = proto.numParams();
    session->strings.reserve(3 * count);  // RdParam points into this, so it must not reallocate
    for (int4 i = 0; i < count; ++i) {
      ProtoParameter *param = proto.getParam(i);
      Address storage = param->getAddress();
      string where = arch->translate->getRegisterName(storage.getSpace(), storage.getOffset(),
                                                      param->getSize());
      if (where.empty()) {
        ostringstream s;
        s << storage.getSpace()->getName() << ":0x" << hex << storage.getOffset();
        where = s.str();
      }
      session->strings.push_back(type_name(param->getType()));
      session->strings.push_back(where);
      session->strings.push_back(param->isNameLocked() ? param->getName() : "");
      session->params.push_back({session->strings[3 * i].c_str(), session->strings[3 * i + 1].c_str(),
                                 session->strings[3 * i + 2].c_str(), (uint32_t)param->getSize(), kind_of(param->getType())});
    }

    session->jump_addrs.clear();
    session->jump_counts.clear();
    session->jump_targets.clear();
    for (int4 i = 0; i < fd->numJumpTables(); ++i) {
      JumpTable *table = fd->getJumpTable(i);
      session->jump_addrs.push_back(table->getOpAddress().getOffset());
      session->jump_counts.push_back(table->numEntries());
      for (int4 j = 0; j < table->numEntries(); ++j)
        session->jump_targets.push_back(table->getAddressByIndex(j).getOffset());
    }

    session->globals = globals_of(session, fd);
    out->globals = session->globals.data();
    out->global_count = session->globals.size();
    out->c_text = session->c_text.c_str();
    out->return_type = session->return_type.c_str();
    out->return_kind = kind_of(proto.getOutputType());
    out->return_size = proto.getOutputType()->getSize();
    out->params = session->params.data();
    out->param_count = session->params.size();
    out->jump_addrs = session->jump_addrs.data();
    out->jump_counts = session->jump_counts.data();
    out->jump_table_count = session->jump_addrs.size();
    out->jump_targets = session->jump_targets.data();
    if (session->learning) session->outputs.erase(session->as);
    // Debug information may say that there is a result and not of what size. What this makes of that is
    // a guess where the register also passes an argument, so one that jumps here is told nothing of it.
    if (session->learning && proto.getOutputType()->getMetatype() != TYPE_VOID && !session->result_from_callers) {
      ParameterPieces piece;
      const Address &at = session->arch->result_at;
      piece.addr = at.isInvalid() ? proto.getOutput()->getAddress() : at;
      piece.type = proto.getOutputType();
      // A recovered struct covers what this function reads of it, not what another one would.
      if (mentions_recovered(session, piece.type)) piece.type = arch->types->getBase(piece.type->getSize(), TYPE_UNKNOWN);
      piece.flags = 0;
      session->outputs[session->as] = piece;
    }
    out->flow = session->flow.c_str();
    out->members = session->members.c_str();
    out->locals = session->locals.c_str();
    spills = spills_a_register_param(fd);
    out->flags = (fd->hasBadData() ? RD_BAD_DATA : 0) |
                 (fd->hasUnimplemented() ? RD_UNIMPLEMENTED : 0) |
                 (proto.getOutputType()->getMetatype() != TYPE_VOID ? RD_RETURNS_VALUE : 0);
  });
  if (ok && session->learning && session->keep_prototypes && !declared) {
    // A variadic function spills all eight vector argument registers, which the engine reads as
    // eight parameters. Kept, that prototype would make every caller pass them all.
    size_t vector_params = 0;
    for (const RdParam &param : session->params) vector_params += strncmp(param.storage, "XMM", 3) == 0;
    if (vector_params < 8 && !reads_unexplained_register(fd) && !spills) {
      // Kept as a lower bound: a call passes these parameters and whatever else the call site
      // shows. A variadic function looks like one with only its fixed parameters.
      // A recovered struct covers what this function reads of it, and callers read other parts.
      FuncProto &proto = fd->getFuncProto();
      for (int4 i = 0; i < proto.numParams(); ++i) {
        ProtoParameter *param = proto.getParam(i);
        if (!mentions_recovered(session, param->getType())) continue;
        ParameterPieces piece;
        piece.addr = param->getAddress();
        piece.type = arch->types->getBase(param->getSize(), TYPE_UNKNOWN);
        piece.flags = 0;
        proto.setParam(i, param->getName(), piece);
      }
      fd->getFuncProto().setInputLock(true);
      fd->getFuncProto().setDotdotdot(session->kept_are_lower_bounds || session->variadic.count(addr) != 0);
      session->kept.insert(addr);
    } else {
      // A step above may have locked the parameters to decompile with them, and a caller passes
      // a callee whatever is locked.
      fd->getFuncProto().setInputLock(false);
    }
  }
  if (fd != nullptr && session->settled && !session->keep_prototypes && session->result_in_first_argument) {
    // A prototype is kept whole or not at all. The engine does not look for an argument of a
    // call in the place the call is known to return in, so where the convention returns in the
    // register of its first argument, a result kept without the parameters costs every call
    // that argument.
    fd->getFuncProto().setOutputLock(false);
  }
  if (fd != nullptr && session->result_from_callers) fd->getFuncProto().setOutputLock(false);
  guarded(nullptr, 0, [&] { set_kept_registers(session, addr, false); });
  session->image->current = ~(uint64_t)0;
  // Drop the p-code, varnodes and inferred (unlocked) prototype: they are large, and a failed
  // run leaves them half built. Overrides and the function symbol itself are kept.
  if (fd != nullptr) guarded(nullptr, 0, [&] { arch->clearAnalysis(fd); });
  global->forget_guesses();
  if (inlined) fd->getFuncProto().setInline(true);
  if (ok && session->learning) guarded(nullptr, 0, [&] { session->learned[session->as].copyApart(fd->getFuncProto()); });
  session->learning = false;
  return ok;
}

}  // extern "C"

