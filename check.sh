#!/usr/bin/env bash
# The inner loop: build, analyze each corpus with and without unwind info, and score.
# Extra arguments go to the scorer, e.g. `./check.sh --detail`. The corpora are read where
# corpus/store.py says, and recore's output goes to target/corpus/<corpus>.
#
# `./check.sh --against <ref>` is how to say what a change did: it also analyzes every corpus
# with recore built at <ref>, and `recore-corpus compare` prints each count that moved, with
# the binaries it moved in. It fails when a total got worse, and when the base lacks an analysis of
# a binary its recore can read.
#
# Each total that got worse is a loss, printed as a line such as
# `Worse: corpus-thumb/signatures global types right 812 -> 811 (-1)`. A change accepts a loss by
# adding that line, with a reason after it, to bench/accepted-losses.txt: the lines the file holds
# in the working tree and did not at the merge base of <ref> and HEAD. A line accepts a loss of its
# run and count up to the size it names. A loss no added line names fails the run, and so does an
# added line out of that form, and a line of the base's file the change took out or edited. A line
# whose loss did not happen only prints. No line accepts a binary that lost its analysis or a
# decompiler that fails on more functions.
#
# Where a corpus has DWARF, the decompiler's signatures are scored too: a fixed sample of each
# binary's functions, each one's parameter count, whether it returns a value, and what its
# parameters, its return and the globals it uses are (a number, a float or a pointer, and its
# size), held against the base's decompiler on the same functions with
# `recore-decompile params --against`. Of a raw kernel, the corpora corpus-kernel-*-raw, every
# function its debug file lists is scored and not a sample, and so are the struct members its C
# names, with `recore-decompile members --against`. A function that hangs fails the run as one that
# crashes does.
#
# Last, `recore-bench ratchet` counts the instructions of what an agent waits for on the
# benchmark set, and fails when a count grew past bench/budget.json.
#
# With a base, `recore-bench cost` then fails when the largest binaries took more than 10% more
# time or 10% more memory with this build than with the base's. RECORE_COST_ACCEPTED=1 lets a
# change past that which its description says is worth it.
#
# The counts come from the ci profile, without whole-program optimization, which rebuilds in seconds
# rather than minutes. It scores the same as the build that ships unless a number overflows, which
# panics there. The ratchet and the cost measure the build that ships, which is linked meanwhile.
#
# `--quick` is for while a change is made: it skips the ratchet, the cost and the status. The run
# that leaves the status is a full one.
#
# The corpora are analyzed, decompiled and scored side by side, and their reports printed in order,
# each once it is whole. One decompiler runs per core across all of them. A change that leaves the
# analysis and the decompiler alone, as one to crates/mcp does, builds the base's to the byte, and
# then nothing is made again.
set -euo pipefail
cd "$(dirname "$0")"
# What the run below is of, for the status it leaves on that commit.
head="$(git rev-parse HEAD)" uncommitted="$(git status --porcelain)"
quick= against=
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) quick=1; shift ;;
    --against) against="$(git rev-parse --verify "${2:?--against takes a git ref}^{commit}")"; shift 2 ;;
    *) break ;;
  esac
done
# What still runs in the background ends with this script, however that ends. It would else hold
# the machine's lock, and write beside the next run's output.
# Each is stopped before it is killed, and they are listed until no new one shows, since one that
# still ran could start another after the listing.
stop_descendants() {
  local seen= found
  while found="$(descendants)" && [ "$found" != "$seen" ]; do
    seen="$found"
    kill -STOP $found 2>/dev/null || true
  done
  [ -z "$seen" ] || kill -KILL $seen 2>/dev/null || true
}
# Those of this script, without the ones that make the list.
descendants() {
  local self="$BASHPID"
  ps -eo pid=,ppid= | awk -v root="$$" -v self="$self" '
    { children[$2] = children[$2] " " $1 }
    function walk(pid, of, count, i) {
      count = split(children[pid], of, " ")
      for (i = 1; i <= count; i++) if (of[i] != self) { print of[i]; walk(of[i]) }
    }
    END { walk(root) }'
}
trap stop_descendants EXIT
trap 'exit 130' INT TERM
# Only the crates the loop needs; other crates may be mid-change. The base is built with the same
# ones, since cargo picks the features of what they share by them, and the programs would differ.
crates=(-p recore -p recore-corpus -p recore-decomp)
# What they build. A commit's own run and one that has it as its base keep the same ones.
programs="recore recore-corpus recore-decompile"
cargo build --profile ci -q "${crates[@]}"
corpora="${RECORE_CORPORA:-$HOME/recore-corpora}"
# store <dir> <files>...: copies them into a new directory, sharing their blocks where it can.
store() {
  mkdir -p "$1"
  cp -r --reflink=auto "${@:2}" "$1"
}
# once <dir> <stamp> <command>...: runs the command, which writes <dir>, unless a run from any
# checkout already did with the same stamp. The lock keeps two checkouts from writing it at once.
once() {
  local dir="$1" stamp="$2"
  shift 2
  mkdir -p "$(dirname "$dir")"
  (
    flock 9
    if [ "$(cat "$dir.done" 2>/dev/null)" != "$stamp" ]; then
      rm -f "$dir.done"
      rm -rf "$dir"
      "$@"
      echo "$stamp" >"$dir.done"
    fi
  ) 9>"$dir.lock"
}
# What a run makes, the programs and their output, is kept under the main checkout's target/bases for
# every worktree of this repository, by what it was made from: the hash of the sources check.sh
# reads. So the base of a landed change is there already, from the run that landed it, and a full run
# after a quick one on the same commit scores nothing twice.
shared="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/target/bases"
# The crates count too, since what is built with others differs.
sources() {
  { echo "${crates[*]}"; git ls-tree -r "$1" | grep -Ev $'\t''(bench/|player/|\.github/|.*\.(md|sh|py)$)'; } | git hash-object --stdin
}
# keep <commit>: names the directory for the sources of that commit, held to the end of the run, so
# that no other run prunes it meanwhile.
keep() {
  kept="$shared/$(sources "$1")"
  mkdir -p "$shared"
  exec {held}>"$kept.lock"
  flock -s "$held"
  mkdir -p "$kept"
  touch "$kept"
}
# unchanged: whether the checkout still is the commit it was when the run began, with nothing left to
# commit. What is made from any other state belongs to no commit, and stays in this checkout.
unchanged() { [ -z "$uncommitted" ] && [ -z "$(git status --porcelain)" ] && [ "$head" = "$(git rev-parse HEAD)" ]; }
# The run takes its programs from a copy, since a build in this checkout meanwhile replaces those
# in target/ci, and their output would be kept as this commit's.
mine= build=target/corpus/bin
if unchanged; then
  keep "$head"
  mine="$kept" build="$kept/bin"
  once "$build" "$programs" store "$build" $(printf 'target/ci/%s ' $programs)
else
  rm -rf target/corpus/bin
  store "$build" $(printf 'target/ci/%s ' $programs)
fi
# Only crates/*/tests may name the program a test needs. CI runs this scan with the other
# tests; the loop runs it first, so a leaked name fails before the corpora are scored. It reads
# only the sources, so it takes the profile the tests already build rather than linking a release.
cargo test --profile ci -q -p recore --test general_naming
if [ -n "$against" ]; then
  keep "$against"
  base="$kept"
  # build_base <dir> <profile> <programs> <cargo flags>...: builds these programs of the base into <dir>.
  build_base() {
    local dir="$1" profile="$2" made="$3" program
    shift 3
    (
      flock 8
      git worktree remove --force "$shared/src" 2>/dev/null || true
      git worktree add -q --detach "$shared/src" "$against"
      # From its own directory, where cargo finds the settings of .cargo/config.toml.
      (cd "$shared/src" && CARGO_TARGET_DIR="$shared/build" cargo build --profile "$profile" -q "$@")
      mkdir -p "$dir"
      for program in $made; do cp "$shared/build/$profile/$program" "$dir"; done
      git worktree remove --force "$shared/src"
    ) 8>"$shared/build.lock"
  }
  once "$base/bin" "$programs" build_base "$base/bin" ci "$programs" "${crates[@]}"
fi
# The eight newest stay, and one that a run still holds.
{ ls -dt "$shared"/????????????????????????????????????????*/ 2>/dev/null || true; } | tail -n +9 | while read -r old; do
  flock -n "${old%/}.lock" rm -rf "$old" || true
done
# shipped: links the build that ships and counts its instructions, which load does not move, while
# the corpora are scored. Only the cost needs the machine to itself, so it runs last. Exits with 3
# when a count grew, and with another status when there is nothing to measure.
shipped() {
  local grew=0
  cargo build --release -q -p recore-bench -p recore-mcp
  if [ -n "$mine" ] && unchanged; then once "$mine/shipped" built store "$mine/shipped" target/release/recore-mcp; fi
  target/release/recore-bench ratchet || grew=3
  if [ -n "$against" ]; then
    # Not under `||` or `if`, where a build that fails would go on and keep an older base's program.
    once "$base/shipped" built build_base "$base/shipped" release recore-mcp -p recore-mcp
  fi
  exit "$grew"
}
mkdir -p target/corpus
if [ -z "$quick" ]; then
  (renice -n 19 "$BASHPID" >/dev/null && shipped) >target/corpus/shipped.log 2>&1 &
  shipped=$!
fi
# run_corpus <run> <program> <binaries> [flags]: this checkout's output of `<program> corpus` on the
# binaries, in $out/<run>, and the base's when there is one. A program that is the base's to the byte
# gives what the base's gave.
run_corpus() {
  local run="$1" program="$2" bin="$3" kept_run="$mine/corpus/$corpus/$1" stamp inputs=("$3")
  shift 3
  # The files' sizes and times too, so that output of a corpus fetched again since is not taken. The
  # debug files say which functions are decompiled.
  [ ! -d "$in/debug" ] || inputs+=("$in/debug")
  stamp="$* $(ls -lL --time-style=+%s "${inputs[@]}" | cksum)"
  if [ -n "$against" ]; then
    once "$base_out/$run" "$stamp" made "$base/bin" "$base_out/$run" "$@"
  fi
  # Output left from an earlier run would pass for this one's.
  rm -rf "${out:?}/$run"
  if [ -n "$mine" ] && [ "$(cat "$kept_run.done" 2>/dev/null)" = "$stamp" ]; then
    taken "$kept_run" "$out/$run"
    return
  fi
  if [ -n "$against" ] && cmp -s "$build/$program" "$base/bin/$program"; then
    taken "$base_out/$run" "$out/$run"
  else
    made "$build" "$out/$run" "$@"
  fi
  [ -z "$mine" ] || once "$kept_run" "$stamp" taken "$out/$run" "$kept_run"
}
# made <programs> <dir> [flags]: runs $program of those programs on $bin.
made() {
  local from="$1" dir="$2" alone=()
  shift 2
  # A base from before the slots would run a decompiler per core for every corpus at once.
  if [ "$program" = recore-decompile ] && ! grep -q RECORE_DECOMPILE_SLOTS "$from/$program"; then
    alone=(flock "$slots/alone")
  fi
  "${alone[@]}" "$from/$program" corpus "$bin" "$dir" "$@" >"$dir.log" 2>&1
}
# taken <run> <dir>: copies a run's output, with the log, which names the binaries it could not read
# and whose analyses a comparison then does not miss.
taken() {
  store "$2" "$1"/.
  cp "$1.log" "$2.log"
}
# analyze <run> <binaries> [flags]
analyze() {
  dirs+=("$out/$1")
  run_corpus "$1" recore "${@:2}"
}
# signatures <corpus>: decompiles the sample of each binary with this checkout's decompiler and
# the base's, scores it, and compares the two over the functions both decompiled in time. Shards
# of 25 split the largest binaries over several processes. A raw kernel is decompiled whole. Its
# functions come from the debug file too, so that a function the analysis finds or loses moves no
# other to another shard, where its C can differ. Loading a kernel takes seconds, so its shards are
# large, and one function at the limit leaves thousands out of the comparison. The slowest takes 8 s,
# and other load was measured to make one take 5 times as long.
signatures() {
  local in="$1" sample=(--debug-dir "$1/debug" --jobs "$CORES") scores=("params --jobs 4") which=--sample score
  if [[ "$corpus" == corpus-kernel-*-raw ]]; then
    which=--whole
    sample+=(--whole --timeout 60 --shard 9000 --members)
    scores+=(members)
  else
    sample+=(--sample "$SIGNATURE_SAMPLE" --timeout 5 --shard 25)
  fi
  local comparable="$against"
  if [ -n "$against" ] && [[ "$("$base/bin/recore-decompile" corpus --help)" != *"$which"* ]]; then
    echo "$out/signatures: the base's decompiler takes no $which, so nothing to compare with"
    comparable=
  fi
  against="$comparable" run_corpus signatures recore-decompile "$in/bin" "${sample[@]}"
  # A debug file without DWARF, as the unstripped original of a Mach-O binary is, lists no
  # function to decompile. Only summary.json is written then, and 0 of 0 would read as a score.
  # The comparison still runs, and fails if the base has a report.
  local reports=("$out"/signatures/*.json)
  if [ "${#reports[@]}" -le 1 ]; then
    echo "$out/signatures: no debug file lists a function, so no signature is scored"
    [ -n "$against" ] || return 0
  else
    scored params --jobs 4 "$out/signatures" "$in/debug" | sed -n '1p;3,7p'
  fi
  if [ -n "$comparable" ]; then
    for score in "${scores[@]}"; do
      echo "$out/signatures against $base_out/signatures"
      compared "$out/signatures" scored $score "$out/signatures" "$in/debug" --against "$base_out/signatures"
    done
  fi
}
# scored <score> <arguments>...: scores decompiled functions, for one corpus at a time. The debug
# files of the largest take 5 GB, and next to another one's it was killed for want of memory.
scored() { flock "$slots/scores" "$build/recore-decompile" "$@"; }
# compared <dir> <command>...: prints what the comparison of <dir> with the base's says. Exit
# status 3 says that all it found wrong is totals that got worse, each on a `Worse:` line, which go
# to $report.losses for a line of bench/accepted-losses.txt to name, with the `Left out:` line of a comparison of signatures.
# Any other failure is worse whatever that file says, and $report.worse names it.
compared() {
  local dir="$1" output status=0
  shift
  output="$("$@")" || status=$?
  echo "$output"
  if [ "$status" -ne 0 ] && { [ "$status" -ne 3 ] || ! grep -E '^(Worse|Left out): ' <<<"$output" >>"$report.losses"; }; then
    echo "$dir" >>"$report.worse"
  fi
}
# Functions of each binary whose signatures are scored, of any but a raw kernel: enough to see a
# change that reaches many functions, few enough to keep the run short.
SIGNATURE_SAMPLE=100
# One decompiler per core. Two on the threads of one core take twice as long each and finish no
# sooner, and twice as many reach the time limit.
CORES="$(lscpu -p=core 2>/dev/null | awk '!/^#/' | sort -u | wc -l || true)"
[ "$CORES" -gt 1 ] || CORES="$(nproc)"
# analyses <corpus>: every analysis of a corpus, scored, and compared with the base's.
analyses() {
  local in="$1" dirs=() dir
  shift
  analyze recore "$in/bin"
  # A raw image, which a layout file describes, has no unwind info to leave out.
  if ! compgen -G "$in/bin/*.toml" >/dev/null; then
    analyze recore-noframes "$in/bin" --no-frames
  fi
  # Mach-O truth is mostly the linker's list of function starts, which the first run reads.
  # This one gets the same binaries without that list.
  if [ -d "$in/nostarts" ]; then
    analyze recore-nostarts "$in/nostarts"
  fi
  # The same PE images with their base relocations stripped, as corpus/strip_relocs.py writes them.
  if [ -d "$in/norelocs" ]; then
    analyze recore-norelocs "$in/norelocs"
  fi
  "$build/recore-corpus" --corpus "$in" score "${dirs[@]}" "$@"
  if [ -n "$against" ]; then
    for dir in "${dirs[@]}"; do
      compared "$dir" "$build/recore-corpus" --corpus "$in" compare "$base_out/${dir##*/}" "$dir"
    done
  fi
}
# side_by_side <how many> <analyses|signatures> <arguments>...: runs that work on each corpus of
# ${todo[@]}, so many at once. What it prints goes to a file beside the corpus's output, and once it
# ends, its exit status.
side_by_side() {
  local most="$1" work="$2" in corpus out base_out report
  shift 2
  for in in "${todo[@]}"; do
    while [ "$(jobs -rp | wc -l)" -ge "$most" ]; do wait -n || true; done
    corpus="$(basename "$in")"
    out="target/corpus/$corpus" base_out="${base:-}/corpus/$corpus"
    report="$out/$work.report"
    (
      trap 'echo $? >"$report.status"' EXIT
      "$work" "$in" "$@"
    ) >"$report" 2>&1 &
  done
  wait
}
# Every corpus in the store that has truth, so a new corpus is scored without a change here.
all=() raw=() sampled=()
for in in "$corpora"/*/; do
  in="${in%/}" corpus="$(basename "$in")"
  [ -d "$in/truth" ] || continue
  # The held-out corpora score a change once it is done, and are never part of the loop.
  [[ "$corpus" == *-holdout ]] && continue
  mkdir -p "target/corpus/$corpus"
  rm -f "target/corpus/$corpus"/*.report*
  all+=("$in")
  # The decompiler's signatures against the debug files: the parameter count of every so many
  # functions of each binary, whether it returns a value, and what each parameter and the
  # return are. corpus-large holds the largest
  # programs for timing, whose setup alone takes longer than every other corpus's sample.
  if compgen -G "$in/debug/*.debug" >/dev/null && [ "$corpus" != corpus-large ]; then
    if [[ "$corpus" == corpus-kernel-*-raw ]]; then raw+=("$in"); else sampled+=("$in"); fi
  fi
done
# One decompiler per core over all the runs at once, which take their right to start one from here.
slots="$PWD/target/corpus/slots"
mkdir -p "$slots"
export RECORE_DECOMPILE_SLOTS="$CORES:$slots"
# Each analysis takes every core for most of its time, and a kernel's a gigabyte.
# They give way to the decompilers, whose time limits are by the clock.
(renice -n 10 "$BASHPID" >/dev/null; todo=("${all[@]}"); side_by_side 3 analyses "$@") &
# The raw kernels first: each of their shards takes a minute, and would else finish last alone.
(todo=("${raw[@]}" "${sampled[@]}"); side_by_side 6 signatures) &
worse=()
losses=target/corpus/losses
: >"$losses"
for in in "${all[@]}"; do
  corpus="$(basename "$in")"
  for work in analyses signatures; do
    [ "$work" = analyses ] || [[ " ${raw[*]} ${sampled[*]} " == *" $in "* ]] || continue
    report="target/corpus/$corpus/$work.report"
    while [ ! -s "$report.status" ] && [ -n "$(jobs -rp)" ]; do sleep 0.2; done
    cat "$report"
    status="$(cat "$report.status" 2>/dev/null || echo none)"
    [ "$status" = 0 ] || worse+=("$work of $corpus, which ended with status $status")
    [ ! -e "$report.losses" ] || cat "$report.losses" >>"$losses"
    # Load can make a function hang, so a run that lost something decompiles that corpus again.
    if [ "$work" = signatures ] && [ -n "$mine" ] && [ "$mine" != "${base:-}" ] &&
      { [ "$status" != 0 ] || [ -s "$report.losses" ] || [ -e "$report.worse" ]; }; then
      rm -f "$mine/corpus/$corpus/signatures.done"
    fi
    [ ! -e "$report.worse" ] || mapfile -t -O "${#worse[@]}" worse <"$report.worse"
  done
done
# Every loss, and whether a line the change added to the record names it. The record is read from
# the working tree, so that a line can be tried before it is committed, and held to the one at the
# merge base: lines main added since the branch left it are not this change's.
accepted=0
if [ -n "$against" ]; then
  record=bench/accepted-losses.txt
  # Through a link the lines would sit in a file the diff of the record does not show.
  if [ -L "$record" ] || { [ -e "$record" ] && [ ! -f "$record" ]; }; then
    worse+=("$record is no regular file")
  fi
  # Without a merge base `git show :path` would read the index, and every line would look old.
  from="$(git merge-base "$against" HEAD)" || from=
  [ -n "$from" ] || worse+=("$against and HEAD share no commit, so the lines this change added to $record cannot be told")
  git show "${from:-HEAD}:$record" >target/corpus/accepted-losses.base 2>/dev/null || : >target/corpus/accepted-losses.base
  [ -e "$record" ] || record=/dev/null
  if ! judged="$("$build/recore-corpus" losses "$losses" target/corpus/accepted-losses.base "$record")"; then
    mapfile -t unmatched < <(grep -E '^(not named|unread|removed) ' <<<"$judged" || true)
    worse+=("${unmatched[@]:-losses that recore-corpus could not hold to bench/accepted-losses.txt}")
    ! grep -q '^not named ' <<<"$judged" || echo "to accept a loss, add its line with the reason after it to bench/accepted-losses.txt" >&2
  fi
  if [ -n "$judged" ]; then
    echo "losses:"
    sed 's/^/  /' <<<"$judged"
  fi
  accepted="$(grep -c '^accepted ' <<<"$judged" || true)"
fi
# The ratchet and the cost measure the build that ships, which a --quick run does not build.
if [ -z "$quick" ]; then
  status=0
  wait "$shipped" || status=$?
  cat target/corpus/shipped.log
  if [ "$status" -ne 0 ] && [ "$status" -ne 3 ]; then
    echo "the build that ships could not be measured" >&2
    exit 1
  fi
  [ "$status" -eq 0 ] || worse+=("bench/budget.json")
fi
if [ -z "$quick" ] && [ -n "$against" ] && ! target/release/recore-bench cost --base "$base/shipped/recore-mcp" ${RECORE_COST_ACCEPTED:+--accept}; then
  worse+=("time or memory")
fi
if [ ${#worse[@]} -gt 0 ]; then
  echo "worse${against:+ than $against}: $(printf '%s; ' "${worse[@]}" | sed 's/; $//')" >&2
  exit 1
fi
# `main` takes a commit only with this status, so it says that this run passed on that commit, and
# how many losses it passed with. A budget this run lowered is left to commit, and land.sh then
# gives the commit this line as its status.
passed="passed against ${against:0:12}"
# What this commit moved, for land.sh, which lands changes together when they move together what each
# moved alone: the base, how many comparisons there were, and of each count that moved, the run, the
# count, by how much, and how much of it was lost, which a gain elsewhere can hide in the total.
if [ -n "$mine" ] && [ -n "$against" ] && [ "$head" = "$(git rev-parse HEAD)" ]; then
  moved="$(dirname "$shared")/moved"
  mkdir -p "$moved"
  reports=()
  for in in "${all[@]}"; do reports+=("target/corpus/$(basename "$in")"/*.report); done
  awk -v OFS='\t' -v against="$against" '
    function put(count, by, lost) { if (!(count in delta)) order[++n] = count; delta[count] += by; gone[count] += lost; said = 1 }
    # A comparison in which a gain and a loss cancel can print neither.
    function ended() { if (run != "" && !said) put(run OFS "a count that evened out", 0, 1) }
    /^target\/corpus\/[^ ]+ against / { ended(); run = $1; sub("^target/corpus/", "", run); said = 0; compared++; next }
    run == "" || /^[^ ]/ { next }
    /^  no count changed$/ { said = 1; next }
    / [0-9]+ -> +[0-9]+ \([+-][0-9]+\)$/ {
      by = $NF; gsub(/[()+]/, "", by)
      sub(/ +[0-9]+ -> +[0-9]+ \([^ ]*$/, ""); sub(/^ +/, ""); sub(/^(worse|better|traded|new|even) +/, "")
      count = run OFS $0; put(count, by, 0); next
    }
    # An analysis says it by binary, and signatures by function too, which hides less.
    run !~ /signatures$/ && /^ +lost +[0-9]+ in / { put(count, 0, $2); next }
    / better, [0-9]+ worse/ { how = $0; sub(/ worse.*/, "", how); sub(/.* /, "", how); put(count, 0, how); next }
    # Of the struct members, how many went from right to what else.
    /^ +[0-9]+ right -> / { how = $1; sub(/^ +[0-9]+ /, ""); put(run OFS $0, 0, how) }
    END {
      ended()
      print "against", against; print "compared", compared + 0
      for (i = 1; i <= n; i++) if (delta[order[i]] || gone[order[i]]) print order[i], delta[order[i]], gone[order[i]]
    }' "${reports[@]}" >"$moved/.$head.$$"
  mv "$moved/.$head.$$" "$moved/$head"
  find "$moved" -type f -mtime +30 -delete
fi
[ "$accepted" -eq 0 ] || passed+=", accepting $accepted named loss$([ "$accepted" -eq 1 ] || echo es)"
[ -z "$against" ] || echo "$passed"
if [ -n "$quick" ]; then
  echo "no check status: a --quick run leaves out the ratchet and the cost, so run without it last" >&2
elif [ -z "$against" ] || [ -n "$uncommitted$(git status --porcelain)" ] || [ "$head" != "$(git rev-parse HEAD)" ]; then
  echo "no check status: that takes --against, on a commit with nothing left to commit" >&2
elif ! gh api --silent "repos/{owner}/{repo}/statuses/$head" -f state=success -f context=check -f description="$passed"; then
  echo "no check status: GitHub has to know $head, so push before the run" >&2
fi
