#!/usr/bin/env bash
# Tries land.sh on a repository made for the purpose, under target/land-test: a bare repository
# for GitHub's, a stand-in for the part of `gh` that land.sh uses, and a check.sh that does what a
# file in the change says. It prints each case it tried and exits 1 at the first that went wrong.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$here/target/land-test"
# The stand-in answers at once, so a landing that waits on it has gone wrong.
export HUB="$work/hub" RUNS="$work/runs" LAND="$here/land.sh" RECORE_CHECK_LOCK="$work/lock" RECORE_LAND_AS_IS=1 RECORE_LAND_PATIENCE=0
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com
rm -rf "$work"
mkdir -p "$work/bin" "$HUB/pr" "$HUB/status" "$HUB/comment" "$HUB/red"
: >"$RUNS"

cat >"$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
# A pull request is a directory of its state, branch and description; a commit's `check` status is
# a file of what it said. A branch named in $HUB/red fails its tests.
set -euo pipefail
git() { command git --git-dir="$HUB/remote.git" "$@"; }
# arg <flag> <arguments>...: what follows that flag.
arg() {
  local flag="$1"
  shift
  while [ $# -gt 1 ]; do
    if [ "$1" = "$flag" ]; then
      echo "$2"
      return
    fi
    shift
  done
}
tip() { git rev-parse "refs/heads/$(cat "$HUB/pr/$1/branch")"; }
# As gh does for an agent, whatever it was asked about a pull request.
if [ "$1" = pr ]; then
  printf 'hint: if you need to wait for this pull request, use this instead of polling:\n    gh event listen\n  - It prints the first event\n' >&2
fi
# What pr.yml does: a change of Markdown alone gets the status without a run.
checked() { [ -e "$HUB/status/$1" ] || [ -z "$(git diff --name-only "main...$1" | grep -v '\.md$')" ]; }
case "$1 $2" in
  "pr view")
    case "$(arg --json "$@")" in
      state) cat "$HUB/pr/$3/state" ;;
      headRefOid) tip "$3" ;;
      headRefName) cat "$HUB/pr/$3/branch" ;;
      baseRefName) echo main ;;
      title) echo "A change" ;;
      body) cat "$HUB/pr/$3/body" ;;
    esac
    ;;
  "pr checks")
    tests=pass check=pending
    [ ! -e "$HUB/red/$(cat "$HUB/pr/$3/branch")" ] || tests=fail
    ! checked "$(tip "$3")" || check=pass
    echo "[{\"name\":\"test\",\"bucket\":\"$tests\"},{\"name\":\"budget\",\"bucket\":\"pass\"},{\"name\":\"check\",\"bucket\":\"$check\"}]"
    ;;
  "pr merge")
    head="$(arg --match-head-commit "$@")"
    # As main's protection does: the head that was named, up to date, with its status.
    [ "$(tip "$3")" = "$head" ] && git merge-base --is-ancestor main "$head" && checked "$head"
    body="$(arg --body "$@")"
    commit="$(git commit-tree "$(git merge-tree --write-tree main "$head")" -p main -p "$head" -m "Merge pull request #$3" ${body:+-m "$body"})"
    git update-ref refs/heads/main "$commit"
    # A pull request whose head main now holds is merged, however it got there.
    for pr in "$HUB"/pr/*; do
      if [ "$(cat "$pr/state")" = OPEN ] && git merge-base --is-ancestor "$(tip "${pr##*/}")" main; then
        echo MERGED >"$pr/state"
      fi
    done
    ;;
  "pr create")
    pr=$(($(ls "$HUB/pr" | sort -n | tail -1) + 1))
    mkdir "$HUB/pr/$pr"
    echo OPEN >"$HUB/pr/$pr/state"
    arg --head "$@" >"$HUB/pr/$pr/branch"
    arg --body "$@" >"$HUB/pr/$pr/body"
    echo "https://github.com/sandbox/sandbox/pull/$pr"
    ;;
  "pr close")
    echo CLOSED >"$HUB/pr/$3/state"
    arg --comment "$@" >>"$HUB/comment/$3"
    git update-ref -d "refs/heads/$(cat "$HUB/pr/$3/branch")"
    ;;
  "pr comment")
    # As GitHub does past 65,536 characters, and while $HUB/mute is there.
    body="$(arg --body "$@")"
    [ ! -e "$HUB/mute" ] && [ "${#body}" -le 65536 ]
    echo "$body" >>"$HUB/comment/$3"
    ;;
  "pr list")
    for pr in "$HUB"/pr/*; do
      if [ "$(cat "$pr/state")" = OPEN ] && [ "$(cat "$pr/branch")" = "$(arg --head "$@")" ]; then
        echo "${pr##*/}"
      fi
    done
    ;;
  api\ *)
    for word in "$@"; do
      case "$word" in
        */required_status_checks/contexts) printf 'test\nbudget\ncheck\n' ;;
        */commits/*/statuses) cat "$HUB/status/$(basename "$(dirname "$word")")" 2>/dev/null || true ;;
        */statuses/*) sha="${word##*/}" ;;
        description=*) echo "${word#description=}" >"$HUB/status/$sha" ;;
      esac
    done
    ;;
  *)
    echo "the stand-in for gh has no: $*" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$work/bin/gh"
export PATH="$work/bin:$PATH"

git init -q --bare -b main "$work/remote.git"
ln -s "$work/remote.git" "$HUB/remote.git"
git clone -q "$work/remote.git" "$work/clone" 2>/dev/null
cd "$work/clone"
mkdir bench
echo '{"a": {"work": 2}}' >bench/budget.json
printf '# Every loss a change accepted.\n' >bench/accepted-losses.txt
echo 'bench/accepted-losses.txt merge=union' >.gitattributes
echo target/ >.gitignore
cat >check.sh <<'EOF'
#!/usr/bin/env bash
# What a run does is up to the files the change adds: one named `fails`, one that `costs` time
# unless that was accepted, one whose name starts with `moves`, whose line says which count, by how
# much and how much of it was lost, one that `meets` those and moves what its line says only beside
# one, one that `forgets` to record what the run moved, one that `compares-none`, one that `loses` as many of a count as its
# first word says, which a line the change adds to bench/accepted-losses.txt may accept, one that
# `breaks` a binary's analysis, which none accepts, one that `lowers` the budget and one that
# `raises` it. Once, the owner of the branch named in $HUB/pushes pushes to it while the run is
# on, and queues the pull request named in $HUB/queues again.
adds() { [ -n "$(git diff --name-only "$against" HEAD -- "$1")" ]; }
against="$2"
git rev-parse HEAD >>"$RUNS"
if [ -e "$HUB/pushes" ]; then
  branch="$(cat "$HUB/pushes")"
  rm "$HUB/pushes"
  pushed="$(git commit-tree "origin/$branch^{tree}" -p "origin/$branch" -m "Pushed during the run")"
  git push -q origin "$pushed:refs/heads/$branch"
  if [ -e "$HUB/queues" ]; then
    "$LAND" "$(cat "$HUB/queues")" >"$HUB/queued-again" 2>&1 &
    until grep -qs "$pushed" "$(dirname "$RECORE_CHECK_LOCK")/clone/target/landing/queue/$(cat "$HUB/queues")"; do sleep 0.1; done
    rm "$HUB/queues"
  fi
fi
if adds fails; then
  echo "worse than $against: target/corpus/corpus/recore"
  exit 1
fi
if adds costs && [ -z "$RECORE_COST_ACCEPTED" ]; then
  echo "worse than $against: time or memory"
  exit 1
fi
if adds breaks; then
  echo "worse than $against: target/corpus/corpus/recore"
  exit 1
fi
# As check.sh holds the run's losses to the lines the change added to the record since the merge
# base, for the one count of the one run a change loses here: a line accepts the loss up to the
# size it names, a line whose loss did not happen only prints, and a loss no line names, an added
# line out of form and a line taken out fail the run.
record() { grep -v '^#' | grep . | sort || true; }
before="$(git show "$(git merge-base "$against" HEAD):bench/accepted-losses.txt" | record)"
after="$(record <bench/accepted-losses.txt)"
size="$(cat loses 2>/dev/null || true)" size="${size%% *}"
[[ "$size" =~ ^[0-9]+$ ]] || size=1
lost='' judged='' failing='' accepted=0
! adds loses || lost="Worse: corpus/recore starts found 10 -> $((10 - size)) (-$size)"
while IFS= read -r line; do
  if ! [[ "$line" =~ ^Worse:\ corpus/recore\ starts\ found\ [0-9]+\ -\>\ [0-9]+\ \(-([0-9]+)\)\ +([^ ].*)$ ]]; then
    judged+="unread     $line"$'\n' failing+="unread     $line; "
  elif [ -z "$lost" ]; then
    judged+="not lost   $line"$'\n'
  elif [ "${BASH_REMATCH[1]}" -ge "$size" ] && [ "$accepted" -eq 0 ]; then
    judged+="accepted   $lost ${BASH_REMATCH[2]}"$'\n'"           left out for a timeout or after a lost worker, 0 in the base and 2 here"$'\n' accepted=1
  fi
done < <(comm -13 <(echo "$before") <(echo "$after") | grep . || true)
while IFS= read -r line; do
  judged+="removed    $line"$'\n' failing+="removed    $line; "
done < <(comm -23 <(echo "$before") <(echo "$after") | grep . || true)
if [ -n "$lost" ] && [ "$accepted" -eq 0 ]; then
  judged="not named  $lost"$'\n'"$judged" failing="not named  $lost; $failing"
fi
echo "target/corpus/corpus/recore against base/corpus/corpus/recore"
if [ -n "$lost" ]; then
  echo "  worse   starts found                    10 -> $((10 - size)) (-$size)"
else
  echo "  no count changed"
fi
if [ -n "$judged" ]; then
  echo "losses:"
  sed 's/^/  /' <<<"${judged%$'\n'}"
fi
if [ -n "$failing" ]; then
  echo "worse than $against: ${failing%; }"
  exit 1
fi
# What check.sh records of a commit that passed: the lines of each file `moves*` the change adds,
# summed by count, and those of a file `meets` where it adds one of those too.
moved="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")/target/moved"
mkdir -p "$moved"
mapfile -t moves < <(git diff --name-only "$against" HEAD -- 'moves*')
[ ${#moves[@]} -eq 0 ] || ! adds meets || moves+=(meets)
adds forgets || {
  printf 'compared\t%s\n' "$(adds compares-none && echo 0 || echo 1)"
  [ ${#moves[@]} -eq 0 ] || awk '{ by[$1] += $2; lost[$1] += $3 } END { for (count in by) if (by[count] || lost[count]) print "corpus/recore\t" count "\t" by[count] "\t" lost[count] }' "${moves[@]}"
} >"$moved/$(git rev-parse HEAD).$(git rev-parse "$against")"
passed="passed against ${against:0:12}"
[ "$accepted" -eq 0 ] || passed+=", accepting 1 named loss"
echo "$passed"
! adds lowers || echo "{\"a\": {\"work\": $(($(jq .a.work bench/budget.json) - 1))}}" >bench/budget.json
! adds raises || echo '{"a": {"work": 3}}' >bench/budget.json
[ -n "$(git status --porcelain)" ] || gh api --silent "repos/{owner}/{repo}/statuses/$(git rev-parse HEAD)" -f state=success -f context=check -f description="$passed"
EOF
chmod +x check.sh
echo "echo \"main's copy was run with: \$*\"" >land.sh
git add -A
git commit -qm "A repository to land changes in"
git push -q origin HEAD:main

# change <file> [content] [description]: a pull request off main that adds that file. Its number is
# in $pr.
pr=0
change() {
  pr=$((pr + 1))
  while [ -e "$HUB/pr/$pr" ]; do pr=$((pr + 1)); done
  git fetch -q origin
  git checkout -q -B "change-$pr" origin/main
  echo "${2:-$1}" >"$1"
  git add "$1"
  git commit -qm "Add $1"
  git push -q origin "change-$pr"
  mkdir "$HUB/pr/$pr"
  echo OPEN >"$HUB/pr/$pr/state"
  echo "change-$pr" >"$HUB/pr/$pr/branch"
  echo "${3:-}" >"$HUB/pr/$pr/body"
}
# stack <file> <pr>: a pull request off that one's branch that adds that file.
stack() {
  change "$1"
  git reset -q --hard "change-$2"
  echo "$1" >"$1"
  git add "$1"
  git commit -qm "Add $1"
  git push -qf origin "change-$pr"
}
# names <line>: the pull request just made adds that line to bench/accepted-losses.txt.
names() {
  printf '%s\n' "$1" >>bench/accepted-losses.txt
  git commit -qam "Name a loss"
  git push -q origin "change-$pr"
}
# scores [base]: the run its author makes of the pull request just made, before it is queued. A
# quick one leaves no status.
scores() {
  git checkout -q "change-$pr"
  ./check.sh --against "${1:-origin/main}" >/dev/null
  rm "$HUB/status/$(git rev-parse HEAD)"
}
# A line that accepts the loss of one of `starts found` that a change of `loses` makes.
named="Worse: corpus/recore starts found 10 -> 9 (-1) the truth is wrong there"
# land <pr>...: runs land.sh on them. Its output is in $work/out and its exit status in $status.
land() {
  status=0
  timeout 120 "$here/land.sh" "$@" >"$work/out" 2>&1 || status=$?
}
# is <what> <got> <expected>
is() {
  if [ "$2" != "$3" ]; then
    echo "WRONG: $case: $1 is $2, not $3"
    sed 's/^/    /' "$work/out"
    exit 1
  fi
}
state() { cat "$HUB/pr/$1/state"; }
status_of() { cat "$HUB/status/$(git --git-dir="$work/remote.git" rev-parse "change-$1")"; }
main_at() { git --git-dir="$work/remote.git" rev-parse main; }
runs() { wc -l <"$RUNS"; }
trains() { grep -l landing-train "$HUB"/pr/*/branch | wc -l; }
on_main() { git --git-dir="$work/remote.git" show "main:$1" 2>/dev/null; }
tried() { echo "ok: $case"; }

case="what a run moved is read out of its reports"
mkdir "$work/reports"
cat >"$work/reports/a" <<'EOF'
starts found   1 of 2, which is no comparison
target/corpus/corpus/recore against base/corpus/corpus/recore
  traded  starts found                    180 -> 180 (+0)
            lost   3 in 2 binaries (a 2, b 1)
            gained 3 in 1 binaries (c 3)
            lost where the base read nothing   70 in 1 binaries (d 70)
            gained where the base read nothing 50 in 1 binaries (d 50)
  new     mid-func                        0 -> 0 (+0)
            lost where the base read nothing   2 in 1 binaries (d 2)
  better  noreturn extra, uncorroborated  9 -> 4 (-5)
            gained 5 in 1 binaries (a 5)
target/corpus/corpus/recore-noframes against base/corpus/corpus/recore-noframes
  no count changed
EOF
cat >"$work/reports/b" <<'EOF'
target/corpus/raw/signatures against base/corpus/raw/signatures
  parameter types compared in 10 functions, global types in 10 uses
  left out for a timeout or after a lost worker, 1 in the base and 2 here
  even    return types right             7 -> 7 (+0)
            by function: 1 better, 1 worse (a 0x10)
  better  global types right             7 -> 9 (+2)
            gained 5 in 1 binaries (a 5)
            lost   3 in 1 binaries (b 3)
            by use of a global: 5 better, 2 worse (b 0x10, b 0x20)
target/corpus/raw/signatures against base/corpus/raw/signatures
30 accesses with a candidate compared, 0 left out in functions that timed out or came after a lost worker
  right                            20 ->      21 (+1)
  wrong                             5 ->       5 (+0)
moved:
        2 not seen -> right
        1 right -> wrong
EOF
awk -f "$here/bench/moved.awk" "$work/reports/a" "$work/reports/b" >"$work/out"
is "what it read" "$(tr '\t' '|' <"$work/out")" "compared|4
corpus/recore|starts found by binary|0|3
corpus/recore|starts found lost where the base read nothing|70|0
corpus/recore|starts found gained where the base read nothing|50|0
corpus/recore|mid-func lost where the base read nothing|2|0
corpus/recore|noreturn extra, uncorroborated|-5|0
raw/signatures|return types right|0|1
raw/signatures|global types right|2|2
raw/signatures|global types right by binary|0|3
raw/signatures|right|1|0
raw/signatures|not seen -> right|0|2
raw/signatures|right -> wrong|0|1"
echo "            mislaid 3 in 1 binaries (b 3)" >>"$work/reports/a"
is "a line it does not know" "$(awk -f "$here/bench/moved.awk" "$work/reports/a" 2>&1 || echo "status $?")" "bench/moved.awk cannot read a line of corpus/recore-noframes:             mislaid 3 in 1 binaries (b 3)
status 1"
tried

case="two changes land as one train, with one run"
change one && a=$pr
change two && b=$pr
before=$(runs)
land "$a" "$b"
is "the exit status" "$status" 0
is "the first" "$(state "$a")" MERGED
is "the second" "$(state "$b")" MERGED
is "the runs of check.sh" "$(($(runs) - before))" 1
is "main's files" "$(on_main one)$(on_main two)" onetwo
is "the lines of gh's hints in what it printed" "$(grep -c '^hint\|gh event listen\|It prints' "$work/out")" 0
tried

case="a train whose run moved what its members moved alone, and lost less, lands, with one run"
change moves-a "starts 2 1" && scores && a=$pr
change moves-b "starts -1 1" && scores && scores HEAD && b=$pr
change meets "starts 0 -1" && scores && c=$pr
before=$(runs)
land "$a" "$b" "$c"
is "the exit status" "$status" 0
is "the states" "$(state "$a") $(state "$b") $(state "$c")" "MERGED MERGED MERGED"
is "the runs of check.sh" "$(($(runs) - before))" 1
tried

case="a train with a member no run says the counts of lands one at a time, the second on top of the first"
change moves-c "starts 2 0" && a=$pr
change three && scores && b=$pr
before=$(runs)
land "$a" "$b"
is "the exit status" "$status" 0
is "the one that moved a count" "$(state "$a")" MERGED
is "the other" "$(state "$b")" MERGED
is "the runs of check.sh" "$(($(runs) - before))" 3
is "why" "$(grep -c "starts by +2 and not +0, with no run to go by for #$a " "$work/out")" 1
is "the parents of the second's head, main merged into it" "$(git --git-dir="$work/remote.git" rev-list --parents -1 "change-$b" | wc -w)" 3
tried

for without in forgets compares-none; do
  case="a train whose run left no record of a comparison lands one at a time: $without"
  change "$without" && a=$pr
  change "beside-$without" && b=$pr
  before=$(runs)
  land "$a" "$b"
  is "the exit status" "$status" 0
  is "the runs of check.sh" "$(($(runs) - before))" 3
  is "why" "$(grep -c "the run left no record of a comparison" "$work/out")" 1
  tried
done

case="a train with a member whose record cannot be read lands one at a time"
change unreadable && scores && a=$pr
chmod 000 "target/moved/$(git rev-parse HEAD)".*
change beside-unreadable && b=$pr
before=$(runs)
land "$a" "$b"
is "the exit status" "$status" 0
is "the runs of check.sh" "$(($(runs) - before))" 3
is "why" "$(grep -c "such as none that could be read" "$work/out")" 1
tried

case="a train that moves a count lands one at a time when one member holds another's commits"
change moves-e "starts 0 1" && scores && a=$pr
stack stacked "$a" && scores && b=$pr
before=$(runs)
land "$a" "$b"
is "the exit status" "$status" 0
is "the states" "$(state "$a") $(state "$b")" "MERGED MERGED"
is "the runs of check.sh" "$(($(runs) - before))" 3
is "why" "$(grep -c "its members share commits" "$work/out")" 1
tried

case="members that share commits and move no count land with one run"
change under && a=$pr
stack over "$a" && b=$pr
before=$(runs)
land "$a" "$b"
is "the exit status" "$status" 0
is "the states" "$(state "$a") $(state "$b")" "MERGED MERGED"
is "the runs of check.sh" "$(($(runs) - before))" 1
tried

case="a run does not say what a change moved once the one it was stacked on landed"
change moves-f "starts 0 1" && scores && a=$pr
change between && land "$pr"
stack upper "$a" && b=$pr
git fetch -q origin
git merge -q -m "Merge main" origin/main
git push -q origin "change-$b"
scores
land "$a"
change moves-g "starts 0 1" && c=$pr
before=$(runs)
land "$b" "$c"
is "the exit status" "$status" 0
is "the runs of check.sh" "$(($(runs) - before))" 3
is "why" "$(grep -c "starts with 1 lost and not 0, with no run to go by for #$b #$c " "$work/out")" 1
tried

# Where a train's members move a count otherwise than alone, and where they lose more of it than
# alone behind the same total.
for meets in "starts -2 0:starts by +0 and not +2" "starts -1 0:starts by +1 and not +2" "starts 1 0:starts by +3 and not +2" "starts 0 1:starts with 1 lost and not 0"; do
  case="a train whose members together give ${meets#*:} lands one at a time"
  change "moves-${meets//[^0-9]/}" "starts 2 0" && scores && a=$pr
  change meets "${meets%:*}" && scores && b=$pr
  before=$(runs)
  land "$a" "$b"
  is "the exit status" "$status" 0
  is "the states" "$(state "$a") $(state "$b")" "MERGED MERGED"
  is "the runs of check.sh" "$(($(runs) - before))" 3
  is "why" "$(grep -c "${meets#*:}" "$work/out")" 1
  tried
done

case="a run against a later main than a change holds does not say what the change moved"
change moves-d "starts 2 0" && a=$pr
change later && b=$pr
land "$b"
git fetch -q origin
pr=$a && scores
change last && b=$pr
before=$(runs)
land "$a" "$b"
is "the exit status" "$status" 0
is "the runs of check.sh" "$(($(runs) - before))" 3
is "why" "$(grep -c "with no run to go by for #$a " "$work/out")" 1
tried

case="a member that fails is turned away and told why, and the other lands"
change fails && a=$pr
change four && b=$pr
land "$a" "$b"
is "the exit status" "$status" 1
is "the one that fails" "$(state "$a")" OPEN
is "what it was told" "$(grep -c 'check.sh failed' "$HUB/comment/$a")" 1
is "the other" "$(state "$b")" MERGED
echo CLOSED >"$HUB/pr/$a/state"
tried

case="of two that conflict, one lands and the other is told to merge main"
change same first && a=$pr
change same second && b=$pr
land "$a" "$b"
is "the exit status" "$status" 1
is "the first" "$(state "$a")" MERGED
is "the second" "$(state "$b")" OPEN
is "what it was told" "$(grep -c 'conflicts with main' "$HUB/comment/$b")" 1
echo CLOSED >"$HUB/pr/$b/state"
tried

case="a budget the run lowered is committed and lands without a second run"
change lowers && a=$pr
before=$(runs)
land "$a"
is "the exit status" "$status" 0
is "the change" "$(state "$a")" MERGED
is "the runs of check.sh" "$(($(runs) - before))" 1
is "main's budget" "$(on_main bench/budget.json)" '{"a": {"work": 1}}'
tried

case="a change with a Budget: line lands alone"
change five five "Budget: the lookups grew, to keep edits in step" && a=$pr
change six && b=$pr
before=$(runs) trains_before=$(trains)
land "$a" "$b"
is "the exit status" "$status" 0
is "both" "$(state "$a")$(state "$b")" MERGEDMERGED
is "the runs of check.sh" "$(($(runs) - before))" 2
is "the trains opened" "$(($(trains) - trains_before))" 0
tried

case="a change whose added lines name every loss lands alone, and two plain changes ride a train"
change loses && a=$pr
names "$named"
change seventeen && b=$pr
change eighteen && c=$pr
before=$(runs) trains_before=$(trains)
land "$a" "$b" "$c"
is "the exit status" "$status" 0
is "all three" "$(state "$a")$(state "$b")$(state "$c")" MERGEDMERGEDMERGED
is "the trains opened" "$(($(trains) - trains_before))" 1
# A train with the loss aboard would fail and land each alone, in four runs.
is "the runs of check.sh" "$(($(runs) - before))" 2
tried

case="a loss no line the change adds names is turned away, though main's record has the line, and told the line to add"
change loses "1 again" && a=$pr
land "$a"
is "the exit status" "$status" 1
is "the change" "$(state "$a")" OPEN
is "what it was told" "$(grep -c '`worse than [0-9a-f]*: not named  Worse: corpus/recore starts found 10 -> 9 (-1)`' "$HUB/comment/$a")" 1
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a loss smaller than its line names lands, and the merge commit holds the loss the run measured"
change loses "1 smaller" && a=$pr
names "Worse: corpus/recore starts found 12 -> 9 (-3) the truth is wrong there"
base=$(main_at)
land "$a"
is "the exit status" "$status" 0
is "the change" "$(state "$a")" MERGED
is "its status" "$(status_of "$a")" "passed against ${base:0:12}, accepting 1 named loss"
is "the merge commit's subject" "$(git --git-dir="$work/remote.git" log -1 --format=%s main)" "Merge pull request #$a"
is "the merge commit's message" "$(git --git-dir="$work/remote.git" log -1 --format=%b main)" "A change

Losses accepted by the run of check.sh on $(git --git-dir="$work/remote.git" rev-parse --short=12 "change-$a") against ${base:0:12}:
Worse: corpus/recore starts found 10 -> 9 (-1) the truth is wrong there
  left out for a timeout or after a lost worker, 0 in the base and 2 here"
is "the comments it got" "$(cat "$HUB/comment/$a" 2>/dev/null | wc -l)" 0
tried

case="a loss larger than its line names is turned away, and told the line to add"
change loses "3 larger" && a=$pr
names "$named"
land "$a"
is "the exit status" "$status" 1
is "the change" "$(state "$a")" OPEN
is "what it was told" "$(grep -c 'not named  Worse: corpus/recore starts found 10 -> 7 (-3)' "$HUB/comment/$a")" 1
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a line whose loss did not happen does not turn the change away"
change nineteen && a=$pr
names "Worse: corpus/recore starts found 40 -> 39 (-1) a loss no run shows"
land "$a"
is "the exit status" "$status" 0
is "the change" "$(state "$a")" MERGED
is "the losses its merge commit names" "$(git --git-dir="$work/remote.git" log -1 --format=%b main | grep -c '^Worse:' || true)" 0
tried

case="a change that takes out or edits a line of the record is turned away"
change twenty-four && a=$pr
sed -i 's/(-1) the truth is wrong there/(-1) the truth was wrong there/' bench/accepted-losses.txt
git commit -qam "Edit a line"
git push -q origin "change-$a"
change twenty-five && b=$pr
grep -v 'found 12 -> 9' bench/accepted-losses.txt >bench/edited || true
mv bench/edited bench/accepted-losses.txt
git commit -qam "Take out a line"
git push -q origin "change-$b"
land "$a" "$b"
is "the exit status" "$status" 1
is "both" "$(state "$a")$(state "$b")" OPENOPEN
is "what the one that edited was told" "$(grep -c "removed    $named" "$HUB/comment/$a")" 1
is "what the one that took out was told" "$(grep -c 'removed    Worse: corpus/recore starts found 12 -> 9 (-3)' "$HUB/comment/$b")" 1
echo CLOSED >"$HUB/pr/$a/state"
echo CLOSED >"$HUB/pr/$b/state"
tried

case="two changes that each add a line land one after the other, with no conflict on the record"
change twenty-six && a=$pr
names "Worse: corpus/recore starts found 20 -> 19 (-1) the first"
change twenty-seven && b=$pr
names "Worse: corpus/recore starts found 30 -> 29 (-1) the second"
land "$a" "$b"
is "the exit status" "$status" 0
is "both" "$(state "$a")$(state "$b")" MERGEDMERGED
is "the record's last lines on main" "$(on_main bench/accepted-losses.txt | tail -2 | sort)" "Worse: corpus/recore starts found 20 -> 19 (-1) the first
Worse: corpus/recore starts found 30 -> 29 (-1) the second"
tried

case="a loss accepted with a budget the run lowered says so in the status of the commit that holds the budget"
change loses "1 lowered" && a=$pr
names "$named"
echo "lowers, with a loss" >lowers
git add lowers
git commit -qm "Add lowers"
git push -q origin "change-$a"
base=$(main_at)
land "$a"
is "the change" "$(state "$a")" MERGED
is "the status of its head" "$(status_of "$a")" "passed against ${base:0:12}, accepting 1 named loss, before the budget it lowered"
tried

case="what a comment quotes of a line of the record is cut short, in a code span and without control characters, and a comment that fails stops no landing"
change twenty && a=$pr
names "Worse: @someone"$'\r\r'"@octocat hi $(printf 'x%.0s' {1..70000})"
change twenty-one && b=$pr
land "$a" "$b"
is "the exit status" "$status" 1
is "the one turned away" "$(state "$a")" OPEN
is "the other" "$(state "$b")" MERGED
is "the comments it got" "$(grep -c 'did not land this' "$HUB/comment/$a")" 1
is "a mention outside a code span" "$(sed 's/`[^`]*`//g' "$HUB/comment/$a" | grep -c '@' || true)" 0
is "the carriage returns its comment quotes" "$(grep -c $'\r' "$HUB/comment/$a" || true)" 0
echo CLOSED >"$HUB/pr/$a/state"
change loses "1 muted" && a=$pr
change twenty-two && b=$pr
touch "$HUB/mute"
land "$a" "$b"
rm "$HUB/mute"
is "the exit status" "$status" 1
is "the one turned away, untold" "$(state "$a")" OPEN
is "the other" "$(state "$b")" MERGED
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a binary that lost its analysis is turned away, whatever the record says"
change breaks && a=$pr
names "$named"
land "$a"
is "the exit status" "$status" 1
is "the change" "$(state "$a")" OPEN
is "what it was told" "$(grep -c 'worse than .*: target/corpus/corpus/recore' "$HUB/comment/$a")" 1
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a change check.sh reads nothing of lands without a run"
change notes.md && a=$pr
before=$(runs)
land "$a"
is "the exit status" "$status" 0
is "the change" "$(state "$a")" MERGED
is "the runs of check.sh" "$(($(runs) - before))" 0
tried

case="a cost that was accepted is accepted for that change alone"
change costs && a=$pr
change twelve && b=$pr
before=$(runs) trains_before=$(trains)
land --accept-cost "$a"
land "$b"
is "both" "$(state "$a")$(state "$b")" MERGEDMERGED
is "the runs of check.sh" "$(($(runs) - before))" 2
change costs again && a=$pr
land "$a"
is "the exit status of one whose cost was not accepted" "$status" 1
is "what it was told" "$(grep -c 'time or memory' "$HUB/comment/$a")" 1
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a change whose tests fail is turned away"
change seven && a=$pr
touch "$HUB/red/change-$a"
land "$a"
is "the exit status" "$status" 1
is "the change" "$(state "$a")" OPEN
is "what it was told" "$(grep -c 'test failed' "$HUB/comment/$a")" 1
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a head that moved after it was queued is turned away"
change eight && a=$pr
exec 8>"$RECORE_CHECK_LOCK"
flock 8
"$here/land.sh" "$a" >"$work/out" 2>&1 &
until [ -e "$work/clone/target/landing/queue/$a" ]; do sleep 0.1; done
echo more >>eight
git commit -qam "Add to eight"
git push -q origin "change-$a"
flock -u 8
status=0
wait $! || status=$?
is "the exit status" "$status" 1
is "the change" "$(state "$a")" OPEN
is "what it was told" "$(grep -c 'its head moved' "$HUB/comment/$a")" 1
tried

case="a change pushed to while it is checked is turned away at once, and the push can be queued"
change nine && a=$pr
echo "change-$a" >"$HUB/pushes"
land "$a"
is "the exit status" "$status" 1
is "the change" "$(state "$a")" OPEN
is "what it was told" "$(grep -c 'its head moved .* was landing' "$HUB/comment/$a")" 1
land "$a"
is "the exit status the second time" "$status" 0
is "the change, queued again" "$(state "$a")" MERGED
tried

case="a change queued again while it lands keeps its place, and lands at its new head"
change sixteen && a=$pr
echo "change-$a" >"$HUB/pushes"
echo "$a" >"$HUB/queues"
land "$a"
is "the change" "$(state "$a")" MERGED
until grep -qs "^#$a landed" "$HUB/queued-again"; do sleep 0.1; done
tried

case="a run that raised the budget is turned away"
change raises && a=$pr
land "$a"
is "the exit status" "$status" 1
is "what it was told" "$(grep -c 'left changes behind' "$HUB/comment/$a")" 1
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a member pushed to while its train lands is told so, and the other lands"
change ten && a=$pr
change eleven && b=$pr
echo "change-$a" >"$HUB/pushes"
land "$a" "$b"
is "the exit status" "$status" 1
is "the one that was pushed to" "$(state "$a")" OPEN
is "what it was told" "$(grep -c 'landed what was queued .* its head has moved' "$HUB/comment/$a")" 1
is "the other" "$(state "$b")" MERGED
echo CLOSED >"$HUB/pr/$a/state"
tried

case="nothing is queued when one of the arguments is not a pull request"
change thirteen && a=$pr
land "$a" 1x
is "the exit status" "$status" 2
is "what is queued" "$(ls "$work/clone/target/landing/queue")" ""
echo CLOSED >"$HUB/pr/$a/state"
tried

case="a checkout runs main's copy of land.sh"
status=0
RECORE_LAND_AS_IS='' "$here/land.sh" 7 8 >"$work/out" 2>&1 || status=$?
is "what ran" "$(cat "$work/out")" "main's copy was run with: 7 8"
tried

case="a train left open by a landing that ended early is closed, and its members land"
change fourteen && a=$pr
change fifteen && b=$pr
git push -q origin "change-$a:landing-train"
mkdir "$HUB/pr/900"
echo OPEN >"$HUB/pr/900/state"
echo landing-train >"$HUB/pr/900/branch"
: >"$HUB/pr/900/body"
before=$(runs)
land "$a" "$b"
is "the exit status" "$status" 0
is "the train that was left" "$(state 900)" CLOSED
is "both" "$(state "$a")$(state "$b")" MERGEDMERGED
is "the runs of check.sh" "$(($(runs) - before))" 1
tried
