# What a run of check.sh moved, out of the reports it is given: how many comparisons they hold, then
# a line for each count that moved, with the run, the count, by how much and how much of it was lost,
# which a gain elsewhere can hide in the total. land.sh adds these up. An indented line of a
# comparison that this cannot read ends it with status 1, so that a change to what the comparisons print, in
# crates/corpus/src/compare.rs and in params.rs and members.rs of recore-decompile, hides no count.
BEGIN { OFS = "\t" }
function put(count, by, lost) {
  if (!(count in delta)) order[++n] = count
  delta[count] += by
  gone[count] += lost
}
/^target\/corpus\/[^ ]+ against / {
  run = $1
  sub("^target/corpus/", "", run)
  compared++
  next
}
run == "" || /^[^ ]/ { next }
/^  no count changed$/ || /^  parameter types compared in / || /^  left out / { next }
/ [0-9]+ -> +[0-9]+ \([+-][0-9]+\)$/ {
  by = $NF
  gsub(/[()+]/, "", by)
  sub(/ +[0-9]+ -> +[0-9]+ \([^ ]*$/, "")
  sub(/^ +/, "")
  sub(/^(worse|better|traded|new|even) +/, "")
  count = run OFS $0
  put(count, by, 0)
  next
}
# In a binary the base could not read, which the total leaves out.
/^ +(lost|gained) +where the base read nothing +[0-9]+ in / { put(count " " $1 " where the base read nothing", $7, 0); next }
/^ +lost +[0-9]+ in / { put(count " by binary", 0, $2); next }
/^ +gained +[0-9]+ in / { next }
/^ +by .*: [0-9]+ better, [0-9]+ worse/ {
  sub(/ worse.*/, "")
  put(count, 0, $NF)
  next
}
# How many struct members went from one class to another.
/^ +[0-9]+ .* -> / {
  how = $1
  sub(/^ +[0-9]+ /, "")
  put(run OFS $0, 0, how)
  next
}
/^ *$/ { next }
{
  print "bench/moved.awk cannot read a line of " run ": " $0 >"/dev/stderr"
  unread = 1
  exit 1
}
END {
  if (unread) exit 1
  print "compared", compared + 0
  for (i = 1; i <= n; i++) if (delta[order[i]] || gone[order[i]]) print order[i], delta[order[i]], gone[order[i]]
}
