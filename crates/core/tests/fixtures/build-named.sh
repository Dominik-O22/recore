#!/usr/bin/env bash
# Rebuilds the fixture of a program that is not stripped, from `named.c`. Needs gcc.
set -euo pipefail
cd "$(dirname "$0")"
flags=(-O1 -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables -fno-pic -fcf-protection=none)
objects="$(mktemp -d)"
gcc "${flags[@]}" -c named.c -o "$objects/first.o"
gcc "${flags[@]}" -DSECOND -c named.c -o "$objects/second.o"
gcc "${flags[@]}" -DTALLY=tally_reads -c named.c -o "$objects/reads.o"
gcc "${flags[@]}" -DTALLY=tally_writes -c named.c -o "$objects/writes.o"
gcc -nostdlib -static -no-pie -Wl,--build-id=none "$objects/first.o" "$objects/second.o" "$objects/reads.o" "$objects/writes.o" -o named-x86_64
chmod -x named-x86_64
