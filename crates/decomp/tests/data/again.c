// The source of again.elf, which tests/debug_types.rs reads: an `error` that is a typedef of a typedef
// `error`, as the debug information of a Go program describes each interface.
//   gcc -g -O1 -nostdlib -static -fno-stack-protector -fno-asynchronous-unwind-tables -Wl,--build-id=none -Wl,-e,start -ffile-prefix-map=$PWD=. -o again.elf again.c
typedef struct { const void *table; void *data; } iface;
typedef iface error;
void *start(void)
{
    typedef error error;
    static struct state { int count; error last; } state;
    state.count++;
    return state.last.data;
}
