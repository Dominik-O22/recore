// The source of calls.o, which tests/session.rs reads: a kernel module, by its `.modinfo`, that
// passes constants to functions of the kernel and to one of its own.
//   clang --target=x86_64-linux-gnu -O2 -c -fno-asynchronous-unwind-tables -o calls.o calls.c && llvm-strip --strip-unneeded calls.o
typedef unsigned long size_t;
static const char modinfo[] __attribute__((section(".modinfo"), used)) = "license=GPL";
extern void *kmalloc_trace(void *cache, unsigned flags, size_t size);
extern int idr_alloc(void *idr, void *ptr, int start, int end, unsigned flags);
extern void *bio_alloc_bioset(void *bdev, unsigned short vecs, unsigned opf, unsigned flags, void *set);
extern int usb_submit_urb(void *urb, unsigned flags);
extern int step(void *of);
extern void *memset(void *to, int value, size_t size);

__attribute__((noinline)) long own(long left, long right) { return *(volatile long *)left * right; }

int allocates(void *cache) {
    void *first = kmalloc_trace(cache, 0xdc0, 0x168), *second = kmalloc_trace(cache, 0xcc0, 0x40);
    memset(first, 1, 0x168);
    usb_submit_urb(second, 0xcc0);
    own((long)first, 3);
    // Far enough from the allocations that `around` the last call leaves them out.
    step(first), step(second), step(first), step(second), step(first), step(second), step(first), step(second);
    return step(cache);
}
int adds(void *idr, void *item, int start, int end) { return idr_alloc(idr, item, start, end, 0xcc0); }
int passes(void *idr, void *item, int start, int end, unsigned flags) { return idr_alloc(idr, item, start, end, flags) + 1; }
struct queue { void *device, *set; unsigned short vecs; unsigned flags; };
// 5.15 took the flags first here, and no block device. The call is long enough to wrap.
void *reserves(struct queue *queue, int more, int each) { return bio_alloc_bioset(queue->device, (queue->vecs + more) * each, queue->flags | 0x800, 0xcc0, queue->set); }
