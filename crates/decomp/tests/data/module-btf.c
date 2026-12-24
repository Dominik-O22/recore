// A kernel module with BTF split from its kernel's, as the kernel's build leaves it: without
// DWARF, and with none of the types and names its kernel has too. With KERNEL defined, that kernel.
//   F="--target=aarch64-linux-gnu -c -O2 -g -fno-pic -mgeneral-regs-only -fsanitize=kcfi -fno-asynchronous-unwind-tables"
//   clang $F -DKERNEL module-btf.c -o kernel.o && pahole --btf_encode_detached=kernel.btf kernel.o
//   clang $F module-btf.c -o module-btf.o && pahole -J --btf_base=kernel.btf module-btf.o
//   llvm-strip --strip-debug --keep-section=.BTF module-btf.o
struct platform_device {
    const char *name;
    int id;
};
typedef unsigned int u32;
// The module is of a kernel of another configuration, so it holds a `device` of its own, whose
// name and first member the kernel has too.
struct device {
    void *parent;
#ifndef KERNEL
    u32 own_mode;
#endif
};

#ifdef KERNEL
int platform_get_irq(struct platform_device *pdev, u32 index) { return pdev->id + index; }
int request(struct platform_device **pdevs, unsigned long flags) { return pdevs[flags]->id; }
void *parent(struct device *dev) { return dev->parent; }
#else
static const char license[] __attribute__((section(".modinfo"), used)) = "license=GPL";

struct widget {
    struct platform_device *pdev;
    u32 brightness;
    u32 steps[];
};

extern struct widget *found(void);

// The kernel has `pdev`, and not the other two names.
__attribute__((noinline)) int widget_set(struct widget *widget, struct platform_device *pdev, u32 level) {
    widget->pdev = pdev;
    widget->brightness = level;
    return pdev->id;
}

// Its hash is in the decompiler's table of the kernel's function types, and says what the type
// is that `widget_set` takes second.
int widget_probe(struct platform_device *pdev) { return widget_set(found(), pdev, 3); }

int widget_mode(struct device *dev) { return dev->own_mode; }

// It leaves `x0` as it came. No hash in the table is of a function that takes a `widget`.
unsigned long widget_level(unsigned long level, struct widget *widget) { return level; }

int (*const probes[])(struct platform_device *) __attribute__((used)) = {widget_probe};
int (*const modes[])(struct device *) __attribute__((used)) = {widget_mode};
#endif
