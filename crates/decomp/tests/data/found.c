// The source of found.elf, which keeps its debug information. The engine finds a call that no
// instruction of the function names: `through_pointer` and `through_table` call `area` by its address,
// and `into_other` jumps by a table into `other`, whose call of `area` it then makes. `straddles` reads a
// byte in one slot of the stack and eight bytes from there into the next.
//   gcc -O0 -g -nostdlib -static -fno-pie -no-pie -fno-stack-protector -fno-asynchronous-unwind-tables -Wl,--build-id=none -o found.elf found.c
typedef struct {
    int x;
    short y;
    char name[10];
} Point;
typedef int (*Measure)(Point *, short, char);

int area(Point *point, short scale, char extra) {
    return point->x * scale + point->y + extra;
}

int by_name(Point *point) {
    return area(point, 3, 'a') + 1;
}

int through_pointer(Point *point) {
    Measure measure = area;
    return measure(point, 4, 'b');
}

static const Measure measures[] = {area, area};

int through_table(long point) {
    return measures[1]((Point *)point, 5, 'c');
}

int into_other(Point *point, int which);
int straddles(void);

asm(".text\n"
    ".type other,@function\n"
    "other: pushq %rbx\n"
    "  testl %esi,%esi\n"
    "  jne 1f\n"
    "  xorl %eax,%eax\n"
    "  popq %rbx\n"
    "  ret\n"
    "1: movl $6,%esi\n"
    "  movl $100,%edx\n"
    "  call area\n"
    "  popq %rbx\n"
    "  ret\n"
    ".size other,.-other\n"
    ".type into_other,@function\n"
    "into_other: pushq %rbx\n"
    "  cmpl $1,%esi\n"
    "  ja 2f\n"
    "  movl %esi,%esi\n"
    "  jmp *cases(,%rsi,8)\n"
    "2: popq %rbx\n"
    "  ret\n"
    ".size into_other,.-into_other\n"
    ".type straddles,@function\n"
    "straddles: movzbl 9(%rsp),%eax\n"
    "  addq 12(%rsp),%rax\n"
    "  ret\n"
    ".size straddles,.-straddles\n"
    ".section .rodata\n"
    ".align 8\n"
    "cases: .quad 1b,2b\n"
    ".text");

int other(Point *point, int which);

void _start(void) {
    Point point = {1, 2, "x"};
    other(&point, by_name(&point));
    into_other(&point, through_pointer(&point) + through_table((long)&point));
    straddles();
    for (;;) {
    }
}
