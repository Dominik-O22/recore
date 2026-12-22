// A program that keeps its symbol table, linked from this file compiled twice. build-named.sh.
#ifdef SECOND
int counter = 3;
static __attribute__((noinline)) int helper(int x) { return x * 7 - counter; }
int second(int x) { return helper(x) + helper(x + 1); }
#else
extern int counter;
int second(int x);
const char *volatile said;
static __attribute__((noinline)) int helper(int x) { said = __func__; return x * 3 + counter; }
int visible(int x) { return x ^ 0x55; }
int __visible(int x) __attribute__((alias("visible")));
void _start(void) {
  counter = helper(1) + second(2) + visible(3);
  for (;;) __asm__ volatile("spot:");
}
#endif
