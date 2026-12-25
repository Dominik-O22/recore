// The source of letters.so: `wide` and `narrow` print the same bytes as text of two types of character.
//   gcc -O2 -shared -nostdlib -fPIC -fno-asynchronous-unwind-tables -fno-inline -Wl,--build-id=none -o letters.so letters.c && strip letters.so
int fputws(const __WCHAR_TYPE__ *text, void *file);
int puts(const char *text);

static const char letters[] __attribute__((aligned(4))) = "hello world";

void wide(void *file) {
    fputws((const __WCHAR_TYPE__ *)letters, file);
}

void narrow(void) {
    puts(letters);
}
