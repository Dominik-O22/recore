//! Prototypes of well-known imported functions.
//!
//! The decompiler cannot see how many arguments an imported function takes, and a wrong guess
//! spreads to every caller. This small table covers the C runtime and the Win32 calls that turn
//! up in almost every binary, written by hand with the types that read best. Behind it are the
//! prototypes of Ghidra's type archives with types reduced to numbers, strings and pointers:
//! `data/win32.protos` from the 32-bit Windows archive, `data/clib.protos` from the 64-bit C
//! library archive (glibc and what Linux programs commonly link) and `data/macos.protos` from
//! the macOS archive. `ghidra/ExportPrototypes.java` writes those files. A kernel module's
//! imports are the Linux kernel's exports instead, which `data/kernel.protos` describes by the
//! kernel's version, made from kernels' BTF and older kernels' headers by
//! `data/kernel_protos.py`. A C++ import that none of them lists takes the parameters its mangled
//! name gives.

use std::collections::HashSet;

use anyhow::Result;

use recore::Image;
use recore::image::Format;

use crate::{Session, Target, mangled};

/// How many words of arguments a 32-bit `__stdcall` function pops, from its decorated name:
/// `_name@n` pops `n` bytes. A DLL that exports its functions so names them, and no table needs
/// to list them.
pub fn stdcall_words(name: &str) -> Option<usize> {
    let (base, bytes) = name.strip_prefix('_')?.rsplit_once('@')?;
    let identifier = base.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && base.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let digits = !bytes.is_empty() && bytes.bytes().all(|b| b.is_ascii_digit());
    let bytes: usize = bytes.parse().ok().filter(|_| identifier && digits)?;
    bytes.is_multiple_of(4).then_some(bytes / 4)
}

/// Types the tables are written in. `{ptr}` is the pointer-sized unsigned integer, and `{long}`
/// the size in bytes of C's `long`: 4 on Windows and on 32-bit targets, 8 elsewhere.
const TYPES: &[&str] = &[
    "typedef int4 int;",
    "typedef uint4 uint;",
    "typedef uint4 DWORD;",
    "typedef int4 BOOL;",
    "typedef {ptr} size_t;",
    "typedef int{long} long;",
    "typedef uint{long} ulong;",
    "typedef void *HANDLE;",
    "typedef wchar2 *wstr;",
];

/// The exported archives: one `<convention> <prototype>` per line, sorted by function name.
/// The kernel's has the versions a prototype holds for in place of a convention, `5.10-6.1` or
/// `6.12`, and a line for each prototype a function has had, oldest first.
const WINDOWS: &str = include_str!("../data/win32.protos");
const CLIB: &str = include_str!("../data/clib.protos");
const MACOS: &str = include_str!("../data/macos.protos");
const KERNEL: &str = include_str!("../data/kernel.protos");

/// Whose functions an image imports, which decides the archives that describe them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Platform {
    Windows,
    Linux,
    /// A Linux kernel module, which can call the kernel's functions and no library's, and the
    /// release of the kernel it was built for, if it says.
    LinuxKernel(Option<Release>),
    MacOs,
    /// A raw image, which imports nothing.
    Bare,
}

impl Platform {
    pub fn of(image: &Image) -> Platform {
        match image.format {
            Format::Pe => Platform::Windows,
            Format::Elf if image.kernel_module => Platform::LinuxKernel(built_for(image)),
            Format::Elf => Platform::Linux,
            Format::MachO => Platform::MacOs,
            Format::Raw => Platform::Bare,
        }
    }
}

/// A Linux version as a count of releases, so that 5.19 is next to 6.0: a major version has
/// about twenty.
type Release = u32;

/// The release `version` starts with, such as `6.1` or `6.1.99-android14`.
fn release(version: &str) -> Option<Release> {
    let (major, rest) = version.split_once('.')?;
    let minor = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    major.parse::<Release>().ok()?.checked_mul(20)?.checked_add(minor.parse().ok()?)
}

/// The release of the kernel a module was built for, from the `vermagic` in its `.modinfo`.
fn built_for(module: &Image) -> Option<Release> {
    let modinfo = module.sections.iter().find(|section| section.name == ".modinfo")?;
    let vermagic = modinfo.data.split(|&byte| byte == 0).find_map(|field| field.strip_prefix(b"vermagic="))?;
    release(std::str::from_utf8(vermagic).ok()?)
}

/// The archives that describe the imports of `platform`, the most trusted first.
fn archives(platform: Platform) -> &'static [&'static str] {
    match platform {
        Platform::Windows => &[WINDOWS],
        Platform::Linux => &[CLIB],
        Platform::LinuxKernel(_) => &[KERNEL],
        // The C library archive covers libraries the macOS one lacks, such as OpenSSL's newer
        // functions, and both describe the same C interface.
        Platform::MacOs => &[MACOS, CLIB],
        Platform::Bare => &[],
    }
}

/// The entry for a function in the archives of `platform`, as (convention, prototype); the
/// convention is `-` if unknown.
fn archived(platform: Platform, name: &str) -> Option<(&'static str, &'static str)> {
    if let Platform::LinuxKernel(built_for) = platform {
        return kernel(built_for, name).map(|(prototype, _)| ("-", prototype));
    }
    let mut found = archives(platform).iter().filter_map(|archive| entries(archive, name).next());
    let first = found.next()?;
    // The macOS headers declare some functions in the old style, without parameters, which the
    // archive records as taking none. Another archive that lists parameters knows better.
    if first.1.ends_with("(void)") {
        return Some(found.find(|later| !later.1.ends_with("(void)")).unwrap_or(first));
    }
    Some(first)
}

/// The prototype of a kernel function for a module built for the release `built_for`, and whether
/// its arguments are known to be that release's. The nearest release that has a line decides, the
/// older of two as near, and the newest for a module that does not say. The arguments are known
/// within the versions of the line, and assumed elsewhere if every line passes the same ones.
fn kernel(built_for: Option<Release>, name: &str) -> Option<(&'static str, bool)> {
    let lines: Vec<_> = entries(KERNEL, name).collect();
    let (_, newest) = *lines.last()?;
    let unchanged = lines.iter().all(|(_, prototype)| numbers(prototype).eq(numbers(newest)));
    let Some(built_for) = built_for else {
        return Some((newest, unchanged));
    };
    let distance = |versions: &str| {
        let (oldest, newest) = versions.split_once('-').unwrap_or((versions, versions));
        Some(release(oldest)?.saturating_sub(built_for) + built_for.saturating_sub(release(newest)?))
    };
    let (distance, prototype) = lines.into_iter().filter_map(|(versions, prototype)| Some((distance(versions)?, prototype))).min_by_key(|line| line.0)?;
    Some((prototype, unchanged || distance == 0))
}

/// The parameters of a prototype, each as its name if it is a number and as `None` if a pointer.
fn numbers(prototype: &str) -> impl Iterator<Item = Option<&str>> {
    let parameters = prototype.split_once('(').map_or("", |(_, parameters)| parameters);
    let pointer = |parameter: &str| parameter.contains('*') || parameter.starts_with("...");
    parameters.split(", ").map(move |parameter| parameter.rsplit(' ').next().filter(|_| !pointer(parameter)))
}

/// Whether the import `name` takes 64 bits in each of its parameters, if its prototype is known.
pub(crate) fn takes_whole(platform: Platform, name: &str) -> Option<impl Iterator<Item = bool>> {
    const NARROW: [&str; 10] = ["bool", "char", "int1", "uint1", "int2", "uint2", "int4", "uint4", "void", "..."];
    let (_, parameters) = archived(platform, name)?.1.split_once('(')?;
    let kind = |parameter: &'static str| parameter.split([' ', ')']).next().unwrap_or(parameter);
    Some(parameters.split(", ").map(move |parameter| parameter.contains('*') || !NARROW.contains(&kind(parameter))))
}

/// The lines of `archive` for a function. Found by bisecting the text, so that a session pays
/// for the imports it has and not for an index of all twenty thousand.
fn entries(archive: &'static str, name: &str) -> impl Iterator<Item = (&'static str, &'static str)> {
    let bytes = archive.as_bytes();
    let (mut low, mut high) = (0, bytes.len());
    while low < high {
        let middle = (low + high) / 2;
        let start = bytes[..middle].iter().rposition(|&byte| byte == b'\n').map_or(0, |at| at + 1);
        let end = bytes[start..].iter().position(|&byte| byte == b'\n').map_or(bytes.len(), |at| start + at);
        let listed = archive[start..end].split_once(' ').map_or("", |(_, prototype)| name_of(prototype));
        if listed < name { low = end + 1 } else { high = start }
    }
    let lines = archive.get(low..).unwrap_or_default().lines().filter_map(|line| line.split_once(' '));
    lines.take_while(move |(_, prototype)| name_of(prototype) == name)
}

/// C runtime functions, `__cdecl` on 32-bit Windows. These go before the archives on every
/// target, so they are written with the types that hold everywhere.
const C_RUNTIME: &[&str] = &[
    "void *memcpy(void *dst, void *src, size_t n)",
    "void *memmove(void *dst, void *src, size_t n)",
    "void *memset(void *dst, int value, size_t n)",
    "int memcmp(void *a, void *b, size_t n)",
    "void *memchr(void *s, int c, size_t n)",
    "void *malloc(size_t size)",
    "void *calloc(size_t count, size_t size)",
    "void *realloc(void *block, size_t size)",
    "void free(void *block)",
    "size_t strlen(char *s)",
    "char *strcpy(char *dst, char *src)",
    "char *strncpy(char *dst, char *src, size_t n)",
    "char *strcat(char *dst, char *src)",
    "char *strncat(char *dst, char *src, size_t n)",
    "int strcmp(char *a, char *b)",
    "int strncmp(char *a, char *b, size_t n)",
    "char *strchr(char *s, int c)",
    "char *strrchr(char *s, int c)",
    "char *strstr(char *s, char *needle)",
    "char *strdup(char *s)",
    "char *_strdup(char *s)",
    "int _stricmp(char *a, char *b)",
    "int strcasecmp(char *a, char *b)",
    "size_t wcslen(wstr s)",
    "wstr wcscpy(wstr dst, wstr src)",
    "int wcscmp(wstr a, wstr b)",
    "int atoi(char *s)",
    "long strtol(char *s, char **end, int base)",
    "ulong strtoul(char *s, char **end, int base)",
    "int printf(char *format, ...)",
    "int sprintf(char *dst, char *format, ...)",
    "int snprintf(char *dst, size_t n, char *format, ...)",
    "int fprintf(void *stream, char *format, ...)",
    "int puts(char *s)",
    "int fputs(char *s, void *stream)",
    "int putchar(int c)",
    "void *fopen(char *path, char *mode)",
    "int fclose(void *stream)",
    "size_t fread(void *dst, size_t size, size_t count, void *stream)",
    "size_t fwrite(void *src, size_t size, size_t count, void *stream)",
    "char *fgets(char *dst, int n, void *stream)",
    "int fflush(void *stream)",
    "char *getenv(char *name)",
    "void exit(int status)",
    "void abort(void)",
    "void qsort(void *base, size_t count, size_t size, void *compare)",
    // The macOS archive lost the handler of this one.
    "void *signal(int sig, void *handler)",
];

/// What glibc's headers turn calls into when a program is built with `_FORTIFY_SOURCE` or for
/// C99: the checked and the C99 variants, which no archive lists.
const GLIBC: &[&str] = &[
    "void __stack_chk_fail(void)",
    "int *__errno_location(void)",
    "int __cxa_atexit(void *function, void *argument, void *dso)",
    "void __cxa_finalize(void *dso)",
    "void __assert_fail(char *assertion, char *file, uint line, char *function)",
    "void *__memcpy_chk(void *dst, void *src, size_t n, size_t dstlen)",
    "void *__memmove_chk(void *dst, void *src, size_t n, size_t dstlen)",
    "void *__memset_chk(void *dst, int value, size_t n, size_t dstlen)",
    "char *__strcpy_chk(char *dst, char *src, size_t dstlen)",
    "char *__strncpy_chk(char *dst, char *src, size_t n, size_t dstlen)",
    "char *__strcat_chk(char *dst, char *src, size_t dstlen)",
    "char *__strncat_chk(char *dst, char *src, size_t n, size_t dstlen)",
    "char *__stpcpy_chk(char *dst, char *src, size_t dstlen)",
    "int __printf_chk(int flag, char *format, ...)",
    "int __fprintf_chk(void *stream, int flag, char *format, ...)",
    "int __dprintf_chk(int fd, int flag, char *format, ...)",
    "int __sprintf_chk(char *dst, int flag, size_t dstlen, char *format, ...)",
    "int __snprintf_chk(char *dst, size_t n, int flag, size_t dstlen, char *format, ...)",
    "int __vprintf_chk(int flag, char *format, void *arguments)",
    "int __vfprintf_chk(void *stream, int flag, char *format, void *arguments)",
    "int __vsprintf_chk(char *dst, int flag, size_t dstlen, char *format, void *arguments)",
    "int __vsnprintf_chk(char *dst, size_t n, int flag, size_t dstlen, char *format, void *arguments)",
    "int __asprintf_chk(char **result, int flag, char *format, ...)",
    "int __vasprintf_chk(char **result, int flag, char *format, void *arguments)",
    "void __syslog_chk(int priority, int flag, char *format, ...)",
    "char *__fgets_chk(char *dst, size_t dstlen, int n, void *stream)",
    "size_t __fread_chk(void *dst, size_t dstlen, size_t size, size_t count, void *stream)",
    "long __read_chk(int fd, void *dst, size_t n, size_t dstlen)",
    "long __readlink_chk(char *path, char *dst, size_t n, size_t dstlen)",
    "char *__realpath_chk(char *path, char *resolved, size_t resolvedlen)",
    "char *__getcwd_chk(char *dst, size_t n, size_t dstlen)",
    "void __longjmp_chk(void *environment, int value)",
    "int __isoc99_scanf(char *format, ...)",
    "int __isoc99_sscanf(char *s, char *format, ...)",
    "int __isoc99_fscanf(void *stream, char *format, ...)",
    "int __isoc23_scanf(char *format, ...)",
    "int __isoc23_sscanf(char *s, char *format, ...)",
    "int __isoc23_fscanf(void *stream, char *format, ...)",
    "long __isoc23_strtol(char *s, char **end, int base)",
    "ulong __isoc23_strtoul(char *s, char **end, int base)",
    "int8 __isoc23_strtoll(char *s, char **end, int base)",
    "uint8 __isoc23_strtoull(char *s, char **end, int base)",
    "int8 __isoc23_strtoimax(char *s, char **end, int base)",
    "uint8 __isoc23_strtoumax(char *s, char **end, int base)",
    "void __explicit_bzero_chk(void *dst, size_t n, size_t dstlen)",
    // What a 32-bit program built with a 64-bit `time_t`, as Debian's are, calls in place of
    // the functions that take or return a time.
    "int __stat64_time64(char *path, void *buf)",
    "int __lstat64_time64(char *path, void *buf)",
    "int __fstat64_time64(int fd, void *buf)",
    "int __fstatat64_time64(int dirfd, char *path, void *buf, int flags)",
    "int __fcntl_time64(int fd, int command, ...)",
    "int __ioctl_time64(int fd, ulong request, ...)",
    "int __gettimeofday64(void *tv, void *tz)",
    "int __clock_gettime64(int clock, void *ts)",
    "int __nanosleep64(void *request, void *remaining)",
    "int8 __time64(int8 *t)",
    "void *__localtime64(int8 *t)",
    "void *__localtime64_r(int8 *t, void *tm)",
    "void *__gmtime64(int8 *t)",
    "void *__gmtime64_r(int8 *t, void *tm)",
    "char *__ctime64(int8 *t)",
    "char *__ctime64_r(int8 *t, char *buf)",
    "int8 __mktime64(void *tm)",
    "int8 __timegm64(void *tm)",
    "int __utime64(char *path, void *times)",
    "int __utimes64(char *path, void *times)",
    "int __futimens64(int fd, void *times)",
    "int __utimensat64(int dirfd, char *path, void *times, int flags)",
    "int __select64(int n, void *read, void *write, void *except, void *timeout)",
    "int __ppoll64(void *fds, ulong n, void *timeout, void *sigmask)",
    "int __setsockopt64(int fd, int level, int name, void *value, uint length)",
    "int __getsockopt64(int fd, int level, int name, void *value, uint *length)",
    // Functions glibc took from the BSDs after the archive was made.
    "void *reallocarray(void *block, size_t count, size_t size)",
    "size_t strlcpy(char *dst, char *src, size_t n)",
    "size_t strlcat(char *dst, char *src, size_t n)",
    "void arc4random_buf(void *buf, size_t n)",
    "uint arc4random(void)",
    "uint arc4random_uniform(uint bound)",
    "int pipe(int *fds)",
    "int pipe2(int *fds, int flags)",
];

/// What compilers call on a program's behalf, and what no archive lists: the C++, Objective-C
/// and Swift runtimes under their link names, and the message catalogue.
const RUNTIME: &[&str] = &[
    "void *_Znwm(size_t size)",
    "void *_Znam(size_t size)",
    "void *_Znwj(size_t size)",
    "void *_Znaj(size_t size)",
    "void _ZdlPv(void *block)",
    "void _ZdaPv(void *block)",
    "void _ZdlPvm(void *block, size_t size)",
    "void _ZdaPvm(void *block, size_t size)",
    "void _ZdlPvj(void *block, size_t size)",
    "void _ZdaPvj(void *block, size_t size)",
    "void _Unwind_Resume(void *exception)",
    "void *__cxa_allocate_exception(size_t size)",
    "void __cxa_free_exception(void *exception)",
    "void __cxa_throw(void *exception, void *type, void *destructor)",
    "void *__cxa_begin_catch(void *exception)",
    "void __cxa_end_catch(void)",
    "void __cxa_rethrow(void)",
    "int __cxa_guard_acquire(void *guard)",
    "void __cxa_guard_release(void *guard)",
    "void __cxa_guard_abort(void *guard)",
    "void __cxa_pure_virtual(void)",
    "void __cxa_end_cleanup(void)",
    "void __cxa_call_terminate(void *exception)",
    "void __cxa_throw_bad_array_new_length(void)",
    "void *__dynamic_cast(void *object, void *source, void *target, long hint)",
    "void _ZSt17__throw_bad_allocv(void)",
    "void _ZSt28__throw_bad_array_new_lengthv(void)",
    "void _ZSt20__throw_length_errorPKc(char *what)",
    "void _ZSt19__throw_logic_errorPKc(char *what)",
    "void _ZSt20__throw_out_of_rangePKc(char *what)",
    "void _ZSt24__throw_out_of_range_fmtPKcz(char *format, ...)",
    "void _ZSt21__glibcxx_assert_failPKciS0_S0_(char *file, int line, char *function, char *condition)",
    "char *gettext(char *id)",
    "char *dgettext(char *domain, char *id)",
    "char *dcgettext(char *domain, char *id, int category)",
    "char *ngettext(char *id, char *plural, ulong n)",
    "char *dcngettext(char *domain, char *id, char *plural, ulong n, int category)",
    "char *libintl_gettext(char *id)",
    "char *libintl_dgettext(char *domain, char *id)",
    "char *libintl_dcgettext(char *domain, char *id, int category)",
    "char *libintl_ngettext(char *id, char *plural, ulong n)",
    // The run-time helpers of 32-bit ARM's EABI. They pass floating-point values in integer
    // registers whatever the convention for other functions, so these give them as bits.
    "int __aeabi_atexit(void *object, void *destructor, void *dso)",
    "void *__aeabi_read_tp(void)",
    "int __aeabi_idiv(int n, int d)",
    "uint __aeabi_uidiv(uint n, uint d)",
    "int8 __aeabi_idivmod(int n, int d)",
    "uint8 __aeabi_uidivmod(uint n, uint d)",
    // These two return the remainder in R2:R3 as well, where no convention returns a value.
    "int8 __aeabi_ldivmod(int8 n, int8 d)",
    "uint8 __aeabi_uldivmod(uint8 n, uint8 d)",
    "int8 __aeabi_lmul(int8 a, int8 b)",
    "int8 __aeabi_llsl(int8 value, int shift)",
    "int8 __aeabi_llsr(int8 value, int shift)",
    "int8 __aeabi_lasr(int8 value, int shift)",
    "void __aeabi_memcpy(void *dst, void *src, size_t n)",
    "void __aeabi_memcpy4(void *dst, void *src, size_t n)",
    "void __aeabi_memcpy8(void *dst, void *src, size_t n)",
    "void __aeabi_memmove(void *dst, void *src, size_t n)",
    "void __aeabi_memmove4(void *dst, void *src, size_t n)",
    "void __aeabi_memmove8(void *dst, void *src, size_t n)",
    "void __aeabi_memset(void *dst, size_t n, int value)",
    "void __aeabi_memset4(void *dst, size_t n, int value)",
    "void __aeabi_memset8(void *dst, size_t n, int value)",
    "void __aeabi_memclr(void *dst, size_t n)",
    "void __aeabi_memclr4(void *dst, size_t n)",
    "void __aeabi_memclr8(void *dst, size_t n)",
    "uint8 __aeabi_dadd(uint8 a, uint8 b)",
    "uint8 __aeabi_dsub(uint8 a, uint8 b)",
    "uint8 __aeabi_drsub(uint8 a, uint8 b)",
    "uint8 __aeabi_dmul(uint8 a, uint8 b)",
    "uint8 __aeabi_ddiv(uint8 a, uint8 b)",
    "uint8 __aeabi_dneg(uint8 a)",
    "int __aeabi_dcmpeq(uint8 a, uint8 b)",
    "int __aeabi_dcmplt(uint8 a, uint8 b)",
    "int __aeabi_dcmple(uint8 a, uint8 b)",
    "int __aeabi_dcmpge(uint8 a, uint8 b)",
    "int __aeabi_dcmpgt(uint8 a, uint8 b)",
    "int __aeabi_dcmpun(uint8 a, uint8 b)",
    "void __aeabi_cdcmpeq(uint8 a, uint8 b)",
    "void __aeabi_cdcmple(uint8 a, uint8 b)",
    "void __aeabi_cdrcmple(uint8 a, uint8 b)",
    "uint __aeabi_fadd(uint a, uint b)",
    "uint __aeabi_fsub(uint a, uint b)",
    "uint __aeabi_frsub(uint a, uint b)",
    "uint __aeabi_fmul(uint a, uint b)",
    "uint __aeabi_fdiv(uint a, uint b)",
    "uint __aeabi_fneg(uint a)",
    "int __aeabi_fcmpeq(uint a, uint b)",
    "int __aeabi_fcmplt(uint a, uint b)",
    "int __aeabi_fcmple(uint a, uint b)",
    "int __aeabi_fcmpge(uint a, uint b)",
    "int __aeabi_fcmpgt(uint a, uint b)",
    "int __aeabi_fcmpun(uint a, uint b)",
    "void __aeabi_cfcmpeq(uint a, uint b)",
    "void __aeabi_cfcmple(uint a, uint b)",
    "void __aeabi_cfrcmple(uint a, uint b)",
    "int __aeabi_d2iz(uint8 a)",
    "uint __aeabi_d2uiz(uint8 a)",
    "int8 __aeabi_d2lz(uint8 a)",
    "uint8 __aeabi_d2ulz(uint8 a)",
    "uint __aeabi_d2f(uint8 a)",
    "int __aeabi_f2iz(uint a)",
    "uint __aeabi_f2uiz(uint a)",
    "int8 __aeabi_f2lz(uint a)",
    "uint8 __aeabi_f2ulz(uint a)",
    "uint8 __aeabi_f2d(uint a)",
    "uint8 __aeabi_i2d(int a)",
    "uint8 __aeabi_ui2d(uint a)",
    "uint8 __aeabi_l2d(int8 a)",
    "uint8 __aeabi_ul2d(uint8 a)",
    "uint __aeabi_i2f(int a)",
    "uint __aeabi_ui2f(uint a)",
    "uint __aeabi_l2f(int8 a)",
    "uint __aeabi_ul2f(uint8 a)",
    "void *objc_retain(void *object)",
    "void objc_release(void *object)",
    "void *objc_autorelease(void *object)",
    "void *objc_retainAutoreleasedReturnValue(void *object)",
    "void *objc_autoreleaseReturnValue(void *object)",
    "void *swift_retain(void *object)",
    "void swift_release(void *object)",
    "void *swift_bridgeObjectRetain(void *object)",
    "void swift_bridgeObjectRelease(void *object)",
    "void *swift_allocObject(void *metadata, size_t size, size_t alignment)",
    "void swift_beginAccess(void *address, void *buffer, size_t flags, void *pc)",
    "void swift_endAccess(void *buffer)",
    "void swift_once(void *predicate, void *function, void *context)",
    "bool swift_isUniquelyReferenced_nonNull_native(void *object)",
];

/// Win32 functions, `__stdcall` on 32-bit Windows.
const WIN32: &[&str] = &[
    "HANDLE CreateFileA(char *name, DWORD access, DWORD share, void *security, DWORD disposition, DWORD flags, HANDLE template)",
    "HANDLE CreateFileW(wstr name, DWORD access, DWORD share, void *security, DWORD disposition, DWORD flags, HANDLE template)",
    "BOOL ReadFile(HANDLE file, void *buffer, DWORD size, DWORD *read, void *overlapped)",
    "BOOL WriteFile(HANDLE file, void *buffer, DWORD size, DWORD *written, void *overlapped)",
    "BOOL CloseHandle(HANDLE handle)",
    "DWORD GetLastError(void)",
    "void SetLastError(DWORD error)",
    "DWORD GetFileSize(HANDLE file, DWORD *high)",
    "DWORD SetFilePointer(HANDLE file, int4 distance, int4 *high, DWORD method)",
    "BOOL DeleteFileA(char *name)",
    "BOOL DeleteFileW(wstr name)",
    "HANDLE GetProcessHeap(void)",
    "void *HeapAlloc(HANDLE heap, DWORD flags, size_t size)",
    "void *HeapReAlloc(HANDLE heap, DWORD flags, void *block, size_t size)",
    "BOOL HeapFree(HANDLE heap, DWORD flags, void *block)",
    "void *VirtualAlloc(void *address, size_t size, DWORD type, DWORD protect)",
    "BOOL VirtualFree(void *address, size_t size, DWORD type)",
    "BOOL VirtualProtect(void *address, size_t size, DWORD protect, DWORD *old)",
    "void *LocalAlloc(uint flags, size_t size)",
    "void *LocalFree(void *block)",
    "HANDLE LoadLibraryA(char *name)",
    "HANDLE LoadLibraryW(wstr name)",
    "HANDLE LoadLibraryExW(wstr name, HANDLE file, DWORD flags)",
    "BOOL FreeLibrary(HANDLE module)",
    "void *GetProcAddress(HANDLE module, char *name)",
    "HANDLE GetModuleHandleA(char *name)",
    "HANDLE GetModuleHandleW(wstr name)",
    "DWORD GetModuleFileNameA(HANDLE module, char *name, DWORD size)",
    "DWORD GetModuleFileNameW(HANDLE module, wstr name, DWORD size)",
    "HANDLE GetCurrentProcess(void)",
    "DWORD GetCurrentProcessId(void)",
    "DWORD GetCurrentThreadId(void)",
    "void ExitProcess(uint status)",
    "BOOL TerminateProcess(HANDLE process, uint status)",
    "void Sleep(DWORD milliseconds)",
    "DWORD GetTickCount(void)",
    "DWORD WaitForSingleObject(HANDLE handle, DWORD milliseconds)",
    "void EnterCriticalSection(void *section)",
    "void LeaveCriticalSection(void *section)",
    "void InitializeCriticalSection(void *section)",
    "void DeleteCriticalSection(void *section)",
    "DWORD TlsAlloc(void)",
    "void *TlsGetValue(DWORD index)",
    "BOOL TlsSetValue(DWORD index, void *value)",
    "BOOL TlsFree(DWORD index)",
    "void OutputDebugStringA(char *text)",
    "void OutputDebugStringW(wstr text)",
    "int MultiByteToWideChar(uint codepage, DWORD flags, char *src, int srclen, wstr dst, int dstlen)",
    "int WideCharToMultiByte(uint codepage, DWORD flags, wstr src, int srclen, char *dst, int dstlen, char *fallback, BOOL *used)",
    "int lstrlenA(char *s)",
    "int lstrlenW(wstr s)",
    "int MessageBoxA(HANDLE window, char *text, char *caption, uint type)",
    "int4 RegOpenKeyExA(HANDLE key, char *subkey, DWORD options, DWORD access, HANDLE *result)",
    "int4 RegQueryValueExA(HANDLE key, char *name, DWORD *reserved, DWORD *type, void *data, DWORD *size)",
    "int4 RegCloseKey(HANDLE key)",
    "BOOL CryptAcquireContextA(HANDLE *provider, char *container, char *name, DWORD type, DWORD flags)",
    "BOOL CryptAcquireContextW(HANDLE *provider, wstr container, wstr name, DWORD type, DWORD flags)",
    "BOOL CryptReleaseContext(HANDLE provider, DWORD flags)",
    "BOOL CryptGenRandom(HANDLE provider, DWORD size, void *buffer)",
    "BOOL CryptCreateHash(HANDLE provider, uint algorithm, HANDLE key, DWORD flags, HANDLE *hash)",
    "BOOL CryptHashData(HANDLE hash, void *data, DWORD size, DWORD flags)",
    "BOOL CryptGetHashParam(HANDLE hash, DWORD param, void *data, DWORD *size, DWORD flags)",
    "BOOL CryptDestroyHash(HANDLE hash)",
    "BOOL CryptDeriveKey(HANDLE provider, uint algorithm, HANDLE hash, DWORD flags, HANDLE *key)",
    "BOOL CryptImportKey(HANDLE provider, void *blob, DWORD size, HANDLE pubkey, DWORD flags, HANDLE *key)",
    "BOOL CryptExportKey(HANDLE key, HANDLE expkey, DWORD type, DWORD flags, void *blob, DWORD *size)",
    "BOOL CryptSetKeyParam(HANDLE key, DWORD param, void *data, DWORD flags)",
    "BOOL CryptEncrypt(HANDLE key, HANDLE hash, BOOL final, DWORD flags, void *data, DWORD *size, DWORD capacity)",
    "BOOL CryptDecrypt(HANDLE key, HANDLE hash, BOOL final, DWORD flags, void *data, DWORD *size)",
    "BOOL CryptDestroyKey(HANDLE key)",
    // DirectX's entry points. Everything else DirectX does goes through the objects these create.
    "int4 DirectDrawCreate(void *guid, void *ddraw, void *outer)",
    "int4 DirectDrawCreateEx(void *guid, void *ddraw, void *iid, void *outer)",
    "int4 DirectDrawCreateClipper(DWORD flags, void *clipper, void *outer)",
    "int4 DirectDrawEnumerateA(void *callback, void *context)",
    "int4 DirectDrawEnumerateW(void *callback, void *context)",
    "int4 DirectDrawEnumerateExA(void *callback, void *context, DWORD flags)",
    "int4 DirectDrawEnumerateExW(void *callback, void *context, DWORD flags)",
    "int4 DirectInputCreateA(HANDLE instance, DWORD version, void *input, void *outer)",
    "int4 DirectInputCreateW(HANDLE instance, DWORD version, void *input, void *outer)",
    "int4 DirectInputCreateEx(HANDLE instance, DWORD version, void *iid, void *input, void *outer)",
    "int4 DirectInput8Create(HANDLE instance, DWORD version, void *iid, void *input, void *outer)",
    "int4 DirectSoundCreate(void *guid, void *sound, void *outer)",
    "int4 DirectSoundCreate8(void *guid, void *sound, void *outer)",
    "int4 DirectSoundEnumerateA(void *callback, void *context)",
    "int4 DirectSoundEnumerateW(void *callback, void *context)",
    "int4 DirectSoundCaptureCreate(void *guid, void *capture, void *outer)",
    "int4 DirectSoundCaptureCreate8(void *guid, void *capture, void *outer)",
    "int4 DirectSoundCaptureEnumerateA(void *callback, void *context)",
    "int4 DirectSoundCaptureEnumerateW(void *callback, void *context)",
    "void *Direct3DCreate8(uint sdk)",
    "void *Direct3DCreate9(uint sdk)",
    "int4 Direct3DCreate9Ex(uint sdk, void *d3d)",
    "int4 DirectPlayCreate(void *guid, void *play, void *outer)",
    "int4 DirectPlayEnumerateA(void *callback, void *context)",
    "int4 DirectPlayEnumerateW(void *callback, void *context)",
];

/// The declaration [`declare`] makes on `target` for an archive entry.
fn declaration(target: Target, convention: &str, prototype: &str) -> String {
    // Only 32-bit Windows has more than one convention to choose from.
    let convention = if target == Target::X86Windows && convention != "-" { format!("__{convention} ") } else { String::new() };
    format!("extern {convention}{prototype};")
}

/// Every prototype of the first archive for `platform` by function name, as the declaration
/// [`declare`] would make for it on `target`. A kernel function that changed has several.
pub fn archive_declarations(target: Target, platform: Platform) -> impl Iterator<Item = (&'static str, String)> {
    let entries = archives(platform)[0].lines().filter_map(|line| line.split_once(' '));
    entries.map(move |(convention, prototype)| (name_of(prototype), declaration(target, convention, prototype)))
}

/// Every function the tables written by hand have a prototype for.
pub fn known() -> impl Iterator<Item = &'static str> {
    C_RUNTIME.iter().chain(WIN32).chain(GLIBC).chain(RUNTIME).map(|prototype| name_of(prototype))
}

/// Where [`declare`] takes the prototype of the import `name` of `platform` from:
/// `table` for the C runtime and Win32 ones written by hand, `added table` for the glibc and
/// language runtime ones, `archive`, `mangled name` for a C++ function whose name says what it
/// takes, or `None` if it has none. A mangled name counts as it would on x86-64, so this also
/// names the ones that 32-bit ARM and Windows leave undeclared.
pub fn source(platform: Platform, name: &str) -> Option<&'static str> {
    let listed = |table: &[&str]| table.iter().any(|prototype| name_of(prototype) == name);
    if listed(C_RUNTIME) || listed(WIN32) {
        Some("table")
    } else if listed(GLIBC) || listed(RUNTIME) {
        Some("added table")
    } else {
        archived(platform, name).map(|_| "archive").or_else(|| (!mangled::declarations(&[name], Target::X86_64Gcc).is_empty()).then_some("mangled name"))
    }
}

/// Whether the parameter names [`declare`] gives the import `name` hold for `platform`: not those
/// of a kernel function whose arguments are not known to be those of the kernel the module was
/// built for.
fn explains(platform: Platform, name: &str) -> bool {
    match platform {
        Platform::LinuxKernel(built_for) => kernel(built_for, name).is_none_or(|(_, known)| known),
        _ => true,
    }
}

/// The function name in a prototype: the identifier before the parameter list.
fn name_of(prototype: &str) -> &str {
    let head = prototype.split('(').next().unwrap_or(prototype);
    head.rsplit([' ', '*']).next().unwrap_or(head)
}

/// Gives every import in `imports` that the tables or the archives of `platform` know its
/// prototype. The imports must already be declared in the session.
pub fn declare<'a>(session: &mut Session, target: Target, platform: Platform, imports: impl Iterator<Item = &'a str>) -> Result<()> {
    let imports: Vec<&str> = imports.collect();
    let mut wanted: HashSet<&str> = imports.iter().copied().collect();
    let pointer = if target.pointer_bytes() == 4 { "uint4" } else { "uint8" };
    let long = if platform == Platform::Windows || target.pointer_bytes() == 4 { "4" } else { "8" };
    for declaration in TYPES {
        session.declare(&declaration.replace("{ptr}", pointer).replace("{long}", long))?;
    }
    // Every reader of C knows which argument of `memset` is which.
    let runtime = C_RUNTIME.iter().map(|prototype| name_of(prototype));
    for name in runtime.chain(imports.iter().copied().filter(|name| !explains(platform, name))) {
        session.leave_unexplained(name)?;
    }
    // Only 32-bit Windows has more than one convention to choose from.
    let windows32 = target == Target::X86Windows;
    let conventions = if windows32 { ["__cdecl ", "__stdcall "] } else { ["", ""] };
    for (table, convention) in [C_RUNTIME, WIN32, GLIBC, RUNTIME].into_iter().zip([conventions[0], conventions[1], "", ""]) {
        for prototype in table.iter().filter(|p| wanted.remove(name_of(p))) {
            session.declare(&format!("extern {convention}{prototype};"))?;
            if windows32 && convention == conventions[1] {
                session.pops_its_arguments(name_of(prototype))?;
            }
        }
    }
    let mut wanted: Vec<&str> = wanted.into_iter().collect();
    wanted.sort_unstable();
    let mut unknown = Vec::new();
    for name in wanted {
        let Some((convention, prototype)) = archived(platform, name) else {
            unknown.push(name);
            continue;
        };
        // One prototype the parser rejects must not cost the session the rest.
        if session.declare(&declaration(target, convention, prototype)).is_ok() && windows32 && matches!(convention, "stdcall" | "fastcall") {
            session.pops_its_arguments(name_of(prototype))?;
        }
    }
    for (name, declaration) in mangled::declarations(&imports, target) {
        if unknown.binary_search(&name).is_ok() && session.declare(&declaration).is_ok() {
            session.open_return(name)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Platform, archived, explains, release, stdcall_words};

    #[test]
    fn a_decorated_stdcall_name_gives_the_words_it_pops() {
        let names = ["_AIL_startup@0", "_AIL_set_sample_volume@8", "?_Throw_C_error@std@@YAXH@Z", "@fastcall@8", "_odd@6", "_name@", "GetTickCount"];
        let words: Vec<Option<usize>> = names.iter().map(|name| stdcall_words(name)).collect();
        assert_eq!(words, [Some(0), Some(2), None, None, None, None, None]);
    }

    /// `bio_alloc_bioset` changed by 5.15, in a width, and by 6.1. `memdup_user` never did, only
    /// the name of `kfree`'s pointer did, and 6.12 no longer exports `__alloc_percpu`.
    #[test]
    fn a_kernel_function_takes_the_prototype_of_the_nearest_release_and_is_explained_where_its_arguments_are_known() {
        let of = |version: Option<&str>, name| {
            let platform = Platform::LinuxKernel(version.map(|version| release(version).unwrap()));
            let (_, prototype) = archived(platform, name).unwrap();
            (prototype.split_once('(').unwrap().1, explains(platform, name))
        };
        let [v5_10, v5_15, v6_1] = ["uint4 gfp_mask, uint4 nr_iovecs, void *bs)", "uint4 gfp_mask, uint2 nr_iovecs, void *bs)", "void *bdev, uint2 nr_vecs, uint4 opf, uint4 gfp_mask, void *bs)"];
        let versions = ["4.19.294-g1", "5.4", "5.10.198-android13", "5.12", "5.13", "5.15.178", "5.18", "5.19", "6.1.99", "6.6", "6.12.107+deb13-amd64", "6.18"];
        let found = versions.map(|version| of(Some(version), "bio_alloc_bioset"));
        let known = [(v5_10, false), (v5_10, false), (v5_10, true), (v5_10, false), (v5_15, false), (v5_15, true), (v5_15, false), (v6_1, false), (v6_1, true), (v6_1, true), (v6_1, true), (v6_1, false)];
        assert_eq!(found, known);
        assert_eq!(of(None, "bio_alloc_bioset"), (v6_1, false));

        for name in ["memdup_user", "kfree", "__alloc_percpu"] {
            assert_eq!([Some("4.4"), Some("5.10"), Some("6.12"), None].map(|version| of(version, name).1), [true; 4], "{name}");
        }
    }

    /// Without a version, a name keeps being explained where only a pointer's name or a width
    /// changed, and not where a number moved.
    #[test]
    fn a_module_that_names_no_kernel_is_explained_what_every_kernel_agrees_on() {
        let numbers = |prototype| super::numbers(prototype).collect::<Vec<_>>();
        assert_eq!(numbers("void f(void *a, uint4 n, ...)"), numbers("int4 f(char *b, uint8 n, ...)"));
        assert_ne!(numbers("void f(void *a, uint4 n)"), numbers("void f(uint4 n, void *a)"));
        assert_ne!(numbers("void f(void)"), numbers("void f(void *a)"));
    }
}
