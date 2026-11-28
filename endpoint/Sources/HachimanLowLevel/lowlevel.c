#include "hachiman_lowlevel.h"
#include <dlfcn.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach-o/dyld_images.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif

#define HM_CS_OPS_STATUS 0

#if defined(__arm64__) || defined(__aarch64__)
/* Darwin arm64: number in x16, args in x0..x3, `svc #0x80`; carry set => x0 holds errno. */
static long hm_svc4(long n, long a0, long a1, long a2, long a3) {
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x16 __asm__("x16") = n;
    long failed;
    __asm__ volatile("svc #0x80\n\tcset %1, cs" : "+r"(x0), "=r"(failed) : "r"(x1), "r"(x2), "r"(x3), "r"(x16) : "memory", "cc");
    return failed ? -x0 : x0;
}
#else
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <errno.h>
static long hm_svc4(long n, long a0, long a1, long a2, long a3) {
    long r = syscall((int)n, a0, a1, a2, a3);
    return r < 0 ? -errno : r;
}
#pragma clang diagnostic pop
#endif

int hm_raw_access(const char *path) { return (int)hm_svc4(SYS_access, (long)path, F_OK, 0, 0); }

int hm_raw_create_probe(const char *path) {
    long fd = hm_svc4(SYS_open, (long)path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600, 0);
    if (fd < 0) return (int)fd;
    hm_svc4(SYS_close, fd, 0, 0, 0);
    hm_svc4(SYS_unlink, (long)path, 0, 0, 0);
    return 0;
}

int hm_raw_csops_status(int pid, uint32_t *flags) {
    return (int)hm_svc4(SYS_csops, pid, HM_CS_OPS_STATUS, (long)flags, sizeof(uint32_t));
}

int hm_raw_image_paths(char *buf, size_t max, size_t len) {
    struct task_dyld_info info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&info, &count) != KERN_SUCCESS) return -1;
    const struct dyld_all_image_infos *all = (const struct dyld_all_image_infos *)(uintptr_t)info.all_image_info_addr;
    if (!all || !all->infoArray) return -1;
    uint32_t n = all->infoArrayCount;
    for (uint32_t i = 0; i < n && i < max; i++) {
        const char *p = all->infoArray[i].imageFilePath;
        char *dst = buf + (size_t)i * len;
        if (p) { strncpy(dst, p, len - 1); dst[len - 1] = 0; } else { dst[0] = 0; }
    }
    return (int)n;
}

static const void *hm_strip(const void *p) {
#if __has_feature(ptrauth_calls)
    return ptrauth_strip(p, ptrauth_key_asia);
#else
    return p;
#endif
}

int hm_syscall_wrapper_intact(const char *name) {
#if defined(__arm64__) || defined(__aarch64__)
    const void *fn = dlsym(RTLD_DEFAULT, name);
    if (!fn) return -1;
    uint32_t first;
    memcpy(&first, hm_strip(fn), sizeof first);
    /* MOVZ X16, #imm16 : 1101 0010 100x xxxx xxxx xxxx xxx1 0000 */
    return (first & 0xFFE0001F) == 0xD2800010 ? 1 : 0;
#else
    (void)name;
    return -1;
#endif
}

int hm_symbol_in_image(const char *name, const char *suffix) {
    const void *fn = dlsym(RTLD_DEFAULT, name);
    if (!fn) return -1;
    Dl_info di;
    if (!dladdr(hm_strip(fn), &di) || !di.dli_fname) return 0;
    size_t a = strlen(di.dli_fname), b = strlen(suffix);
    return a >= b && strcmp(di.dli_fname + a - b, suffix) == 0 ? 1 : 0;
}
