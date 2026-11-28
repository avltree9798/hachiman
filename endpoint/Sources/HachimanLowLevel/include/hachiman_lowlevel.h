#ifndef HACHIMAN_LOWLEVEL_H
#define HACHIMAN_LOWLEVEL_H
#include <stdint.h>
#include <stddef.h>

/* Integrity probes that do not go through hookable libc/dyld entry points.
   All return negative errno on failure (never touch errno), >= 0 on success. */

/* access(path, F_OK) via a direct supervisor call. */
int hm_raw_access(const char *path);
/* open(path, O_WRONLY|O_CREAT|O_EXCL, 0600) then close + unlink, all direct. 0 = created (sandbox broken). */
int hm_raw_create_probe(const char *path);
/* csops(pid, CS_OPS_STATUS) via a direct call; writes the code-signing flags. */
int hm_raw_csops_status(int pid, uint32_t *flags);

/* Images loaded in this process, read from dyld_all_image_infos (not the hookable dyld API).
   Writes up to `max` NUL-terminated paths of at most `len` bytes each; returns the total image count. */
int hm_raw_image_paths(char *buf, size_t max, size_t len);

/* 1 if the first instruction of the libsystem_kernel syscall wrapper `name` is the genuine
   `mov x16, #imm`, 0 if it is something else (a hook trampoline), -1 if not applicable. */
int hm_syscall_wrapper_intact(const char *name);
/* 1 if the symbol `name` resolves inside an image whose path ends with `suffix`, 0 if elsewhere (interposed), -1 if missing. */
int hm_symbol_in_image(const char *name, const char *suffix);

#endif
