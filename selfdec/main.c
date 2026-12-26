/*
 * selfdec - standalone PS5 SELF decrypter (14.xx test harness)
 *
 * Decrypts the live-mounted GTA VI eboot.bin via the self-pager mechanism
 * (source/selfpager.c, now with the 14.00-14.42 pager-table offset 0xE13E00)
 * and writes the result + a diagnostic log to /data. No webhb, no 546 GB copy:
 * this exists only to answer "does SELF file decryption work on 14.42?".
 *
 * Load via the ELF loader on TCP 9021 while GTA VI is running (so its pfs is
 * mounted). Then read /data/selfdec.log over FTP for the verdict.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include "selfpager.h"

static FILE *lg;

static void LOGF(const char *fmt, ...) {
    va_list a;
    va_start(a, fmt);
    if (lg) { vfprintf(lg, fmt, a); fflush(lg); }
    va_end(a);
}

/* Locate the mounted GTA VI (PPSA01547) app dir under /mnt/sandbox/pfsmnt. */
static int find_eboot(char *out, size_t n) {
    const char *base = "/mnt/sandbox/pfsmnt";
    DIR *d = opendir(base);
    if (!d) {
        LOGF("opendir(%s) failed errno=%d (%s)\n", base, errno, strerror(errno));
        return -1;
    }
    struct dirent *e;
    int seen = 0;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.') continue;
        seen++;
        if (strncmp(e->d_name, "PPSA01547", 9) == 0) {
            snprintf(out, n, "%s/%s/eboot.bin", base, e->d_name);
            struct stat st;
            if (stat(out, &st) == 0) {
                LOGF("found mount: %s (%lld bytes)\n", out, (long long)st.st_size);
                closedir(d);
                return 0;
            }
            LOGF("candidate '%s' has no stat-able eboot.bin (errno=%d)\n", e->d_name, errno);
        }
    }
    LOGF("no PPSA01547 mount found (%d entries scanned under %s)\n", seen, base);
    closedir(d);
    return -1;
}

int main(void) {
    lg = fopen("/data/selfdec.log", "w");
    LOGF("=== selfdec: standalone PS5 SELF decrypter (14.xx offset 0xE13E00) ===\n");

    char in[1024];
    if (find_eboot(in, sizeof(in)) != 0) {
        LOGF("ABORT: GTA VI does not appear to be mounted. Launch the game first.\n");
        if (lg) fclose(lg);
        return 1;
    }

    int fd = open(in, O_RDONLY);
    if (fd < 0) {
        LOGF("open(%s) failed errno=%d (%s)\n", in, errno, strerror(errno));
        if (lg) fclose(lg);
        return 1;
    }

    char *out = NULL;
    uint64_t sz = 0;
    LOGF("calling decrypt_self()...\n");
    int r = decrypt_self(fd, &out, &sz);
    close(fd);

    LOGF("decrypt_self rc=%d out_size=%llu\n", r, (unsigned long long)sz);
    LOGF("  rc legend: 0=OK  -2=IO  -3=INTERNAL  -4=UNSUPPORTED_FW  -5=NOT_SELF  -6=SEGMENT_DECRYPT_FAILED\n");

    if (r == 0 && out && sz >= 16) {
        unsigned char *u = (unsigned char *)out;
        LOGF("output magic: %02x %02x %02x %02x   (7f 45 4c 46 == plain ELF = SUCCESS)\n",
             u[0], u[1], u[2], u[3]);
        /* Dump a little of the ELF header so we can sanity-check it is real. */
        LOGF("output[0..15]:");
        for (int i = 0; i < 16; i++) LOGF(" %02x", u[i]);
        LOGF("\n");

        const char *op = "/data/selfdec_eboot.elf";
        int o = open(op, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (o >= 0) {
            uint64_t w = 0;
            while (w < sz) {
                size_t chunk = (sz - w > 0x100000) ? 0x100000 : (size_t)(sz - w);
                ssize_t nn = write(o, out + w, chunk);
                if (nn <= 0) { LOGF("write failed at %llu errno=%d\n", (unsigned long long)w, errno); break; }
                w += (uint64_t)nn;
            }
            close(o);
            LOGF("wrote %llu bytes -> %s\n", (unsigned long long)w, op);
        } else {
            LOGF("open output '%s' failed errno=%d\n", op, errno);
        }
        munmap(out, sz);
    } else {
        LOGF("DECRYPT DID NOT PRODUCE A PLAIN ELF (rc above).\n");
        if (out && sz) munmap(out, sz);
    }

    LOGF("=== done ===\n");
    if (lg) fclose(lg);
    return 0;
}
