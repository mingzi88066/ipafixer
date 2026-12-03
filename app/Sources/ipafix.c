/*
 * ipafix.c —— IPA 本地修复核心（C99 + zlib）
 *
 * 1) LC_BUILD_VERSION / LC_VERSION_MIN_IPHONEOS 的 minos 降到目标版本
 * 2) 命中名字模式的导入符号改为弱导入（chained fixups / bind opcodes / symtab）
 *
 * 所有改动都是等长原地修改；只对被修改的条目重新打包（STORED，不压缩）。
 */
#include "ipafix.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define LC_SYMTAB 0x02
#define LC_DYLD_INFO 0x22
#define LC_DYLD_INFO_ONLY 0x80000022
#define LC_BUILD_VERSION 0x32
#define LC_VERSION_MIN_IPHONEOS 0x25
#define LC_DYLD_CHAINED_FIXUPS 0x80000034

#define SIG_LOCAL 0x04034b50
#define SIG_CD 0x02014b50
#define SIG_EOCD 0x06054b50

#define PATTERN_MAX 512

/* ---------------------------------------------------------------- 读写 */

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t rd64be(const uint8_t *p) {
    return ((uint64_t)rd32be(p) << 32) | rd32be(p + 4);
}
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void log_add(char *log, size_t cap, const char *fmt, ...) {
    size_t n;
    va_list ap;
    if (!log || cap < 2) return;
    n = strlen(log);
    if (n + 1 >= cap) return;
    va_start(ap, fmt);
    vsnprintf(log + n, cap - n, fmt, ap);
    va_end(ap);
    n = strlen(log);
    if (n + 1 < cap) { log[n] = '\n'; log[n + 1] = '\0'; }
}

static void safe_name(char *dst, size_t dstsz, const uint8_t *src, size_t maxlen) {
    size_t i = 0;
    if (dstsz == 0) return;
    while (i + 1 < dstsz && i < maxlen && src[i]) { dst[i] = (char)src[i]; i++; }
    dst[i] = '\0';
}

/* ---------------------------------------------------------------- Mach-O */

static int pat_match(const char *sym, char **pats, int npats) {
    int i;
    for (i = 0; i < npats; i++) {
        if (pats[i][0] && strstr(sym, pats[i])) return 1;
    }
    return 0;
}

static int patch_chained(uint8_t *b, size_t n, uint32_t dataoff, uint32_t datasize,
                         char **pats, int npats, char *log, size_t cap, int *weak_added) {
    size_t h = dataoff;
    uint32_t imports_off, symbols_off, count, ifmt, sfmt;
    size_t entry_size, pool_off, pool_len;
    uint32_t i;
    int changed = 0;

    if (h + 28 > n || datasize < 28) return 0;
    imports_off = rd32(b + h + 8);
    symbols_off = rd32(b + h + 12);
    count = rd32(b + h + 16);
    ifmt = rd32(b + h + 20);
    sfmt = rd32(b + h + 24);
    if (ifmt < 1 || ifmt > 3) return 0;
    if (sfmt != 0) {
        log_add(log, cap, "  符号池为压缩格式，跳过");
        return 0;
    }
    if (symbols_off >= datasize) return 0;
    pool_off = h + symbols_off;
    pool_len = datasize - symbols_off;
    entry_size = (ifmt == 3) ? 8 : 4;

    for (i = 0; i < count; i++) {
        size_t e = h + imports_off + (size_t)i * entry_size;
        uint32_t name_off;
        int weak;
        char sym[PATTERN_MAX];

        if (e + entry_size > h + datasize) break;
        if (ifmt == 3) {
            uint32_t low = rd32(b + e);
            weak = (low & 0x10000u) != 0;
            name_off = rd32(b + e + 4);
        } else {
            uint32_t v = rd32(b + e);
            weak = (v & 0x100u) != 0;
            name_off = (v >> 9) & 0x7FFFFFu;
        }
        if (name_off >= pool_len) continue;
        safe_name(sym, sizeof sym, b + pool_off + name_off, pool_len - name_off);
        if (!pat_match(sym, pats, npats)) continue;
        if (weak) continue;
        if (ifmt == 3) {
            wr32(b + e, rd32(b + e) | 0x10000u);
        } else {
            wr32(b + e, rd32(b + e) | 0x100u);
        }
        changed = 1;
        (*weak_added)++;
        log_add(log, cap, "  weak %s (chained-fixups)", sym);
    }
    return changed;
}

static int patch_bind_stream(uint8_t *b, size_t n, size_t start, size_t size,
                             char **pats, int npats, char *log, size_t cap, int *weak_added) {
    size_t i = 0;
    int changed = 0;
    (void)n;

    while (i < size) {
        uint8_t byte = b[start + i];
        uint8_t op = byte & 0xF0;
        uint8_t imm = byte & 0x0F;

        if (op == 0x00 || op == 0x10 || op == 0x30 || op == 0x50 || op == 0x90 || op == 0xB0) {
            i += 1;
        } else if (op == 0x20) {
            size_t j = start + i + 1;
            while (j < start + size && (b[j] & 0x80)) j++;
            i = (j - start) + 1;
        } else if (op == 0x40) {
            size_t j = start + i + 1;
            char sym[PATTERN_MAX];
            while (j < start + size && b[j]) j++;
            if (j >= start + size) break;
            safe_name(sym, sizeof sym, b + start + i + 1, j - (start + i + 1));
            if (pat_match(sym, pats, npats) && !(imm & 0x01)) {
                b[start + i] = (uint8_t)(byte | 0x01);
                changed = 1;
                (*weak_added)++;
                log_add(log, cap, "  weak %s (bind-opcodes)", sym);
            }
            i = (j - start) + 1;
        } else if (op == 0x60) {
            size_t j = start + i + 1;
            while (j < start + size && (b[j] & 0x80)) j++;
            i = (j - start) + 1;
        } else if (op == 0x70 || op == 0x80 || op == 0xA0) {
            size_t j = start + i + 1;
            while (j < start + size && (b[j] & 0x80)) j++;
            i = (j - start) + 1;
        } else if (op == 0xC0) {
            size_t j = start + i + 1;
            while (j < start + size && (b[j] & 0x80)) j++;
            i = (j - start) + 1;
            j = start + i;
            while (j < start + size && (b[j] & 0x80)) j++;
            i = (j - start) + 1;
        } else {
            break;
        }
    }
    return changed;
}

static int patch_symtab(uint8_t *b, size_t n, uint32_t symoff, uint32_t nsyms,
                        uint32_t stroff, uint32_t strsize,
                        char **pats, int npats, char *log, size_t cap, int *weak_added) {
    uint32_t i;
    int changed = 0;
    for (i = 0; i < nsyms; i++) {
        size_t e = (size_t)symoff + (size_t)i * 16;
        uint32_t n_strx;
        uint8_t n_type;
        uint16_t n_desc;
        char sym[PATTERN_MAX];

        if (e + 16 > n) break;
        n_strx = rd32(b + e);
        n_type = b[e + 4];
        n_desc = rd16(b + e + 6);
        if ((n_type & 0x0E) != 0) continue;
        if (!(n_type & 0x01)) continue;
        if (n_strx == 0 || n_strx >= strsize) continue;
        if ((size_t)stroff + n_strx >= n) continue;
        safe_name(sym, sizeof sym, b + stroff + n_strx, strsize - n_strx);
        if (!pat_match(sym, pats, npats)) continue;
        if (n_desc & 0x0040) continue;
        wr16(b + e + 6, (uint16_t)(n_desc | 0x0040));
        changed = 1;
        (*weak_added)++;
        log_add(log, cap, "  weak %s (symtab)", sym);
    }
    return changed;
}

static int patch_slice(uint8_t *b, size_t n, uint32_t target,
                       char **pats, int npats, char *log, size_t cap,
                       int *minos_changed, int *weak_added, const char *arch) {
    uint32_t ncmds, i;
    size_t off = 32;
    int changed = 0;

    if (n < 32 || rd32(b) != 0xFEEDFACF) return 0;
    ncmds = rd32(b + 16);

    for (i = 0; i < ncmds; i++) {
        uint32_t cmd, cs;
        if (off + 8 > n) break;
        cmd = rd32(b + off);
        cs = rd32(b + off + 4);
        if (cs < 8 || off + cs > n) break;

        if (cmd == LC_BUILD_VERSION && cs >= 24) {
            uint32_t old = rd32(b + off + 12);
            if (old > target) {
                wr32(b + off + 12, target);
                log_add(log, cap, "  [%s] minos %u.%u.%u -> %u.%u.%u", arch,
                        (old >> 16) & 0xFF, (old >> 8) & 0xFF, old & 0xFF,
                        (target >> 16) & 0xFF, (target >> 8) & 0xFF, target & 0xFF);
                *minos_changed = 1;
                changed = 1;
            }
        } else if (cmd == LC_VERSION_MIN_IPHONEOS && cs >= 16) {
            uint32_t old = rd32(b + off + 8);
            if (old > target) {
                wr32(b + off + 8, target);
                log_add(log, cap, "  [%s] VERSION_MIN %u.%u -> %u.%u", arch,
                        (old >> 16) & 0xFF, (old >> 8) & 0xFF,
                        (target >> 16) & 0xFF, (target >> 8) & 0xFF);
                *minos_changed = 1;
                changed = 1;
            }
        } else if (cmd == LC_DYLD_CHAINED_FIXUPS && cs >= 16) {
            if (patch_chained(b, n, rd32(b + off + 8), rd32(b + off + 12),
                              pats, npats, log, cap, weak_added))
                changed = 1;
        } else if ((cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY) && cs >= 48) {
            uint32_t bind_off = rd32(b + off + 16), bind_size = rd32(b + off + 20);
            uint32_t lazy_off = rd32(b + off + 32), lazy_size = rd32(b + off + 36);
            if (bind_size && (size_t)bind_off + bind_size <= n) {
                if (patch_bind_stream(b, n, bind_off, bind_size, pats, npats, log, cap, weak_added))
                    changed = 1;
            }
            if (lazy_size && (size_t)lazy_off + lazy_size <= n) {
                if (patch_bind_stream(b, n, lazy_off, lazy_size, pats, npats, log, cap, weak_added))
                    changed = 1;
            }
        } else if (cmd == LC_SYMTAB && cs >= 24) {
            if (patch_symtab(b, n, rd32(b + off + 8), rd32(b + off + 12),
                             rd32(b + off + 16), rd32(b + off + 20),
                             pats, npats, log, cap, weak_added))
                changed = 1;
        }
        off += cs;
    }
    return changed;
}

static int macho_patch(uint8_t *b, size_t n, uint32_t target,
                       char **pats, int npats, char *log, size_t cap,
                       int *minos_changed, int *weak_added) {
    uint32_t magic;
    int changed = 0;

    if (n < 32) return 0;
    magic = rd32(b);
    if (magic == 0xFEEDFACF) {
        return patch_slice(b, n, target, pats, npats, log, cap, minos_changed, weak_added, "arm64");
    }
    if (magic == 0xBEBAFECA || magic == 0xBFBAFECA) {
        uint32_t nfat, i;
        size_t esz = (magic == 0xBEBAFECA) ? 20 : 32;
        nfat = rd32be(b + 4);
        if (nfat > 64) return 0;
        for (i = 0; i < nfat; i++) {
            size_t p = 8 + (size_t)i * esz;
            uint32_t cputype;
            uint64_t off, size;
            const char *arch;
            if (p + esz > n) break;
            cputype = rd32be(b + p);
            if (esz == 20) {
                off = rd32be(b + p + 8);
                size = rd32be(b + p + 12);
            } else {
                off = rd64be(b + p + 8);
                size = rd64be(b + p + 16);
            }
            arch = (cputype == 0x0100000C) ? "arm64" : "cpu";
            if (off + size > n) continue;
            if (patch_slice(b + off, (size_t)size, target, pats, npats, log, cap,
                            minos_changed, weak_added, arch))
                changed = 1;
        }
        return changed;
    }
    return 0;
}

/* ---------------------------------------------------------------- zip */

typedef struct {
    char *name;
    uint16_t namelen;
    uint8_t *extra;
    uint16_t extralen;
    uint16_t vermade, verneed, method, modtime, moddate, intattr;
    uint32_t extattr, crc, csize, usize, localoff;
} entry_t;

static int inflate_raw(const uint8_t *src, size_t srclen, uint8_t *dst, size_t dstlen) {
    z_stream s;
    int r;
    memset(&s, 0, sizeof s);
    s.next_in = (Bytef *)src;
    s.avail_in = (uInt)srclen;
    s.next_out = (Bytef *)dst;
    s.avail_out = (uInt)dstlen;
    if (inflateInit2(&s, -15) != Z_OK) return 0;
    r = inflate(&s, Z_FINISH);
    inflateEnd(&s);
    return r == Z_STREAM_END;
}

static int is_candidate(const char *name) {
    const char *base;
    const char *dot;
    if (!strstr(name, ".app/")) return 0;
    base = strrchr(name, '/');
    base = base ? base + 1 : name;
    if (!*base) return 0;
    dot = strrchr(base, '.');
    if (!dot) return 1;
    return strcmp(dot, ".dylib") == 0;
}

unsigned int ipafix_version(unsigned int major, unsigned int minor, unsigned int patch) {
    return (major << 16) | (minor << 8) | patch;
}

int ipa_fix(const char *in_path, const char *out_path, unsigned int target,
            const char *patterns_csv, char *log, size_t cap, int *files_changed) {
    FILE *fi = NULL, *fo = NULL;
    uint8_t *data = NULL;
    long fsz;
    size_t eocd = 0, cd_off, cd_size, p;
    uint32_t count, i;
    entry_t *ents = NULL;
    char *patcopy = NULL;
    char *pats[32];
    int npats = 0;
    uint8_t *cdbuf = NULL;
    size_t cdlen = 0, cdstart = 0;
    char tmp_path[4096];
    int rc = -1, found_eocd = 0;

    if (files_changed) *files_changed = 0;
    if (!in_path || !out_path) return -1;

    fi = fopen(in_path, "rb");
    if (!fi) { log_add(log, cap, "无法打开输入文件"); return -1; }
    fseek(fi, 0, SEEK_END);
    fsz = ftell(fi);
    fseek(fi, 0, SEEK_SET);
    if (fsz < 22) { fclose(fi); log_add(log, cap, "文件太小，不是 zip"); return -2; }
    data = (uint8_t *)malloc((size_t)fsz);
    if (!data) { fclose(fi); log_add(log, cap, "内存不足"); return -1; }
    if (fread(data, 1, (size_t)fsz, fi) != (size_t)fsz) {
        fclose(fi); free(data); log_add(log, cap, "读取失败"); return -1;
    }
    fclose(fi);

    {
        size_t tail = (size_t)fsz > 65557 ? (size_t)fsz - 65557 : 0;
        size_t j = (size_t)fsz - 22;
        for (;;) {
            if (rd32(data + j) == SIG_EOCD) { eocd = j; found_eocd = 1; break; }
            if (j == tail) break;
            j--;
        }
    }
    if (!found_eocd) { log_add(log, cap, "找不到 EOCD，不是有效 IPA"); rc = -2; goto done; }

    count = rd16(data + eocd + 10);
    cd_size = rd32(data + eocd + 12);
    cd_off = rd32(data + eocd + 16);
    if (count == 0xFFFF || cd_off == 0xFFFFFFFFu) {
        log_add(log, cap, "不支持 zip64");
        rc = -2;
        goto done;
    }
    if (cd_off + cd_size > (size_t)fsz) { log_add(log, cap, "中央目录越界"); rc = -2; goto done; }

    ents = (entry_t *)calloc(count ? count : 1, sizeof(entry_t));
    if (!ents) { log_add(log, cap, "内存不足"); rc = -1; goto done; }

    p = cd_off;
    for (i = 0; i < count; i++) {
        entry_t *e = &ents[i];
        uint16_t nl, el, cl;
        if (p + 46 > cd_off + cd_size || rd32(data + p) != SIG_CD) break;
        nl = rd16(data + p + 28);
        el = rd16(data + p + 30);
        cl = rd16(data + p + 32);
        e->namelen = nl;
        e->name = (char *)malloc((size_t)nl + 1);
        if (!e->name) { rc = -1; goto done; }
        memcpy(e->name, data + p + 46, nl);
        e->name[nl] = '\0';
        e->extralen = el;
        e->extra = (uint8_t *)malloc(el ? el : 1);
        if (!e->extra) { rc = -1; goto done; }
        if (el) memcpy(e->extra, data + p + 46 + nl, el);
        e->vermade = rd16(data + p + 4);
        e->verneed = rd16(data + p + 6);
        e->method = rd16(data + p + 10);
        e->modtime = rd16(data + p + 12);
        e->moddate = rd16(data + p + 14);
        e->crc = rd32(data + p + 16);
        e->csize = rd32(data + p + 20);
        e->usize = rd32(data + p + 24);
        e->intattr = rd16(data + p + 36);
        e->extattr = rd32(data + p + 38);
        e->localoff = rd32(data + p + 42);
        p += 46 + (size_t)nl + el + cl;
    }

    if (patterns_csv && patterns_csv[0]) {
        char *tok;
        patcopy = (char *)malloc(strlen(patterns_csv) + 1);
        if (!patcopy) { rc = -1; goto done; }
        strcpy(patcopy, patterns_csv);
        for (tok = strtok(patcopy, ","); tok && npats < 32; tok = strtok(NULL, ",")) {
            while (*tok == ' ') tok++;
            if (*tok) pats[npats++] = tok;
        }
    }

    snprintf(tmp_path, sizeof tmp_path, "%s.tmp", out_path);
    fo = fopen(tmp_path, "wb");
    if (!fo) { log_add(log, cap, "无法写入输出文件"); rc = -1; goto done; }

    cdbuf = (uint8_t *)malloc(1);
    if (!cdbuf) { rc = -1; goto done; }

    for (i = 0; i < count; i++) {
        entry_t *e = &ents[i];
        uint32_t crc = e->crc, csize = e->csize, usize = e->usize;
        uint16_t method = e->method;
        size_t data_start, new_off;
        int modified = 0;
        uint8_t *ubuf = NULL;

        if ((size_t)e->localoff + 30 > (size_t)fsz) continue;
        if (rd32(data + e->localoff) != SIG_LOCAL) continue;
        data_start = (size_t)e->localoff + 30 + rd16(data + e->localoff + 26)
                     + rd16(data + e->localoff + 28);
        if (data_start + e->csize > (size_t)fsz) continue;

        if (is_candidate(e->name) && e->usize > 32) {
            int ok = 0;
            if (e->method == 0) {
                ubuf = (uint8_t *)malloc(e->usize);
                if (ubuf) { memcpy(ubuf, data + data_start, e->usize); ok = 1; }
            } else if (e->method == 8) {
                ubuf = (uint8_t *)malloc(e->usize);
                if (ubuf && inflate_raw(data + data_start, e->csize, ubuf, e->usize)) ok = 1;
            }
            if (ok) {
                int minc = 0, weakc = 0;
                char before[256];
                snprintf(before, sizeof before, "== %s", e->name);
                log_add(log, cap, "%s", before);
                if (macho_patch(ubuf, e->usize, target, pats, npats, log, cap, &minc, &weakc)) {
                    uint32_t c = (uint32_t)crc32(0, Z_NULL, 0);
                    c = (uint32_t)crc32(c, ubuf, (uInt)e->usize);
                    crc = c;
                    csize = e->usize;
                    method = 0;
                    modified = 1;
                    if (files_changed) (*files_changed)++;
                }
            } else {
                log_add(log, cap, "!! %s 解压失败，按原样复制", e->name);
            }
        }

        new_off = (size_t)ftell(fo);
        {
            uint8_t lh[30];
            memset(lh, 0, sizeof lh);
            wr32(lh, SIG_LOCAL);
            wr16(lh + 4, 20);
            wr16(lh + 6, 0x0800);
            wr16(lh + 8, method);
            wr16(lh + 10, 0);
            wr16(lh + 12, 0x21);
            wr32(lh + 14, crc);
            wr32(lh + 18, csize);
            wr32(lh + 22, usize);
            wr16(lh + 26, e->namelen);
            wr16(lh + 28, 0);
            fwrite(lh, 1, sizeof lh, fo);
        }
        fwrite(e->name, 1, e->namelen, fo);
        if (modified) {
            fwrite(ubuf, 1, usize, fo);
        } else {
            fwrite(data + data_start, 1, e->csize, fo);
        }
        free(ubuf);

        {
            uint8_t h[46];
            uint8_t *nb = (uint8_t *)realloc(cdbuf, cdlen + 46 + e->namelen + e->extralen);
            if (!nb) { rc = -1; goto done; }
            cdbuf = nb;
            memset(h, 0, sizeof h);
            wr32(h, SIG_CD);
            wr16(h + 4, e->vermade);
            wr16(h + 6, e->verneed);
            wr16(h + 8, 0x0800);
            wr16(h + 10, method);
            wr16(h + 12, e->modtime);
            wr16(h + 14, e->moddate);
            wr32(h + 16, crc);
            wr32(h + 20, csize);
            wr32(h + 24, usize);
            wr16(h + 28, e->namelen);
            wr16(h + 30, e->extralen);
            wr16(h + 32, 0);
            wr16(h + 34, 0);
            wr16(h + 36, e->intattr);
            wr32(h + 38, e->extattr);
            wr32(h + 42, (uint32_t)new_off);
            memcpy(cdbuf + cdlen, h, 46);
            memcpy(cdbuf + cdlen + 46, e->name, e->namelen);
            if (e->extralen) memcpy(cdbuf + cdlen + 46 + e->namelen, e->extra, e->extralen);
            cdlen += 46 + e->namelen + e->extralen;
        }
    }

    cdstart = (size_t)ftell(fo);
    if (cdlen) fwrite(cdbuf, 1, cdlen, fo);
    {
        uint8_t eo[22];
        memset(eo, 0, sizeof eo);
        wr32(eo, SIG_EOCD);
        wr16(eo + 8, (uint16_t)count);
        wr16(eo + 10, (uint16_t)count);
        wr32(eo + 12, (uint32_t)cdlen);
        wr32(eo + 16, (uint32_t)cdstart);
        wr16(eo + 20, 0);
        fwrite(eo, 1, sizeof eo, fo);
    }
    fclose(fo);
    fo = NULL;
    remove(out_path);
    if (rename(tmp_path, out_path) != 0) {
        log_add(log, cap, "重命名输出文件失败");
        rc = -1;
        goto done;
    }
    rc = 0;

done:
    if (fo) fclose(fo);
    free(data);
    free(cdbuf);
    free(patcopy);
    if (ents) {
        for (i = 0; i < count; i++) { free(ents[i].name); free(ents[i].extra); }
        free(ents);
    }
    return rc;
}

#ifdef IPAFIX_CLI
int main(int argc, char **argv) {
    char log[65536];
    int files = 0, rc;
    unsigned int target;
    if (argc < 3) {
        fprintf(stderr, "usage: %s in.ipa out.ipa [minos] [patterns]\n", argv[0]);
        return 1;
    }
    log[0] = '\0';
    target = (argc > 3) ? (unsigned int)strtoul(argv[3], NULL, 0) : 0x00110000u;
    rc = ipa_fix(argv[1], argv[2], target, argc > 4 ? argv[4] : "MTL4", log, sizeof log, &files);
    fputs(log, stdout);
    printf("rc=%d files=%d\n", rc, files);
    return rc == 0 ? 0 : 1;
}
#endif
