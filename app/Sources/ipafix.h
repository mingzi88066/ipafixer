#ifndef IPAFIX_H
#define IPAFIX_H

#include <stddef.h>

/* 返回 0 表示成功；-1 参数/IO 错误；-2 结构不支持。 */
int ipa_fix(const char *in_path,
            const char *out_path,
            unsigned int target_minos,
            const char *patterns_csv,
            char *log,
            size_t log_cap,
            int *files_changed);

/* 工具函数，便于 Swift 侧展示。 */
unsigned int ipafix_version(unsigned int major, unsigned int minor, unsigned int patch);

#endif
