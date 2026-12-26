/*
 * selfdec logging shims.
 *
 * In the full dumper, write_log()/g_log_path/g_enable_logging are provided by
 * the webhb framework. The standalone does not link webhb, so selfpager.c's
 * (disabled-by-default) logging calls are satisfied here. With
 * g_enable_logging = 0, write_log is never actually invoked by selfpager.
 */
#include <stdarg.h>

char g_log_path[512] = {0};
int  g_enable_logging = 0;

void write_log(const char *path, const char *fmt, ...) {
    (void)path;
    (void)fmt;
}
