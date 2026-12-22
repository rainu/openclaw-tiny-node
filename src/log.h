/* Diagnostics on stderr, prefixed with the program name. */
#ifndef TINY_NODE_LOG_H
#define TINY_NODE_LOG_H

void log_msg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Log and exit with EXIT_RUNTIME. For unrecoverable local errors only. */
_Noreturn void die(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
