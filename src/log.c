#include "log.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "config.h"

static void vlog(const char *fmt, va_list ap) {
  fputs(TINY_NODE_NAME ": ", stderr);
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
}

void log_msg(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vlog(fmt, ap);
  va_end(ap);
}

void die(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vlog(fmt, ap);
  va_end(ap);
  exit(EXIT_RUNTIME);
}
