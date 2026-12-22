#define _XOPEN_SOURCE 700
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "log.h"

void *xmalloc(size_t size) {
  void *ptr = malloc(size ? size : 1);
  if (!ptr)
    die("out of memory");
  return ptr;
}

void *xrealloc(void *ptr, size_t size) {
  void *grown = realloc(ptr, size ? size : 1);
  if (!grown)
    die("out of memory");
  return grown;
}

int private_file_ok(const struct stat *st) {
  return S_ISREG(st->st_mode) && st->st_uid == geteuid() &&
         !(st->st_mode & 077);
}

int check_private_dir(const char *path) {
  struct stat st;
  if (stat(path, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 077))
    return -1;
  return 0;
}

int read_private_text(const char *path, char *out, size_t cap) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  if (fd < 0)
    return -1;
  struct stat st;
  if (fstat(fd, &st) || !private_file_ok(&st)) {
    close(fd);
    errno = EACCES;
    return -1;
  }
  size_t len = 0;
  for (;;) {
    if (len == cap - 1) {
      char extra;
      ssize_t more = read(fd, &extra, 1);
      close(fd);
      if (more != 0) {
        errno = EFBIG;
        return -1;
      }
      break;
    }
    ssize_t n = read(fd, out + len, cap - 1 - len);
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0) {
      int saved = errno;
      close(fd);
      errno = saved;
      return -1;
    }
    if (n == 0) {
      close(fd);
      break;
    }
    len += (size_t)n;
  }
  while (len && (out[len - 1] == '\n' || out[len - 1] == '\r'))
    len--;
  out[len] = 0;
  return (int)len;
}

int write_private_file(const char *path, const char *text) {
  char tmp[4096];
  if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >=
      (int)sizeof(tmp))
    return -1;
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    return -1;
  size_t len = strlen(text);
  int ok = write(fd, text, len) == (ssize_t)len && fsync(fd) == 0;
  if (close(fd))
    ok = 0;
  if (!ok || rename(tmp, path)) {
    unlink(tmp);
    return -1;
  }
  return 0;
}

void base64url(const unsigned char *in, size_t n, char *out, size_t cap) {
  if (cap < 4 * ((n + 2) / 3) + 1)
    die("internal error: base64 buffer too small");
  int len = EVP_EncodeBlock((unsigned char *)out, in, (int)n);
  for (int i = 0; i < len; i++) {
    if (out[i] == '+')
      out[i] = '-';
    else if (out[i] == '/')
      out[i] = '_';
  }
  while (len && out[len - 1] == '=')
    len--;
  out[len] = 0;
}

json_object *json_field(json_object *obj, const char *key) {
  json_object *value = NULL;
  return obj && json_object_object_get_ex(obj, key, &value) ? value : NULL;
}

const char *json_string(json_object *obj, const char *key) {
  json_object *value = json_field(obj, key);
  return value && json_object_is_type(value, json_type_string)
             ? json_object_get_string(value)
             : NULL;
}

void json_add_string(json_object *obj, const char *key, const char *value) {
  json_object_object_add(obj, key, json_object_new_string(value ? value : ""));
}

void json_add_bool(json_object *obj, const char *key, int value) {
  json_object_object_add(obj, key, json_object_new_boolean(value));
}

void json_add_copy_or_null(json_object *obj, const char *key,
                           json_object *value) {
  json_object_object_add(
      obj, key, value ? json_object_get(value) : json_object_new_null());
}
