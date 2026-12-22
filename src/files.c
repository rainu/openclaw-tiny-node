#define _XOPEN_SOURCE 700
#include "files.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include "config.h"
#include "log.h"
#include "util.h"

#define FETCH_DEFAULT_MAX_BYTES (8 * 1024 * 1024)
#define DIR_LIST_DEFAULT_ENTRIES 200
#define DIR_LIST_MAX_ENTRIES 5000

static const char symlink_read_msg[] =
    "path traverses a symlink; refusing because followSymlinks=false";

/* ---- results ---------------------------------------------------------- */

static json_object *fail(const char *code, const char *message,
                         const char *canonical) {
  json_object *r = json_object_new_object();
  json_add_bool(r, "ok", 0);
  json_add_string(r, "code", code);
  json_add_string(r, "message", message);
  if (canonical)
    json_add_string(r, "canonicalPath", canonical);
  return r;
}

static json_object *failf(const char *code, const char *canonical,
                          const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static json_object *failf(const char *code, const char *canonical,
                          const char *fmt, ...) {
  char message[PATH_MAX + 128];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(message, sizeof(message), fmt, ap);
  va_end(ap);
  return fail(code, message, canonical);
}

static json_object *existing_binding(const struct stat *st) {
  char text[32];
  json_object *b = json_object_new_object();
  json_add_string(b, "kind", "existing");
  snprintf(text, sizeof(text), "%llu", (unsigned long long)st->st_dev);
  json_add_string(b, "device", text);
  snprintf(text, sizeof(text), "%llu", (unsigned long long)st->st_ino);
  json_add_string(b, "inode", text);
  return b;
}

static int identity_is(json_object *b, const char *dev_key, const char *ino_key,
                       const struct stat *st) {
  char dev[32], ino[32];
  snprintf(dev, sizeof(dev), "%llu", (unsigned long long)st->st_dev);
  snprintf(ino, sizeof(ino), "%llu", (unsigned long long)st->st_ino);
  const char *d = json_string(b, dev_key), *i = json_string(b, ino_key);
  return d && i && !strcmp(d, dev) && !strcmp(i, ino);
}

static json_object *ok_result(const char *path) {
  json_object *r = json_object_new_object();
  json_add_bool(r, "ok", 1);
  json_add_string(r, "path", path);
  return r;
}

/* ---- parameters and paths --------------------------------------------- */

static int flag(json_object *params, const char *key) {
  json_object *v = json_field(params, key);
  return v && json_object_is_type(v, json_type_boolean) &&
         json_object_get_boolean(v);
}

/* Absolute path parameter, or NULL with *err set. */
static const char *path_param(json_object *params, json_object **err) {
  json_object *v = json_field(params, "path");
  const char *p = v && json_object_is_type(v, json_type_string)
                      ? json_object_get_string(v)
                      : NULL;
  if (!p || !*p)
    *err = fail("INVALID_PATH", "path required", NULL);
  else if (strlen(p) != (size_t)json_object_get_string_len(v))
    *err = fail("INVALID_PATH", "path contains NUL byte", NULL);
  else if (p[0] != '/')
    *err = fail("INVALID_PATH", "path must be absolute", NULL);
  else if (strlen(p) >= PATH_MAX)
    *err = fail("INVALID_PATH", "path too long", NULL);
  else
    return p;
  return NULL;
}

/* Lexically normalise an absolute path ("//", ".", ".."). 0 on success. */
static int normalize(const char *in, char out[PATH_MAX]) {
  size_t len = 0;
  out[len++] = '/';
  const char *p = in;
  while (*p) {
    while (*p == '/')
      p++;
    const char *start = p;
    while (*p && *p != '/')
      p++;
    size_t n = (size_t)(p - start);
    if (!n || (n == 1 && start[0] == '.'))
      continue;
    if (n == 2 && start[0] == '.' && start[1] == '.') {
      while (len > 1 && out[len - 1] != '/')
        len--;
      if (len > 1)
        len--;
      continue;
    }
    if (len + (len > 1) + n >= PATH_MAX)
      return -1;
    if (len > 1)
      out[len++] = '/';
    memcpy(out + len, start, n);
    len += n;
  }
  out[len] = 0;
  return 0;
}

static const char *errno_code(int e) {
  if (e == ENOENT || e == ENOTDIR)
    return "NOT_FOUND";
  if (e == EACCES || e == EPERM)
    return "PERMISSION_DENIED";
  return "READ_ERROR";
}

/* Canonical path of an existing target; symlinks rejected unless follow. */
static json_object *resolve_read(const char *path, int follow,
                                 char canonical[PATH_MAX],
                                 const char *not_found) {
  if (!realpath(path, canonical)) {
    int e = errno;
    const char *code = errno_code(e);
    return fail(code, !strcmp(code, "NOT_FOUND") ? not_found : strerror(e),
                NULL);
  }
  char lexical[PATH_MAX];
  if (!follow && (normalize(path, lexical) || strcmp(lexical, canonical)))
    return fail("SYMLINK_REDIRECT", symlink_read_msg, canonical);
  return NULL;
}

/* expectedCanonicalPath / expectedBinding from the Gateway preflight. */
static json_object *check_expected(json_object *params, const char *canonical,
                                   const struct stat *st) {
  const char *expected = json_string(params, "expectedCanonicalPath");
  if (expected && strcmp(expected, canonical))
    return fail("CANONICAL_PATH_CHANGED",
                "resolved path differs from the authorized target", canonical);
  json_object *b = json_field(params, "expectedBinding");
  if (b &&
      (!json_string(b, "kind") || strcmp(json_string(b, "kind"), "existing") ||
       !identity_is(b, "device", "inode", st)))
    return fail("CANONICAL_PATH_CHANGED",
                "filesystem identity differs from the authorized target",
                canonical);
  return NULL;
}

/*
 * Modification time in milliseconds. time_t is 64-bit on musl armhf; split it
 * so 32-bit ARM needs no int64-to-double runtime helper from libgcc.
 */
static double mtime_ms(const struct timespec *ts) {
  int64_t sec = ts->tv_sec;
  double seconds =
      (double)(int32_t)(sec >> 32) * 4294967296.0 + (double)(uint32_t)sec;
  return seconds * 1000 + (double)ts->tv_nsec / 1e6;
}

/* ---- content helpers -------------------------------------------------- */

static void sha256_hex(const unsigned char *data, size_t len, char out[65]) {
  unsigned char digest[SHA256_DIGEST_LENGTH];
  SHA256(data, len, digest);
  for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
    snprintf(out + 2 * i, 3, "%02x", digest[i]);
}

static int b64_value(unsigned char c) {
  if (c >= 'A' && c <= 'Z')
    return c - 'A';
  if (c >= 'a' && c <= 'z')
    return c - 'a' + 26;
  if (c >= '0' && c <= '9')
    return c - '0' + 52;
  if (c == '+' || c == '-')
    return 62;
  if (c == '/' || c == '_')
    return 63;
  return -1;
}

/*
 * Strict base64 (standard or URL alphabet, optional padding, canonical
 * trailing bits). Returns the decoded length or -1; *out is malloc'ed.
 */
static long decode_base64(const char *s, size_t len, unsigned char **out) {
  size_t pad = 0;
  while (pad < 2 && len > pad && s[len - 1 - pad] == '=')
    pad++;
  size_t chars = len - pad, rem = chars % 4;
  if (rem == 1 || (pad && rem != 4 - pad))
    return -1;
  size_t size = chars / 4 * 3 + (rem ? rem - 1 : 0);
  if (size > MAX_FILE_BYTES) {
    *out = NULL;
    return (long)size;
  }
  unsigned char *buf = xmalloc(size + 1);
  uint32_t acc = 0;
  size_t at = 0;
  for (size_t i = 0; i < chars; i++) {
    int v = b64_value((unsigned char)s[i]);
    if (v < 0) {
      free(buf);
      return -1;
    }
    acc = (acc << 6) | (uint32_t)v;
    if (i % 4 == 3) {
      buf[at++] = (unsigned char)(acc >> 16);
      buf[at++] = (unsigned char)(acc >> 8);
      buf[at++] = (unsigned char)acc;
      acc = 0;
    }
  }
  /* Leftover bits beyond the last byte must be zero (canonical form). */
  if ((rem == 2 && (acc & 0xf)) || (rem == 3 && (acc & 0x3))) {
    free(buf);
    return -1;
  }
  if (rem == 2)
    buf[at++] = (unsigned char)(acc >> 4);
  else if (rem == 3) {
    buf[at++] = (unsigned char)(acc >> 10);
    buf[at++] = (unsigned char)(acc >> 2);
  }
  *out = buf;
  return (long)at;
}

static const struct {
  const char *ext, *type;
} mime_types[] = {
    {"txt", "text/plain"},        {"log", "text/plain"},
    {"conf", "text/plain"},       {"sh", "text/x-shellscript"},
    {"json", "application/json"}, {"html", "text/html"},
    {"css", "text/css"},          {"js", "text/javascript"},
    {"xml", "application/xml"},   {"csv", "text/csv"},
    {"md", "text/markdown"},      {"png", "image/png"},
    {"jpg", "image/jpeg"},        {"jpeg", "image/jpeg"},
    {"gif", "image/gif"},         {"svg", "image/svg+xml"},
    {"pdf", "application/pdf"},   {"gz", "application/gzip"},
    {"tar", "application/x-tar"}, {"zip", "application/zip"},
};

static const char *mime_from_name(const char *name) {
  const char *dot = strrchr(name, '.');
  if (dot)
    for (size_t i = 0; i < sizeof(mime_types) / sizeof(mime_types[0]); i++)
      if (!strcmp(dot + 1, mime_types[i].ext))
        return mime_types[i].type;
  return "application/octet-stream";
}

static const char *sniff_mime(const unsigned char *b, size_t n,
                              const char *path) {
  static const struct {
    const char *magic;
    size_t len;
    const char *type;
  } magic[] = {
      {"\x89PNG", 4, "image/png"},
      {"\xff\xd8\xff", 3, "image/jpeg"},
      {"GIF8", 4, "image/gif"},
      {"%PDF-", 5, "application/pdf"},
      {"\x1f\x8b", 2, "application/gzip"},
      {"PK\x03\x04", 4, "application/zip"},
  };
  for (size_t i = 0; i < sizeof(magic) / sizeof(magic[0]); i++)
    if (n >= magic[i].len && !memcmp(b, magic[i].magic, magic[i].len))
      return magic[i].type;
  const char *by_name = mime_from_name(path);
  if (strcmp(by_name, "application/octet-stream"))
    return by_name;
  size_t sample = n < 8192 ? n : 8192, control = 0;
  for (size_t i = 0; i < sample; i++) {
    if (!b[i])
      return "application/octet-stream";
    if (b[i] < 0x20 && b[i] != '\t' && b[i] != '\n' && b[i] != '\r')
      control++;
  }
  return control * 100 < sample || !sample ? "text/plain"
                                           : "application/octet-stream";
}

/* ---- file.fetch ------------------------------------------------------- */

static json_object *file_fetch(json_object *params) {
  json_object *err = NULL;
  const char *path = path_param(params, &err);
  if (!path)
    return err;
  if (json_field(params, "rootPath"))
    return fail("INVALID_PARAMS", "rootPath is not supported by this node",
                NULL);
  if (json_field(params, "transport"))
    return fail("INVALID_PARAMS",
                "binary file.fetch is not supported by this "
                "node",
                NULL);
  json_object *max_json = json_field(params, "maxBytes");
  double requested = max_json ? json_object_get_double(max_json) : 0;
  size_t max = requested >= 1 ? (size_t)requested : FETCH_DEFAULT_MAX_BYTES;
  if (max > MAX_FILE_BYTES)
    max = MAX_FILE_BYTES;

  char canonical[PATH_MAX];
  if ((err = resolve_read(path, flag(params, "followSymlinks"), canonical,
                          "file not found")))
    return err;
  int fd = open(canonical, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
    return failf(errno_code(errno), canonical, "open failed: %s",
                 strerror(errno));
  struct stat st = {0};
  if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
    int dir = S_ISDIR(st.st_mode);
    close(fd);
    return dir ? fail("IS_DIRECTORY", "path is a directory", canonical)
               : fail("READ_ERROR", "not a regular file", canonical);
  }
  if ((err = check_expected(params, canonical, &st))) {
    close(fd);
    return err;
  }
  if ((size_t)st.st_size > max) {
    char message[96];
    snprintf(message, sizeof(message), "file size %lld exceeds limit %zu",
             (long long)st.st_size, max);
    close(fd);
    return fail("FILE_TOO_LARGE", message, canonical);
  }

  json_object *r = ok_result(canonical);
  if (flag(params, "preflightOnly")) {
    close(fd);
    json_object_object_add(r, "size", json_object_new_int64(st.st_size));
    json_add_string(r, "mimeType", "");
    json_add_string(r, "base64", "");
    json_add_string(r, "sha256", "");
    json_add_bool(r, "preflightOnly", 1);
    json_object_object_add(r, "binding", existing_binding(&st));
    return r;
  }

  /* Read at most max + 1 bytes to notice a file that grew meanwhile. */
  unsigned char *data = xmalloc(max + 1);
  size_t len = 0;
  for (;;) {
    ssize_t n = read(fd, data + len, max + 1 - len);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0 || (len += (size_t)n) > max)
      break;
  }
  close(fd);
  if (len > max) {
    free(data);
    json_object_put(r);
    return fail("FILE_TOO_LARGE", "file grew beyond the authorized byte limit",
                canonical);
  }
  char sha[65];
  sha256_hex(data, len, sha);
  char *encoded = xmalloc(4 * ((len + 2) / 3) + 1);
  int encoded_len = EVP_EncodeBlock((unsigned char *)encoded, data, (int)len);
  json_object_object_add(r, "size", json_object_new_int64((int64_t)len));
  json_add_string(r, "mimeType", sniff_mime(data, len, canonical));
  json_object_object_add(r, "base64",
                         json_object_new_string_len(encoded, encoded_len));
  json_add_string(r, "sha256", sha);
  json_object_object_add(r, "binding", existing_binding(&st));
  free(encoded);
  free(data);
  return r;
}

/* ---- file.stat -------------------------------------------------------- */

static json_object *file_stat(json_object *params) {
  json_object *err = NULL;
  const char *path = path_param(params, &err);
  if (!path)
    return err;
  char canonical[PATH_MAX];
  if ((err = resolve_read(path, flag(params, "followSymlinks"), canonical,
                          "path not found")))
    return err;
  const char *expected = json_string(params, "expectedCanonicalPath");
  if (expected && strcmp(expected, canonical))
    return fail("CANONICAL_PATH_CHANGED",
                "resolved path differs from the authorized target", canonical);
  struct stat st;
  if (lstat(canonical, &st))
    return fail(errno_code(errno), "could not read file metadata", canonical);
  if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))
    return fail("UNSUPPORTED_FILE_TYPE",
                "only regular files and directories are supported", canonical);
  int fd = open(canonical, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0)
    return fail(errno_code(errno), "could not open the metadata target",
                canonical);
  int ok = !fstat(fd, &st);
  close(fd);
  if (!ok)
    return fail("READ_ERROR", "could not read file metadata", canonical);
  if ((err = check_expected(params, canonical, &st)))
    return err;
  json_object *r = ok_result(canonical);
  json_add_string(r, "type", S_ISDIR(st.st_mode) ? "directory" : "file");
  json_object_object_add(r, "size", json_object_new_int64(st.st_size));
  json_object_object_add(r, "mtimeMs",
                         json_object_new_double(mtime_ms(&st.st_mtim)));
  json_object_object_add(r, "binding", existing_binding(&st));
  if (flag(params, "preflightOnly"))
    json_add_bool(r, "preflightOnly", 1);
  return r;
}

/* ---- dir.list --------------------------------------------------------- */

static int compare_names(const void *a, const void *b) {
  return strcmp(*(char *const *)a, *(char *const *)b);
}

static json_object *dir_list(json_object *params) {
  json_object *err = NULL;
  const char *path = path_param(params, &err);
  if (!path)
    return err;
  json_object *max_json = json_field(params, "maxEntries");
  double requested = max_json ? json_object_get_double(max_json) : 0;
  size_t max = requested >= 1 ? (size_t)requested : DIR_LIST_DEFAULT_ENTRIES;
  if (max > DIR_LIST_MAX_ENTRIES)
    max = DIR_LIST_MAX_ENTRIES;
  size_t offset = 0;
  const char *token = json_string(params, "pageToken");
  if (token && *token && strspn(token, "0123456789") == strlen(token))
    offset = strtoul(token, NULL, 10);

  char canonical[PATH_MAX];
  if ((err = resolve_read(path, flag(params, "followSymlinks"), canonical,
                          "path not found")))
    return err;
  const char *expected = json_string(params, "expectedCanonicalPath");
  if (expected && strcmp(expected, canonical))
    return fail("CANONICAL_PATH_CHANGED",
                "resolved path differs from the authorized target", canonical);
  int fd = open(canonical, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return errno == ENOTDIR
               ? fail("IS_FILE", "path is not a directory", canonical)
               : failf(errno_code(errno), canonical, "stat failed: %s",
                       strerror(errno));
  struct stat st;
  if (fstat(fd, &st) || (err = check_expected(params, canonical, &st))) {
    close(fd);
    return err ? err : fail("READ_ERROR", "list failed", canonical);
  }
  json_object *r = ok_result(canonical);
  if (flag(params, "preflightOnly")) {
    close(fd);
    json_object_object_add(r, "entries", json_object_new_array());
    json_add_bool(r, "truncated", 0);
    json_add_bool(r, "preflight", 1);
    json_object_object_add(r, "binding", existing_binding(&st));
    return r;
  }

  DIR *dir = fdopendir(fd);
  if (!dir) {
    close(fd);
    json_object_put(r);
    return fail("READ_ERROR", "list failed", canonical);
  }
  size_t count = 0, cap = 64;
  char **names = xmalloc(cap * sizeof(*names));
  for (struct dirent *e; (e = readdir(dir));) {
    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
      continue;
    if (count == cap)
      names = xrealloc(names, (cap *= 2) * sizeof(*names));
    names[count] = strdup(e->d_name);
    if (!names[count])
      die("out of memory");
    count++;
  }
  qsort(names, count, sizeof(*names), compare_names);

  json_object *entries = json_object_new_array();
  for (size_t i = offset; i < count && i < offset + max; i++) {
    struct stat es;
    if (fstatat(dirfd(dir), names[i], &es, AT_SYMLINK_NOFOLLOW))
      continue;
    char full[PATH_MAX + NAME_MAX + 2];
    if (snprintf(full, sizeof(full), "%s/%s",
                 strcmp(canonical, "/") ? canonical : "",
                 names[i]) >= (int)sizeof(full))
      continue;
    int is_dir = S_ISDIR(es.st_mode);
    json_object *entry = json_object_new_object();
    json_add_string(entry, "name", names[i]);
    json_add_string(entry, "path", full);
    json_object_object_add(entry, "size",
                           json_object_new_int64(is_dir ? 0 : es.st_size));
    json_add_string(entry, "mimeType",
                    is_dir ? "inode/directory" : mime_from_name(names[i]));
    json_add_bool(entry, "isDir", is_dir);
    json_add_bool(entry, "isFile", S_ISREG(es.st_mode));
    json_object_object_add(entry, "mtime",
                           json_object_new_double(mtime_ms(&es.st_mtim)));
    json_object_array_add(entries, entry);
  }
  closedir(dir);
  for (size_t i = 0; i < count; i++)
    free(names[i]);
  free(names);

  int truncated = offset + max < count;
  json_object_object_add(r, "entries", entries);
  if (truncated) {
    char next[24];
    snprintf(next, sizeof(next), "%zu", offset + max);
    json_add_string(r, "nextPageToken", next);
  }
  json_add_bool(r, "truncated", truncated);
  json_object_object_add(r, "binding", existing_binding(&st));
  return r;
}

/* ---- file.write ------------------------------------------------------- */

static int write_all(int fd, const unsigned char *data, size_t len) {
  while (len) {
    ssize_t n = write(fd, data, len);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return -1;
    data += n;
    len -= (size_t)n;
  }
  return 0;
}

/*
 * Open the directory chain below the open directory dfd (consumed), creating
 * missing components when create is set. Returns the final directory fd.
 */
static int open_subdirs(int dfd, const char *relative, int create) {
  char buf[PATH_MAX];
  snprintf(buf, sizeof(buf), "%s", relative);
  for (char *part = strtok(buf, "/"); part; part = strtok(NULL, "/")) {
    if (create && mkdirat(dfd, part, 0777) && errno != EEXIST) {
      close(dfd);
      return -1;
    }
    int next =
        openat(dfd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    close(dfd);
    if (next < 0)
      return -1;
    dfd = next;
  }
  return dfd;
}

/*
 * Publish data as name inside directory dfd via a private temporary file:
 * renamed over an existing file when replace is set, otherwise linked so an
 * existing file is never replaced (EEXIST). 0 on success, errno otherwise.
 */
static int publish(int dfd, const char *name, const unsigned char *data,
                   size_t len, int replace) {
  char tmp[64];
  snprintf(tmp, sizeof(tmp), ".tiny-node-write.%ld.tmp", (long)getpid());
  int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
  if (fd < 0)
    return errno;
  int rc = write_all(fd, data, len) || fsync(fd) ? errno : 0;
  if (close(fd) && !rc)
    rc = errno;
  if (!rc && (replace ? renameat(dfd, tmp, dfd, name)
                      : linkat(dfd, tmp, dfd, name, 0)))
    rc = errno;
  unlinkat(dfd, tmp, 0);
  return rc;
}

struct write_target {
  char lexical[PATH_MAX];   /* normalised request */
  char canonical[PATH_MAX]; /* existing ancestor resolved + missing rest */
  char anchor[PATH_MAX];    /* canonical deepest existing ancestor dir */
  int parent_exists;
};

static json_object *resolve_write(const char *path, int follow,
                                  struct write_target *t) {
  if (normalize(path, t->lexical) || !strcmp(t->lexical, "/"))
    return fail("INVALID_PATH", "path must name a file", NULL);
  char ancestor[PATH_MAX];
  snprintf(ancestor, sizeof(ancestor), "%s", t->lexical);
  *strrchr(ancestor, '/') = 0;
  if (!*ancestor)
    strcpy(ancestor, "/");
  char parent[PATH_MAX];
  strcpy(parent, ancestor);
  struct stat st;
  while (stat(ancestor, &st)) {
    if (errno != ENOENT)
      return failf("WRITE_ERROR", NULL, "cannot resolve parent: %s",
                   strerror(errno));
    *strrchr(ancestor, '/') = 0;
    if (!*ancestor)
      strcpy(ancestor, "/");
  }
  if (!S_ISDIR(st.st_mode))
    return failf("WRITE_ERROR", NULL, "write anchor is not a directory: %s",
                 ancestor);
  if (!realpath(ancestor, t->anchor))
    return failf("WRITE_ERROR", NULL, "cannot resolve parent: %s",
                 strerror(errno));
  const char *rest =
      strcmp(ancestor, "/") ? t->lexical + strlen(ancestor) : t->lexical;
  if (snprintf(t->canonical, sizeof(t->canonical), "%s%s",
               strcmp(t->anchor, "/") ? t->anchor : "",
               rest) >= (int)sizeof(t->canonical))
    return fail("INVALID_PATH", "path too long", NULL);
  if (!follow && strcmp(ancestor, t->anchor))
    return fail("SYMLINK_REDIRECT", symlink_read_msg, t->canonical);
  t->parent_exists = !strcmp(ancestor, parent);
  return NULL;
}

static json_object *write_binding(const struct write_target *t,
                                  const struct stat *anchor_st,
                                  const struct stat *target_st) {
  char text[32];
  json_object *b = json_object_new_object();
  json_add_string(b, "kind", "write");
  json_add_string(b, "anchorPath", t->anchor);
  snprintf(text, sizeof(text), "%llu", (unsigned long long)anchor_st->st_dev);
  json_add_string(b, "anchorDevice", text);
  snprintf(text, sizeof(text), "%llu", (unsigned long long)anchor_st->st_ino);
  json_add_string(b, "anchorInode", text);
  if (target_st) {
    snprintf(text, sizeof(text), "%llu", (unsigned long long)target_st->st_dev);
    json_add_string(b, "targetDevice", text);
    snprintf(text, sizeof(text), "%llu", (unsigned long long)target_st->st_ino);
    json_add_string(b, "targetInode", text);
  }
  return b;
}

static json_object *write_done(const char *path, size_t len, const char *sha,
                               int overwritten, const struct stat *st) {
  json_object *r = ok_result(path);
  json_object_object_add(r, "size", json_object_new_int64((int64_t)len));
  json_add_string(r, "sha256", sha);
  json_add_bool(r, "overwritten", overwritten);
  json_object_object_add(r, "binding", existing_binding(st));
  return r;
}

static json_object *changed(const char *canonical) {
  return fail("CANONICAL_PATH_CHANGED",
              "filesystem identity differs from the authorized target",
              canonical);
}

/* Overwrite the bound existing file in place (keeps its identity). */
static json_object *write_bound_existing(const struct write_target *t,
                                         json_object *binding,
                                         const unsigned char *data, size_t len,
                                         const char *sha, int reject_links) {
  int fd = open(t->canonical, O_WRONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  struct stat st;
  if (fd < 0)
    return changed(t->canonical);
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) ||
      !identity_is(binding, "targetDevice", "targetInode", &st)) {
    close(fd);
    return changed(t->canonical);
  }
  if (reject_links && st.st_nlink > 1) {
    close(fd);
    return fail("HARDLINK_TARGET_DENIED",
                "refusing to overwrite a file with hard links", NULL);
  }
  int rc = ftruncate(fd, 0) || write_all(fd, data, len) || fsync(fd);
  if (close(fd) || rc)
    return failf("WRITE_ERROR", t->canonical, "failed to write file: %s",
                 strerror(errno));
  return write_done(t->canonical, len, sha, 1, &st);
}

/* Create a new file below the bound anchor directory. */
static json_object *write_bound_new(const struct write_target *t,
                                    json_object *binding,
                                    const unsigned char *data, size_t len,
                                    const char *sha) {
  const char *anchor = json_string(binding, "anchorPath");
  int dfd = anchor ? open(anchor, O_RDONLY | O_DIRECTORY | O_CLOEXEC) : -1;
  struct stat st;
  if (dfd < 0 || fstat(dfd, &st) ||
      !identity_is(binding, "anchorDevice", "anchorInode", &st)) {
    if (dfd >= 0)
      close(dfd);
    return changed(t->canonical);
  }
  size_t alen = strlen(anchor);
  const char *rel =
      !strcmp(anchor, "/") ? t->canonical + 1
      : !strncmp(t->canonical, anchor, alen) && t->canonical[alen] == '/'
          ? t->canonical + alen + 1
          : NULL;
  if (!rel || !*rel) {
    close(dfd);
    return fail("WRITE_ERROR", "write target is outside the authorized anchor",
                NULL);
  }
  char dirs[PATH_MAX];
  snprintf(dirs, sizeof(dirs), "%s", rel);
  char *slash = strrchr(dirs, '/');
  const char *name = rel;
  if (slash) {
    *slash = 0;
    name = rel + (slash - dirs) + 1;
    if ((dfd = open_subdirs(dfd, dirs, 1)) < 0)
      return failf("WRITE_ERROR", t->canonical,
                   "failed to create parent directories: %s", strerror(errno));
  }
  int rc = publish(dfd, name, data, len, 0);
  if (!rc && fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW))
    rc = errno;
  close(dfd);
  if (rc == EEXIST)
    return changed(t->canonical);
  if (rc)
    return failf(rc == EACCES || rc == EPERM ? "PERMISSION_DENIED"
                                             : "WRITE_ERROR",
                 t->canonical, "failed to write file: %s", strerror(rc));
  return write_done(t->canonical, len, sha, 0, &st);
}

/* Direct write without a Gateway preflight binding. */
static json_object *write_unbound(const struct write_target *t,
                                  const unsigned char *data, size_t len,
                                  const char *sha, int overwrite, int existed) {
  char dir[PATH_MAX];
  snprintf(dir, sizeof(dir), "%s", t->canonical);
  char *slash = strrchr(dir, '/');
  const char *name = t->canonical + (slash - dir) + 1;
  *slash = 0;
  int dfd = open(t->anchor, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  size_t alen = strcmp(t->anchor, "/") ? strlen(t->anchor) : 0;
  if (dfd >= 0 && strlen(dir) > alen)
    dfd = open_subdirs(dfd, dir + alen + 1, 1);
  if (dfd < 0)
    return failf("WRITE_ERROR", NULL, "failed to create parent directories: %s",
                 strerror(errno));
  int rc = publish(dfd, name, data, len, overwrite);
  struct stat st;
  if (!rc && fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW))
    rc = errno;
  close(dfd);
  if (rc == EEXIST)
    return failf("EXISTS_NO_OVERWRITE", NULL,
                 "file already exists and overwrite is false: %s",
                 t->canonical);
  if (rc)
    return failf(rc == EACCES || rc == EPERM ? "PERMISSION_DENIED"
                                             : "WRITE_ERROR",
                 NULL, "failed to write file: %s", strerror(rc));
  return write_done(t->canonical, len, sha, existed, &st);
}

static json_object *file_write(json_object *params) {
  json_object *err = NULL;
  const char *path = path_param(params, &err);
  if (!path)
    return err;
  json_object *content = json_field(params, "contentBase64");
  if (!content || !json_object_is_type(content, json_type_string))
    return fail("INVALID_BASE64", "contentBase64 is required", NULL);
  unsigned char *data = NULL;
  long len = decode_base64(json_object_get_string(content),
                           (size_t)json_object_get_string_len(content), &data);
  if (len < 0)
    return fail("INVALID_BASE64", "contentBase64 is not valid base64", NULL);
  if (!data) {
    char message[96];
    snprintf(message, sizeof(message),
             "decoded content is %ld bytes; maximum is %d bytes", len,
             MAX_FILE_BYTES);
    return fail("FILE_TOO_LARGE", message, NULL);
  }

  int overwrite = flag(params, "overwrite");
  int reject_links = flag(params, "rejectHardlinks");
  struct write_target t;
  json_object *binding = json_field(params, "expectedBinding");
  const char *kind = binding ? json_string(binding, "kind") : NULL;
  const char *expected_sha = json_string(params, "expectedSha256");
  char sha[65];
  sha256_hex(data, (size_t)len, sha);
  json_object *r = NULL;

  if ((r = resolve_write(path, flag(params, "followSymlinks"), &t)))
    goto out;
  const char *expected = json_string(params, "expectedCanonicalPath");
  if ((expected && strcmp(expected, t.canonical)) ||
      (binding && (!kind || strcmp(kind, "write")))) {
    r = expected && strcmp(expected, t.canonical)
            ? fail("CANONICAL_PATH_CHANGED",
                   "resolved path differs from the authorized target",
                   t.canonical)
            : changed(t.canonical);
    goto out;
  }
  if (!t.parent_exists && !flag(params, "createParents")) {
    char parent[PATH_MAX];
    snprintf(parent, sizeof(parent), "%s", t.lexical);
    *strrchr(parent, '/') = 0;
    r = failf("PARENT_NOT_FOUND", NULL, "parent directory does not exist: %s",
              *parent ? parent : "/");
    goto out;
  }

  struct stat target_st, anchor_st;
  int existed = !lstat(t.canonical, &target_st);
  if (existed && S_ISLNK(target_st.st_mode))
    r = failf("SYMLINK_TARGET_DENIED", NULL,
              "path is a symlink; refusing to write through it: %s",
              t.canonical);
  else if (existed && S_ISDIR(target_st.st_mode))
    r = failf("IS_DIRECTORY", NULL, "path resolves to a directory: %s",
              t.canonical);
  else if (existed && !overwrite)
    r = failf("EXISTS_NO_OVERWRITE", NULL,
              "file already exists and overwrite is false: %s", t.canonical);
  else if (existed && reject_links && target_st.st_nlink > 1)
    r = fail("HARDLINK_TARGET_DENIED",
             "refusing to overwrite a file with hard links", NULL);
  else if (!existed && errno != ENOENT)
    r = failf("WRITE_ERROR", NULL, "unexpected stat error: %s",
              strerror(errno));
  else if (expected_sha && strcasecmp(expected_sha, sha)) {
    char message[200];
    snprintf(message, sizeof(message),
             "sha256 mismatch: expected %.64s, got %s", expected_sha, sha);
    r = fail("INTEGRITY_FAILURE", message, t.canonical);
  }
  if (r)
    goto out;

  if (flag(params, "preflightOnly")) {
    if (stat(t.anchor, &anchor_st)) {
      r = failf("WRITE_ERROR", NULL, "cannot stat write anchor: %s",
                strerror(errno));
      goto out;
    }
    r = ok_result(t.canonical);
    json_object_object_add(r, "size", json_object_new_int64(len));
    json_add_string(r, "sha256", sha);
    json_add_bool(r, "overwritten", existed);
    json_object_object_add(
        r, "binding",
        write_binding(&t, &anchor_st, existed ? &target_st : NULL));
    if (reject_links)
      json_add_bool(r, "rejectHardlinks", 1);
  } else if (binding && json_string(binding, "targetDevice")) {
    r = write_bound_existing(&t, binding, data, (size_t)len, sha, reject_links);
  } else if (binding) {
    r = write_bound_new(&t, binding, data, (size_t)len, sha);
  } else {
    r = write_unbound(&t, data, (size_t)len, sha, overwrite, existed);
  }
out:
  free(data);
  return r;
}

/* ---- dispatch --------------------------------------------------------- */

int files_is_command(const char *command) {
  return !strcmp(command, "file.fetch") || !strcmp(command, "file.write") ||
         !strcmp(command, "dir.list") || !strcmp(command, "file.stat");
}

json_object *files_handle(const char *command, json_object *params) {
  if (!strcmp(command, "file.fetch"))
    return file_fetch(params);
  if (!strcmp(command, "file.write"))
    return file_write(params);
  if (!strcmp(command, "dir.list"))
    return dir_list(params);
  return file_stat(params);
}
