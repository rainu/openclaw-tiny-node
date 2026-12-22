/* Small helpers: private files, base64url, json-c accessors, memory. */
#ifndef TINY_NODE_UTIL_H
#define TINY_NODE_UTIL_H

#include <stddef.h>
#include <sys/stat.h>

#include <json-c/json.h>

/* Memory allocation that terminates the node when memory is exhausted. */
void *xmalloc(size_t size);
void *xrealloc(void *ptr, size_t size);

/* 1 if st is a regular file owned by the effective user with mode 0600 or
 * stricter. */
int private_file_ok(const struct stat *st);

/* 0 if path is a directory owned by the effective user with mode 0700 or
 * stricter. */
int check_private_dir(const char *path);

/*
 * Read a small private text file into out, trimming trailing newlines.
 * Returns the length, or -1 with errno set (ENOENT if missing, EACCES if
 * ownership or mode are too open, EFBIG if it does not fit).
 */
int read_private_text(const char *path, char *out, size_t cap);

/* Atomically replace path with text (mode 0600). 0 on success. */
int write_private_file(const char *path, const char *text);

/* Unpadded base64url encoding; out must hold 4 * ceil(n / 3) + 1 bytes. */
void base64url(const unsigned char *in, size_t n, char *out, size_t cap);

/* Borrowed member of a json object, or NULL. */
json_object *json_field(json_object *obj, const char *key);
/* Borrowed string member of a json object, or NULL if absent or no string. */
const char *json_string(json_object *obj, const char *key);
void json_add_string(json_object *obj, const char *key, const char *value);
void json_add_bool(json_object *obj, const char *key, int value);
/* Add a new reference to value, or JSON null when value is NULL. */
void json_add_copy_or_null(json_object *obj, const char *key,
                           json_object *value);

#endif
