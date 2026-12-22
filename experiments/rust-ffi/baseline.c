/* Narrow FFI benchmark: same task as rust.rs. Not an OpenClaw node. */
#define _GNU_SOURCE
#include <json-c/json.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) != -1) {
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
        if (memchr(line, 0, (size_t)n) != NULL) { fputs("NUL byte\n", stderr); free(line); return 1; }
        struct json_object *obj = json_tokener_parse(line);
        if (!obj) { fputs("invalid JSON\n", stderr); free(line); return 1; }
        unsigned char digest[SHA256_DIGEST_LENGTH];
        if (!SHA256((const unsigned char *)line, (size_t)n, digest)) {
            json_object_put(obj); free(line); return 1;
        }
        json_object_put(obj);
        for (size_t i = 0; i < sizeof digest; i++) printf("%02x", digest[i]);
        putchar('\n');
    }
    free(line);
    return ferror(stdin) ? 1 : 0;
}
