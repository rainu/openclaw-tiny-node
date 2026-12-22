#define _XOPEN_SOURCE 700
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <json-c/json.h>
#include <limits.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_FRAME 1048576
#define MAX_OUTPUT 200000
static SSL *tls;
static EVP_PKEY *identity;
static char device_id[65], pubkey[64], token[512];
static char state_dir[512], host[256], path[512], port[8];
static unsigned long next_id = 1;
static int approval_mode;
static json_object *pending_plan, *pending_env;
static char pending_exe[PATH_MAX];
static unsigned char pending_hash[SHA256_DIGEST_LENGTH];
static dev_t pending_cwd_dev;
static ino_t pending_cwd_ino;
static time_t pending_deadline;

static void die(const char *s) {
  fprintf(stderr, "tiny-node: %s\n", s);
  exit(1);
}
static int read_file(const char *p, char *out, size_t cap) {
  FILE *f = fopen(p, "r");
  if (!f)
    return -1;
  size_t n = fread(out, 1, cap - 1, f);
  fclose(f);
  out[n] = 0;
  while (n && (out[n - 1] == '\n' || out[n - 1] == '\r'))
    out[--n] = 0;
  return (int)n;
}
static int save_file(const char *p, const char *s) {
  char tmp[640];
  if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", p, (long)getpid()) >=
      (int)sizeof(tmp))
    return -1;
  int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    return -1;
  size_t n = strlen(s);
  int ok = write(fd, s, n) == (ssize_t)n && fsync(fd) == 0;
  if (close(fd))
    ok = 0;
  if (!ok) {
    unlink(tmp);
    return -1;
  }
  if (rename(tmp, p)) {
    unlink(tmp);
    return -1;
  }
  return 0;
}
static void b64url(const unsigned char *in, size_t n, char *out, size_t cap) {
  if (cap < 4 * ((n + 2) / 3) + 1)
    die("base64 buffer");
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
static void load_identity(void) {
  char f[600];
  snprintf(f, sizeof(f), "%s/device-key.pem", state_dir);
  FILE *fp = fopen(f, "r");
  if (fp) {
    struct stat key_stat;
    if (fstat(fileno(fp), &key_stat) || !S_ISREG(key_stat.st_mode) ||
        key_stat.st_uid != geteuid() || (key_stat.st_mode & 077))
      die("identity key permissions invalid");
    identity = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);
    if (!identity)
      die("invalid identity key");
  } else {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!c || EVP_PKEY_keygen_init(c) <= 0 ||
        EVP_PKEY_keygen(c, &identity) <= 0) {
      ERR_print_errors_fp(stderr);
      die("key generation failed");
    }
    EVP_PKEY_CTX_free(c);
    int fd = open(f, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
      die("cannot create identity key");
    fp = fdopen(fd, "w");
    if (!fp ||
        PEM_write_PrivateKey(fp, identity, NULL, NULL, 0, NULL, NULL) != 1 ||
        fclose(fp) != 0)
      die("cannot save identity key");
  }
  unsigned char raw[32], hash[32];
  size_t n = sizeof(raw);
  if (EVP_PKEY_get_raw_public_key(identity, raw, &n) <= 0 || n != 32)
    die("invalid public key");
  SHA256(raw, 32, hash);
  for (int i = 0; i < 32; i++)
    sprintf(device_id + i * 2, "%02x", hash[i]);
  b64url(raw, 32, pubkey, sizeof(pubkey));
  snprintf(f, sizeof(f), "%s/device-token", state_dir);
  if (access(f, F_OK) == 0) {
    struct stat token_stat;
    if (stat(f, &token_stat) || !S_ISREG(token_stat.st_mode) ||
        token_stat.st_uid != geteuid() || (token_stat.st_mode & 077))
      die("device token permissions invalid");
    if (read_file(f, token, sizeof(token)) <= 0)
      die("device token unreadable");
  }
}
static const char *jstr(json_object *o, const char *k) {
  json_object *v = NULL;
  return o && json_object_object_get_ex(o, k, &v) &&
                 json_object_is_type(v, json_type_string)
             ? json_object_get_string(v)
             : NULL;
}
static json_object *jget(json_object *o, const char *k) {
  json_object *v = NULL;
  return o && json_object_object_get_ex(o, k, &v) ? v : NULL;
}
static void addstr(json_object *o, const char *k, const char *v) {
  json_object_object_add(o, k, json_object_new_string(v ? v : ""));
}
static void addbool(json_object *o, const char *k, int v) {
  json_object_object_add(o, k, json_object_new_boolean(v));
}
static int ssl_write_all(const void *p, size_t n) {
  const unsigned char *b = p;
  while (n) {
    int r = SSL_write(tls, b, (int)n);
    if (r <= 0)
      return -1;
    b += r;
    n -= r;
  }
  return 0;
}
static int ssl_read_all(void *p, size_t n) {
  unsigned char *b = p;
  while (n) {
    int r = SSL_read(tls, b, (int)n);
    if (r <= 0)
      return -1;
    b += r;
    n -= r;
  }
  return 0;
}
static int ws_send(int op, const void *data, size_t n) {
  unsigned char h[14], mask[4];
  size_t x = 0;
  h[x++] = 0x80 | op;
  if (n < 126)
    h[x++] = 0x80 | (unsigned char)n;
  else if (n < 65536) {
    h[x++] = 0x80 | 126;
    h[x++] = n >> 8;
    h[x++] = n;
  } else {
    h[x++] = 0x80 | 127;
    for (int i = 7; i >= 0; i--)
      h[x++] = (unsigned char)(n >> (8 * i));
  }
  if (RAND_bytes(mask, 4) != 1)
    return -1;
  memcpy(h + x, mask, 4);
  x += 4;
  if (ssl_write_all(h, x))
    return -1;
  const unsigned char *b = data;
  unsigned char chunk[1024];
  for (size_t off = 0; off < n;) {
    size_t z = n - off;
    if (z > sizeof(chunk))
      z = sizeof(chunk);
    for (size_t i = 0; i < z; i++)
      chunk[i] = b[off + i] ^ mask[(off + i) % 4];
    if (ssl_write_all(chunk, z))
      return -1;
    off += z;
  }
  return 0;
}
static int ws_json(json_object *o) {
  const char *s = json_object_to_json_string_ext(o, JSON_C_TO_STRING_PLAIN);
  return ws_send(1, s, strlen(s));
}
static char *ws_recv(void) {
  for (;;) {
    unsigned char h[2], ext[8];
    if (ssl_read_all(h, 2))
      return NULL;
    int op = h[0] & 15;
    if ((h[0] & 0x80) == 0 || (h[1] & 0x80))
      return NULL;
    uint64_t n = h[1] & 127;
    if (n == 126) {
      if (ssl_read_all(ext, 2))
        return NULL;
      n = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (n == 127) {
      if (ssl_read_all(ext, 8))
        return NULL;
      n = 0;
      for (int i = 0; i < 8; i++)
        n = (n << 8) | ext[i];
    }
    if (n > MAX_FRAME)
      return NULL;
    char *b = malloc((size_t)n + 1);
    if (!b)
      die("out of memory");
    if (ssl_read_all(b, (size_t)n)) {
      free(b);
      return NULL;
    }
    b[n] = 0;
    if (op == 9) {
      ws_send(10, b, (size_t)n);
      free(b);
      continue;
    }
    if (op == 8) {
      free(b);
      return NULL;
    }
    if (op == 10) {
      free(b);
      continue;
    }
    if (op != 1) {
      free(b);
      return NULL;
    }
    return b;
  }
}
static int parse_url(const char *u) {
  if (strncmp(u, "wss://", 6))
    return -1;
  u += 6;
  const char *slash = strchr(u, '/');
  const char *end = slash ? slash : u + strlen(u);
  const char *colon = memchr(u, ':', (size_t)(end - u));
  size_t h = (size_t)((colon ? colon : end) - u);
  if (h == 0 || h >= sizeof(host))
    return -1;
  memcpy(host, u, h);
  host[h] = 0;
  if (colon) {
    size_t p = (size_t)(end - colon - 1);
    if (!p || p >= sizeof(port))
      return -1;
    memcpy(port, colon + 1, p);
    port[p] = 0;
  } else
    strcpy(port, "443");
  snprintf(path, sizeof(path), "%s", slash ? slash : "/");
  return 0;
}
static int connect_tls(void) {
  SSL_CTX *ctx = NULL;
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *ai = NULL, *it;
  int fd = -1;
  if (getaddrinfo(host, port, &hints, &ai))
    return -1;
  for (it = ai; it; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd >= 0 && connect(fd, it->ai_addr, it->ai_addrlen) == 0)
      break;
    if (fd >= 0)
      close(fd);
    fd = -1;
  }
  freeaddrinfo(ai);
  if (fd < 0)
    return -1;
  ctx = SSL_CTX_new(TLS_client_method());
  if (!ctx)
    goto fail;
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  if (SSL_CTX_set_default_verify_paths(ctx) != 1)
    goto fail;
  tls = SSL_new(ctx);
  SSL_CTX_free(ctx);
  ctx = NULL;
  if (!tls)
    goto fail;
  SSL_set_tlsext_host_name(tls, host);
  X509_VERIFY_PARAM_set1_host(SSL_get0_param(tls), host, 0);
  SSL_set_fd(tls, fd);
  fd = -1;
  if (SSL_connect(tls) != 1 || SSL_get_verify_result(tls) != X509_V_OK)
    goto fail;
  unsigned char nonce[16];
  char key[32], accept[64], combined[128];
  if (RAND_bytes(nonce, sizeof(nonce)) != 1)
    goto fail;
  EVP_EncodeBlock((unsigned char *)key, nonce, 16);
  snprintf(combined, sizeof(combined), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
           key);
  unsigned char sha[20];
  SHA1((unsigned char *)combined, strlen(combined), sha);
  EVP_EncodeBlock((unsigned char *)accept, sha, 20);
  char req[1200];
  int n = snprintf(
      req, sizeof(req),
      "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: "
      "Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
      path, host, key);
  if (n < 0 || n >= (int)sizeof(req) || ssl_write_all(req, n))
    goto fail;
  char resp[4096];
  size_t len = 0;
  while (len < sizeof(resp) - 1) {
    if (ssl_read_all(resp + len, 1))
      goto fail;
    len++;
    if (len >= 4 && !memcmp(resp + len - 4, "\r\n\r\n", 4))
      break;
  }
  resp[len] = 0;
  if (len >= sizeof(resp) - 1 || strncmp(resp, "HTTP/1.1 101 ", 13) ||
      !strstr(resp, "Upgrade: websocket") || !strstr(resp, accept))
    goto fail;
  return 0;
fail:
  if (ctx)
    SSL_CTX_free(ctx);
  if (tls) {
    SSL_free(tls);
    tls = NULL;
  }
  if (fd >= 0)
    close(fd);
  return -1;
}
static json_object *request(const char *method, json_object *params) {
  json_object *r = json_object_new_object();
  char id[32];
  snprintf(id, sizeof(id), "%lu", next_id++);
  addstr(r, "type", "req");
  addstr(r, "id", id);
  addstr(r, "method", method);
  json_object_object_add(r, "params", params);
  return r;
}
static void connect_frame(const char *nonce, int64_t ts,
                          const char *bootstrap) {
  const char *auth = token[0] ? token : bootstrap;
  char payload[1200];
  int n = snprintf(payload, sizeof(payload),
                   "v3|%s|node-host|node|node||%lld|%s|%s|linux|linux",
                   device_id, (long long)ts, auth ? auth : "", nonce);
  if (n < 0 || n >= (int)sizeof(payload))
    die("auth payload too long");
  EVP_MD_CTX *c = EVP_MD_CTX_new();
  size_t siglen = 64;
  unsigned char sig[64];
  if (!c || EVP_DigestSignInit(c, NULL, NULL, NULL, identity) <= 0 ||
      EVP_DigestSign(c, sig, &siglen, (unsigned char *)payload, (size_t)n) <= 0)
    die("device signing failed");
  EVP_MD_CTX_free(c);
  char signature[128];
  b64url(sig, siglen, signature, sizeof(signature));
  json_object *p = json_object_new_object(), *client = json_object_new_object(),
              *dev = json_object_new_object(), *a = json_object_new_object();
  json_object_object_add(p, "minProtocol", json_object_new_int(4));
  json_object_object_add(p, "maxProtocol", json_object_new_int(4));
  addstr(client, "id", "node-host");
  addstr(client, "version", "0.1.0");
  addstr(client, "platform", "linux");
  addstr(client, "deviceFamily", "linux");
  addstr(client, "mode", "node");
  json_object_object_add(p, "client", client);
  addstr(p, "role", "node");
  json_object_object_add(p, "scopes", json_object_new_array());
  json_object *caps = json_object_new_array();
  json_object_array_add(caps, json_object_new_string("system"));
  json_object_object_add(p, "caps", caps);
  json_object *cmds = json_object_new_array();
  json_object_array_add(cmds, json_object_new_string("system.run.prepare"));
  json_object_array_add(cmds, json_object_new_string("system.run"));
  json_object_object_add(p, "commands", cmds);
  json_object_object_add(p, "permissions", json_object_new_object());
  if (auth && *auth)
    addstr(a, token[0] ? "token" : "bootstrapToken", auth);
  json_object_object_add(p, "auth", a);
  addstr(dev, "id", device_id);
  addstr(dev, "publicKey", pubkey);
  addstr(dev, "signature", signature);
  json_object_object_add(dev, "signedAt", json_object_new_int64(ts));
  addstr(dev, "nonce", nonce);
  json_object_object_add(p, "device", dev);
  json_object *r = request("connect", p);
  ws_json(r);
  json_object_put(r);
}
static char *quote_command(json_object *argv) {
  size_t cap = 8192, at = 0;
  char *out = malloc(cap);
  if (!out)
    die("oom");
  for (size_t i = 0; i < json_object_array_length(argv); i++) {
    const char *s = json_object_get_string(json_object_array_get_idx(argv, i));
    if (i)
      out[at++] = ' ';
    int quoted = !*s || strchr(s, '"') != NULL;
    for (const char *p = s; *p; p++)
      if (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        quoted = 1;
    if (quoted)
      out[at++] = '"';
    for (const char *p = s; *p; p++) {
      if (at + 8 >= cap)
        die("command too long");
      if (*p == '"')
        out[at++] = '\\';
      out[at++] = *p;
    }
    if (quoted)
      out[at++] = '"';
  }
  out[at] = 0;
  return out;
}
static int valid_env(json_object *env) {
  if (!env)
    return 1;
  if (!json_object_is_type(env, json_type_object))
    return 0;
  json_object_object_foreach(env, key, value) {
    size_t n = strlen(key);
    if (!n || n > 128 ||
        !((key[0] >= 'A' && key[0] <= 'Z') ||
          (key[0] >= 'a' && key[0] <= 'z') || key[0] == '_') ||
        !json_object_is_type(value, json_type_string) ||
        json_object_get_string_len(value) > 8192)
      return 0;
    for (size_t i = 1; i < n; i++)
      if (!((key[i] >= 'A' && key[i] <= 'Z') ||
            (key[i] >= 'a' && key[i] <= 'z') ||
            (key[i] >= '0' && key[i] <= '9') || key[i] == '_'))
        return 0;
    if (!strcmp(key, "PATH") || !strcmp(key, "LD_PRELOAD") ||
        !strncmp(key, "LD_", 3) || !strncmp(key, "DYLD_", 5) ||
        !strcmp(key, "BASH_ENV") || !strcmp(key, "ENV") ||
        !strcmp(key, "NODE_OPTIONS") || !strcmp(key, "PYTHONPATH") ||
        !strcmp(key, "PYTHONHOME") || !strcmp(key, "PERL5OPT") ||
        !strcmp(key, "RUBYOPT"))
      return 0;
  }
  return 1;
}
static void clear_pending(void) {
  if (pending_plan)
    json_object_put(pending_plan);
  if (pending_env)
    json_object_put(pending_env);
  pending_plan = pending_env = NULL;
  pending_exe[0] = 0;
  pending_deadline = 0;
}
static int hash_file(const char *path,
                     unsigned char digest[SHA256_DIGEST_LENGTH]) {
  FILE *f = fopen(path, "rb");
  if (!f)
    return -1;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  unsigned char buf[4096];
  int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
  size_t n;
  while (ok && (n = fread(buf, 1, sizeof(buf), f)) > 0)
    ok = EVP_DigestUpdate(ctx, buf, n) == 1;
  ok = ok && !ferror(f);
  unsigned int len = 0;
  if (ok)
    ok = EVP_DigestFinal_ex(ctx, digest, &len) == 1 &&
         len == SHA256_DIGEST_LENGTH;
  EVP_MD_CTX_free(ctx);
  fclose(f);
  return ok ? 0 : -1;
}
static int direct_executable(const char *input, char out[PATH_MAX],
                             unsigned char digest[SHA256_DIGEST_LENGTH]) {
  if (!input || input[0] != '/' || !realpath(input, out))
    return -1;
  const char *base = strrchr(out, '/');
  base = base ? base + 1 : out;
  const char *blocked[] = {"sh",  "ash",    "bash",    "dash", "zsh",  "fish",
                           "env", "python", "python3", "perl", "ruby", "node",
                           "lua", "php",    "awk",     "sed",  NULL};
  for (int i = 0; blocked[i]; i++)
    if (!strcmp(base, blocked[i]))
      return -1;
  struct stat st;
  if (stat(out, &st) || !S_ISREG(st.st_mode) || access(out, X_OK) ||
      (st.st_mode & 022))
    return -1;
  FILE *f = fopen(out, "rb");
  if (!f)
    return -1;
  int a = fgetc(f), b = fgetc(f);
  fclose(f);
  if (a == '#' && b == '!')
    return -1;
  return hash_file(out, digest);
}
static json_object *approval_snapshot(void) {
  json_object *s = json_object_new_object();
  addstr(s, "security", "full");
  addstr(s, "ask", "always");
  addstr(s, "askFallback", "deny");
  addbool(s, "autoAllowSkills", 0);
  json_object_object_add(s, "allowlistRules", json_object_new_array());
  return s;
}
static int is_simple_word(unsigned char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' || c == '-';
}
static json_object *parse_simple_shell_command(const char *text) {
  if (!text || strlen(text) > 8192)
    return NULL;
  json_object *av = json_object_new_array();
  const char *p = text;
  while (*p) {
    while (*p == ' ' || *p == '\t')
      p++;
    if (!*p)
      break;
    const char *start = p;
    while (*p && *p != ' ' && *p != '\t') {
      if (!is_simple_word((unsigned char)*p)) {
        json_object_put(av);
        return NULL;
      }
      p++;
    }
    if (json_object_array_length(av) >= 128) {
      json_object_put(av);
      return NULL;
    }
    json_object_array_add(av,
                          json_object_new_string_len(start, (int)(p - start)));
  }
  if (!json_object_array_length(av)) {
    json_object_put(av);
    return NULL;
  }
  return av;
}
static int is_shell_wrapper(json_object *av) {
  if (!av || !json_object_is_type(av, json_type_array) ||
      json_object_array_length(av) != 3)
    return 0;
  json_object *program_json = json_object_array_get_idx(av, 0);
  json_object *flag_json = json_object_array_get_idx(av, 1);
  const char *program =
      program_json && json_object_is_type(program_json, json_type_string)
          ? json_object_get_string(program_json)
          : NULL;
  const char *flag =
      flag_json && json_object_is_type(flag_json, json_type_string)
          ? json_object_get_string(flag_json)
          : NULL;
  if (!program || !flag || (strcmp(flag, "-c") && strcmp(flag, "-lc")))
    return 0;
  const char *base = strrchr(program, '/');
  base = base ? base + 1 : program;
  return !strcmp(base, "sh") || !strcmp(base, "ash") || !strcmp(base, "bash") ||
         !strcmp(base, "dash");
}
// Release temporary command data on a failed prepare without changing pending
// state.
static const char *prepare_error(json_object *owned, json_object *pinned,
                                 const char *message) {
  if (pinned)
    json_object_put(pinned);
  if (owned)
    json_object_put(owned);
  return message;
}
static const char *prepare_approval(json_object *params, json_object *plan) {
  if (pending_plan && time(NULL) <= pending_deadline)
    return "another approval is already pending";
  clear_pending();
  json_object *av = jget(params, "command"), *env = jget(params, "env");
  if (!av || !json_object_is_type(av, json_type_array) ||
      json_object_array_length(av) < 1 || json_object_array_length(av) > 128)
    return "direct command required";
  json_object *owned = NULL;
  if (is_shell_wrapper(av)) {
    json_object *text = json_object_array_get_idx(av, 2);
    owned = text && json_object_is_type(text, json_type_string)
                ? parse_simple_shell_command(json_object_get_string(text))
                : NULL;
    if (!owned)
      return "approval supports only simple direct shell commands";
    av = owned;
  }
  if (!valid_env(env))
    return prepare_error(owned, NULL, "environment override rejected");
  char exe[PATH_MAX], cwd[PATH_MAX];
  unsigned char digest[SHA256_DIGEST_LENGTH];
  json_object *first = json_object_array_get_idx(av, 0);
  if (!first || !json_object_is_type(first, json_type_string) ||
      direct_executable(json_object_get_string(first), exe, digest))
    return prepare_error(owned, NULL,
                         "approval requires a stable direct executable");
  const char *exe_base = strrchr(exe, '/');
  exe_base = exe_base ? exe_base + 1 : exe;
  if (!strcmp(exe_base, "busybox")) {
    json_object *applet = json_object_array_length(av) > 1
                              ? json_object_array_get_idx(av, 1)
                              : NULL;
    const char *name = applet && json_object_is_type(applet, json_type_string)
                           ? json_object_get_string(applet)
                           : NULL;
    if (!name || (strcmp(name, "echo") && strcmp(name, "printf") &&
                  strcmp(name, "true") && strcmp(name, "false") &&
                  strcmp(name, "id") && strcmp(name, "uname")))
      return prepare_error(owned, NULL,
                           "BusyBox applet not supported for approval");
  }
  const char *requested_cwd = jstr(params, "cwd");
  if (!realpath(requested_cwd ? requested_cwd : ".", cwd))
    return prepare_error(owned, NULL, "approval working directory unavailable");
  struct stat st;
  if (stat(cwd, &st) || !S_ISDIR(st.st_mode))
    return prepare_error(owned, NULL, "approval working directory invalid");
  json_object *pinned = json_object_new_array();
  json_object_array_add(pinned, json_object_new_string(exe));
  for (size_t i = 1; i < json_object_array_length(av); i++) {
    json_object *v = json_object_array_get_idx(av, i);
    if (!v || !json_object_is_type(v, json_type_string))
      return prepare_error(owned, pinned, "command arguments invalid");
    const char *arg = json_object_get_string(v);
    if (strchr(arg, '\n') || strchr(arg, '\r'))
      return prepare_error(owned, pinned,
                           "multiline arguments unsupported for approval");
    json_object_array_add(pinned, json_object_get(v));
  }
  json_object_object_add(plan, "argv", pinned);
  addstr(plan, "cwd", cwd);
  char *command = quote_command(pinned);
  addstr(plan, "commandText", command);
  free(command);
  json_object_object_add(plan, "commandPreview", json_object_new_null());
  json_object *agent = jget(params, "agentId"),
              *session = jget(params, "sessionKey");
  json_object_object_add(
      plan, "agentId", agent ? json_object_get(agent) : json_object_new_null());
  json_object_object_add(plan, "sessionKey",
                         session ? json_object_get(session)
                                 : json_object_new_null());
  json_object_object_add(plan, "policySnapshot", approval_snapshot());
  pending_plan = json_object_get(plan);
  if (env)
    pending_env = json_object_get(env);
  snprintf(pending_exe, sizeof(pending_exe), "%s", exe);
  memcpy(pending_hash, digest, sizeof(digest));
  pending_cwd_dev = st.st_dev;
  pending_cwd_ino = st.st_ino;
  pending_deadline = time(NULL) + 1800;
  if (owned)
    json_object_put(owned);
  return NULL;
}
static int same_optional(json_object *a, json_object *b) {
  if (!a || json_object_is_type(a, json_type_null))
    return !b || json_object_is_type(b, json_type_null);
  return b && json_object_equal(a, b);
}
static int verify_approval(json_object *params) {
  if (!pending_plan || time(NULL) > pending_deadline)
    return 0;
  const char *decision = jstr(params, "approvalDecision");
  json_object *approved = jget(params, "approved");
  if (jget(params, "approvalSource") ||
      !((approved && json_object_get_boolean(approved)) ||
        (decision && (!strcmp(decision, "allow-once") ||
                      !strcmp(decision, "allow-always")))))
    return 0;
  json_object *given = jget(params, "systemRunPlan");
  json_object *command = jget(params, "command");
  if (!given || !command || !json_object_equal(given, pending_plan) ||
      !json_object_equal(command, jget(pending_plan, "argv")) ||
      !same_optional(jget(params, "cwd"), jget(pending_plan, "cwd")) ||
      !same_optional(jget(params, "agentId"), jget(pending_plan, "agentId")) ||
      !same_optional(jget(params, "sessionKey"),
                     jget(pending_plan, "sessionKey")) ||
      !same_optional(jget(params, "env"), pending_env))
    return 0;
  struct stat st;
  unsigned char digest[SHA256_DIGEST_LENGTH];
  const char *cwd = jstr(pending_plan, "cwd");
  char resolved[PATH_MAX];
  if (!cwd || !realpath(cwd, resolved) || strcmp(cwd, resolved) ||
      stat(cwd, &st) || st.st_dev != pending_cwd_dev ||
      st.st_ino != pending_cwd_ino ||
      direct_executable(pending_exe, resolved, digest) ||
      strcmp(resolved, pending_exe) ||
      memcmp(digest, pending_hash, sizeof(digest)))
    return 0;
  return 1;
}
static json_object *run_process(json_object *params) {
  json_object *argv = jget(params, "command");
  if (!argv || !json_object_is_type(argv, json_type_array)) {
    return NULL;
  }
  size_t argc = json_object_array_length(argv);
  if (argc < 1 || argc > 128)
    return NULL;
  char **av = calloc(argc + 1, sizeof(char *));
  for (size_t i = 0; i < argc; i++) {
    json_object *v = json_object_array_get_idx(argv, i);
    if (!json_object_is_type(v, json_type_string)) {
      free(av);
      return NULL;
    }
    av[i] = (char *)json_object_get_string(v);
  }
  int outp[2], errp[2];
  if (pipe(outp) || pipe(errp))
    die("pipe failed");
  pid_t pid = fork();
  if (pid < 0)
    die("fork failed");
  if (pid == 0) {
    setpgid(0, 0);
    close(outp[0]);
    close(errp[0]);
    dup2(outp[1], 1);
    dup2(errp[1], 2);
    close(outp[1]);
    close(errp[1]);
    const char *cwd = jstr(params, "cwd");
    if (cwd && chdir(cwd)) {
      _exit(127);
    }
    json_object *env = jget(params, "env");
    if (env && json_object_is_type(env, json_type_object)) {
      json_object_object_foreach(env, key, value) {
        if (json_object_is_type(value, json_type_string))
          setenv(key, json_object_get_string(value), 1);
      }
    }
    execvp(av[0], av);
    _exit(127);
  }
  free(av);
  close(outp[1]);
  close(errp[1]);
  char stdout_buf[MAX_OUTPUT + 1], stderr_buf[MAX_OUTPUT + 1];
  size_t on = 0, en = 0;
  int open_out = 1, open_err = 1, status = 0, timed = 0, truncated = 0;
  json_object *t = jget(params, "timeoutMs");
  int64_t timeout = t ? json_object_get_int64(t) : 1800000;
  if (timeout <= 0 || timeout > 3600000)
    timeout = 1800000;
  struct timespec st;
  clock_gettime(CLOCK_MONOTONIC, &st);
  int exited = 0;
  while (open_out || open_err || !exited) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t elapsed =
        (now.tv_sec - st.tv_sec) * 1000 + (now.tv_nsec - st.tv_nsec) / 1000000;
    if (elapsed > timeout && !timed) {
      kill(-pid, SIGKILL);
      timed = 1;
    }
    struct pollfd pf[2];
    int count = 0;
    if (open_out)
      pf[count++] = (struct pollfd){.fd = outp[0], .events = POLLIN};
    if (open_err)
      pf[count++] = (struct pollfd){.fd = errp[0], .events = POLLIN};
    poll(pf, count, 100);
    for (int i = 0; i < count; i++)
      if (pf[i].revents & (POLLIN | POLLHUP | POLLERR)) {
        char b[4096];
        ssize_t n = read(pf[i].fd, b, sizeof(b));
        if (n <= 0) {
          if (pf[i].fd == outp[0]) {
            close(outp[0]);
            open_out = 0;
          } else {
            close(errp[0]);
            open_err = 0;
          }
        } else {
          char *dest = pf[i].fd == outp[0] ? stdout_buf : stderr_buf;
          size_t *sz = pf[i].fd == outp[0] ? &on : &en;
          size_t space = MAX_OUTPUT - on - en;
          size_t take = (size_t)n < space ? (size_t)n : space;
          if (take) {
            memcpy(dest + *sz, b, take);
            *sz += take;
          }
          if (take < (size_t)n)
            truncated = 1;
        }
      }
    if (!exited) {
      pid_t r = waitpid(pid, &status, WNOHANG);
      if (r == pid)
        exited = 1;
    }
  }
  stdout_buf[on] = 0;
  stderr_buf[en] = 0;
  json_object *r = json_object_new_object();
  if (WIFEXITED(status))
    json_object_object_add(r, "exitCode",
                           json_object_new_int(WEXITSTATUS(status)));
  addbool(r, "timedOut", timed);
  addbool(r, "success",
          WIFEXITED(status) && WEXITSTATUS(status) == 0 && !timed);
  addstr(r, "stdout", stdout_buf);
  addstr(r, "stderr", stderr_buf);
  addbool(r, "truncated", truncated);
  if (WIFSIGNALED(status)) {
    char b[64];
    snprintf(b, sizeof(b), "Command terminated by signal %d", WTERMSIG(status));
    addstr(r, "error", b);
  }
  return r;
}
static void invoke(json_object *p) {
  const char *id = jstr(p, "id"), *node = jstr(p, "nodeId"),
             *cmd = jstr(p, "command"), *raw = jstr(p, "paramsJSON");
  if (!id || !node || strcmp(node, device_id) || !cmd)
    return;
  json_object *r = json_object_new_object();
  addstr(r, "id", id);
  addstr(r, "nodeId", node);
  json_object *params = raw ? json_tokener_parse(raw) : NULL;
  if (!params)
    params = json_object_new_object();
  json_object *payload = NULL;
  const char *err = NULL;
  if (!strcmp(cmd, "system.run.prepare")) {
    json_object *av = jget(params, "command");
    if (!av || !json_object_is_type(av, json_type_array) ||
        !json_object_array_length(av))
      err = "command required";
    else {
      payload = json_object_new_object();
      json_object *plan = json_object_new_object();
      if (approval_mode)
        err = prepare_approval(params, plan);
      else {
        json_object_object_add(plan, "argv", json_object_get(av));
        json_object *cwd = jget(params, "cwd");
        json_object_object_add(
            plan, "cwd", cwd ? json_object_get(cwd) : json_object_new_null());
        char *command = quote_command(av);
        addstr(plan, "commandText", command);
        free(command);
        json_object_object_add(plan, "commandPreview", json_object_new_null());
        json_object *agent = jget(params, "agentId"),
                    *session = jget(params, "sessionKey");
        json_object_object_add(plan, "agentId",
                               agent ? json_object_get(agent)
                                     : json_object_new_null());
        json_object_object_add(plan, "sessionKey",
                               session ? json_object_get(session)
                                       : json_object_new_null());
      }
      if (err) {
        json_object_put(plan);
        json_object_put(payload);
        payload = NULL;
      } else {
        json_object_object_add(payload, "plan", plan);
        json_object *pol = json_object_new_object();
        addstr(pol, "security", "full");
        addstr(pol, "ask", approval_mode ? "always" : "off");
        json_object_object_add(payload, "execPolicy", pol);
        json_object *cover = json_object_new_object();
        addbool(cover, "complete", 0);
        json_object_object_add(cover, "patterns", json_object_new_array());
        json_object_object_add(payload, "allowAlwaysCoverage", cover);
      }
    }
  } else if (!strcmp(cmd, "system.run")) {
    json_object *pty = jget(params, "pty"), *env = jget(params, "env");
    json_object *approved = jget(params, "approved");
    if (approval_mode && !verify_approval(params))
      err = "SYSTEM_RUN_DENIED: approval missing, changed, or expired";
    else if (!approval_mode &&
             ((approved && json_object_get_boolean(approved)) ||
              jstr(params, "approvalSource") ||
              jstr(params, "approvalDecision")))
      err = "approval-backed execution is not supported by this node";
    else if (pty && json_object_get_boolean(pty))
      err = "PTY unsupported";
    else if (!valid_env(env))
      err = "environment override rejected";
    else
      payload = run_process(params);
    if (approval_mode)
      clear_pending();
  } else
    err = "command unsupported";
  addbool(r, "ok", payload != NULL);
  if (payload) {
    addstr(r, "payloadJSON",
           json_object_to_json_string_ext(payload, JSON_C_TO_STRING_PLAIN));
    json_object_put(payload);
  } else {
    json_object *e = json_object_new_object();
    addstr(e, "code", err ? "INVALID_REQUEST" : "UNAVAILABLE");
    addstr(e, "message", err ? err : "command failed");
    json_object_object_add(r, "error", e);
  }
  json_object *req = request("node.invoke.result", r);
  ws_json(req);
  json_object_put(req);
  json_object_put(params);
}
int main(int argc, char **argv) {
  const char *url = NULL, *bootstrap_path = NULL;
  int allow = 0;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--url") && i + 1 < argc)
      url = argv[++i];
    else if (!strcmp(argv[i], "--state-dir") && i + 1 < argc)
      snprintf(state_dir, sizeof(state_dir), "%s", argv[++i]);
    else if (!strcmp(argv[i], "--bootstrap-token-file") && i + 1 < argc)
      bootstrap_path = argv[++i];
    else if (!strcmp(argv[i], "--allow-exec"))
      allow = 1;
    else if (!strcmp(argv[i], "--require-approval"))
      approval_mode = 1;
    else
      die("usage: tiny-node --url wss://HOST/PATH --state-dir DIR "
          "[--bootstrap-token-file FILE] --allow-exec [--require-approval]");
  }
  if (!url || !state_dir[0] || !allow || parse_url(url))
    die("URL, state dir, and explicit --allow-exec required");
  struct stat st;
  if (stat(state_dir, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
      (st.st_mode & 077))
    die("state dir must exist and be private (0700)");
  load_identity();
  char bootstrap[512] = {0};
  if (bootstrap_path) {
    struct stat bs;
    if (stat(bootstrap_path, &bs) || !S_ISREG(bs.st_mode) ||
        bs.st_uid != geteuid() || (bs.st_mode & 077) ||
        read_file(bootstrap_path, bootstrap, sizeof(bootstrap)) <= 0)
      die("bootstrap token file unreadable or permissions invalid");
  }
  int failures = 0;
  for (;;) {
    if (connect_tls()) {
      if (failures < 5)
        failures++;
      fprintf(stderr, "tiny-node: connection failed; retrying\n");
      sleep(1U << failures);
      continue;
    }
    failures = 0;
    int connected = 0;
    for (;;) {
      char *b = ws_recv();
      if (!b)
        break;
      json_object *f = json_tokener_parse(b);
      free(b);
      if (!f)
        continue;
      const char *type = jstr(f, "type");
      if (type && !strcmp(type, "event")) {
        const char *event = jstr(f, "event");
        json_object *p = jget(f, "payload");
        if (event && !strcmp(event, "connect.challenge")) {
          const char *nonce = jstr(p, "nonce");
          json_object *t = jget(p, "ts");
          if (!nonce || !t || !json_object_is_type(t, json_type_int))
            die("invalid challenge");
          connect_frame(nonce, json_object_get_int64(t), bootstrap);
        } else if (connected && event && !strcmp(event, "node.invoke.request"))
          invoke(p);
      } else if (type && !strcmp(type, "res") && !connected) {
        json_object *ok = jget(f, "ok");
        if (!ok || !json_object_get_boolean(ok)) {
          json_object *e = jget(f, "error");
          fprintf(stderr, "tiny-node: connect rejected: %s\n",
                  jstr(e, "code") ? jstr(e, "code") : "unknown");
          exit(2);
        }
        json_object *p = jget(f, "payload");
        if (!p || strcmp(jstr(p, "type") ? jstr(p, "type") : "", "hello-ok"))
          die("invalid hello");
        const char *new_token = jstr(jget(p, "auth"), "deviceToken");
        if (new_token && *new_token && strcmp(new_token, token)) {
          char file[600];
          snprintf(file, sizeof(file), "%s/device-token", state_dir);
          if (save_file(file, new_token))
            die("cannot persist device token");
          snprintf(token, sizeof(token), "%s", new_token);
        }
        connected = 1;
        fprintf(stderr, "tiny-node: connected, id %.12s...\n", device_id);
      }
      json_object_put(f);
    }
    SSL_free(tls);
    tls = NULL;
    clear_pending();
    fprintf(stderr, "tiny-node: WebSocket disconnected; reconnecting\n");
    sleep(1);
  }
  return 0;
}
