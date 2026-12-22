#define _XOPEN_SOURCE 700
#include "identity.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/sha.h>

#include "config.h"
#include "log.h"
#include "util.h"

#define ED25519_KEY_BYTES 32
#define ED25519_SIG_BYTES 64

static EVP_PKEY *device_key;
static char device_id[2 * SHA256_DIGEST_LENGTH + 1];
static char public_key[64];
static char token[MAX_TOKEN_BYTES];
static char token_path[PATH_MAX];

static void state_path(char *out, size_t cap, const char *dir,
                       const char *name) {
  if (snprintf(out, cap, "%s/%s", dir, name) >= (int)cap)
    die("state dir path too long");
}

static EVP_PKEY *read_key(int fd, const char *path) {
  struct stat st;
  if (fstat(fd, &st) || !private_file_ok(&st))
    die("%s must be a regular file owned by this user with mode 0600", path);
  FILE *fp = fdopen(fd, "r");
  if (!fp)
    die("cannot read %s", path);
  EVP_PKEY *key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
  fclose(fp);
  if (!key)
    die("%s is not a valid private key", path);
  return key;
}

static EVP_PKEY *create_key(const char *path) {
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
      EVP_PKEY_keygen(ctx, &key) <= 0) {
    ERR_print_errors_fp(stderr);
    die("cannot generate device key");
  }
  EVP_PKEY_CTX_free(ctx);

  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0)
    die("cannot create %s: %s", path, strerror(errno));
  FILE *fp = fdopen(fd, "w");
  if (!fp || PEM_write_PrivateKey(fp, key, NULL, NULL, 0, NULL, NULL) != 1 ||
      fflush(fp) || fsync(fd) || fclose(fp))
    die("cannot save %s", path);
  log_msg("created new device identity %s", path);
  return key;
}

void identity_load(const char *state_dir) {
  char key_path[PATH_MAX];
  state_path(key_path, sizeof(key_path), state_dir, "device-key.pem");
  int fd = open(key_path, O_RDONLY | O_NOFOLLOW);
  if (fd >= 0)
    device_key = read_key(fd, key_path);
  else if (errno == ENOENT)
    device_key = create_key(key_path);
  else
    die("cannot open %s: %s", key_path, strerror(errno));

  unsigned char raw[ED25519_KEY_BYTES], hash[SHA256_DIGEST_LENGTH];
  size_t raw_len = sizeof(raw);
  if (EVP_PKEY_get_raw_public_key(device_key, raw, &raw_len) <= 0 ||
      raw_len != sizeof(raw))
    die("%s is not an Ed25519 key", key_path);
  SHA256(raw, raw_len, hash);
  for (size_t i = 0; i < sizeof(hash); i++)
    snprintf(device_id + 2 * i, 3, "%02x", hash[i]);
  base64url(raw, raw_len, public_key, sizeof(public_key));

  state_path(token_path, sizeof(token_path), state_dir, "device-token");
  int len = read_private_text(token_path, token, sizeof(token));
  if (len < 0 && errno == ENOENT)
    token[0] = 0;
  else if (len <= 0)
    die("%s must be a non-empty regular file owned by this user with mode "
        "0600",
        token_path);
}

const char *identity_device_id(void) { return device_id; }

const char *identity_public_key(void) { return public_key; }

const char *identity_token(void) { return token; }

int identity_store_token(const char *new_token) {
  if (strlen(new_token) >= sizeof(token) ||
      write_private_file(token_path, new_token))
    return -1;
  snprintf(token, sizeof(token), "%s", new_token);
  return 0;
}

void identity_sign(const char *data, size_t len, char *out, size_t cap) {
  unsigned char sig[ED25519_SIG_BYTES];
  size_t sig_len = sizeof(sig);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx || EVP_DigestSignInit(ctx, NULL, NULL, NULL, device_key) <= 0 ||
      EVP_DigestSign(ctx, sig, &sig_len, (const unsigned char *)data, len) <= 0)
    die("device signature failed");
  EVP_MD_CTX_free(ctx);
  base64url(sig, sig_len, out, cap);
}
