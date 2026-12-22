#define _XOPEN_SOURCE 700
#include "transport.h"

#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "config.h"
#include "log.h"
#include "util.h"

enum { WS_TEXT = 0x1, WS_CLOSE = 0x8, WS_PING = 0x9, WS_PONG = 0xA };

static const char ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static SSL *tls;
static int sock = -1;

static int all_digits(const char *s) {
  for (; *s; s++)
    if (*s < '0' || *s > '9')
      return 0;
  return 1;
}

int gateway_url_parse(const char *url, struct gateway_url *out) {
  if (strncmp(url, "wss://", 6))
    return -1;
  const char *host = url + 6;
  const char *slash = strchr(host, '/');
  const char *end = slash ? slash : host + strlen(host);
  const char *colon = memchr(host, ':', (size_t)(end - host));

  size_t host_len = (size_t)((colon ? colon : end) - host);
  if (!host_len || host_len >= sizeof(out->host))
    return -1;
  memcpy(out->host, host, host_len);
  out->host[host_len] = 0;
  if (strpbrk(out->host, "@[] "))
    return -1;

  if (colon) {
    size_t port_len = (size_t)(end - colon - 1);
    if (!port_len || port_len >= sizeof(out->port))
      return -1;
    memcpy(out->port, colon + 1, port_len);
    out->port[port_len] = 0;
    long port = strtol(out->port, NULL, 10);
    if (!all_digits(out->port) || port < 1 || port > 65535)
      return -1;
  } else {
    strcpy(out->port, "443");
  }

  const char *path = slash ? slash : "/";
  if (strlen(path) >= sizeof(out->path) || strpbrk(path, " \r\n"))
    return -1;
  strcpy(out->path, path);
  return 0;
}

/*
 * Bound blocking socket calls. Connecting and the TLS/WebSocket handshake
 * block the event loop, so they get a short limit to keep running commands
 * serviced. Later reads start only when poll() reports data; the limit then
 * only ends a Gateway that stalls in the middle of a frame or a send.
 */
static void set_io_timeout(int fd, int seconds) {
  struct timeval tv = {.tv_sec = seconds};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int open_socket(const struct gateway_url *url) {
  struct addrinfo hints = {.ai_socktype = SOCK_STREAM}, *list = NULL;
  if (getaddrinfo(url->host, url->port, &hints, &list))
    return -1;
  int fd = -1;
  for (struct addrinfo *it = list; it; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd < 0)
      continue;
    /* Processes started by system.run must not inherit the connection. */
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    set_io_timeout(fd, CONNECT_TIMEOUT_SECONDS);
    if (connect(fd, it->ai_addr, it->ai_addrlen) == 0)
      break;
    close(fd);
    fd = -1;
  }
  freeaddrinfo(list);
  return fd;
}

static int write_all(const void *data, size_t len) {
  const unsigned char *p = data;
  while (len) {
    int n = SSL_write(tls, p, (int)len);
    if (n <= 0)
      return -1;
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int read_all(void *data, size_t len) {
  unsigned char *p = data;
  while (len) {
    int n = SSL_read(tls, p, (int)len);
    if (n <= 0)
      return -1;
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int ws_handshake(const struct gateway_url *url) {
  unsigned char nonce[16], digest[SHA_DIGEST_LENGTH];
  char key[32], expected[64], combined[96];
  if (RAND_bytes(nonce, sizeof(nonce)) != 1)
    return -1;
  EVP_EncodeBlock((unsigned char *)key, nonce, sizeof(nonce));
  snprintf(combined, sizeof(combined), "%s%s", key, ws_guid);
  SHA1((const unsigned char *)combined, strlen(combined), digest);
  EVP_EncodeBlock((unsigned char *)expected, digest, sizeof(digest));

  char request[1200];
  int n = snprintf(request, sizeof(request),
                   "GET %s HTTP/1.1\r\n"
                   "Host: %s\r\n"
                   "Upgrade: websocket\r\n"
                   "Connection: Upgrade\r\n"
                   "Sec-WebSocket-Key: %s\r\n"
                   "Sec-WebSocket-Version: 13\r\n\r\n",
                   url->path, url->host, key);
  if (n < 0 || n >= (int)sizeof(request) || write_all(request, (size_t)n))
    return -1;

  /* Read the response header byte by byte so no frame data is consumed. */
  char response[4096];
  size_t len = 0;
  for (;;) {
    if (len == sizeof(response) - 1 || read_all(response + len, 1))
      return -1;
    len++;
    if (len >= 4 && !memcmp(response + len - 4, "\r\n\r\n", 4))
      break;
  }
  response[len] = 0;
  if (strncmp(response, "HTTP/1.1 101 ", 13) ||
      !strstr(response, "Upgrade: websocket") || !strstr(response, expected)) {
    log_msg("Gateway refused the WebSocket upgrade");
    return -1;
  }
  return 0;
}

int transport_connect(const struct gateway_url *url) {
  transport_close();
  sock = open_socket(url);
  if (sock < 0)
    return -1;

  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (!ctx)
    goto fail;
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
      SSL_CTX_set_default_verify_paths(ctx) != 1)
    goto fail;
  tls = SSL_new(ctx);
  SSL_CTX_free(ctx);
  ctx = NULL;
  if (!tls || SSL_set_tlsext_host_name(tls, url->host) != 1 ||
      X509_VERIFY_PARAM_set1_host(SSL_get0_param(tls), url->host, 0) != 1 ||
      SSL_set_fd(tls, sock) != 1)
    goto fail;
  if (SSL_connect(tls) != 1 || SSL_get_verify_result(tls) != X509_V_OK) {
    long result = SSL_get_verify_result(tls);
    if (result != X509_V_OK)
      log_msg("TLS certificate verification failed for %s: %s", url->host,
              X509_verify_cert_error_string(result));
    goto fail;
  }
  if (ws_handshake(url))
    goto fail;
  set_io_timeout(sock, STALL_TIMEOUT_SECONDS);
  return 0;

fail:
  /* Shared cleanup for partially initialised TLS state. */
  SSL_CTX_free(ctx);
  transport_close();
  return -1;
}

void transport_close(void) {
  if (tls) {
    SSL_free(tls);
    tls = NULL;
  }
  /* SSL_set_fd does not transfer ownership of the socket. */
  if (sock >= 0) {
    close(sock);
    sock = -1;
  }
}

static int ws_send(int opcode, const void *data, size_t len) {
  unsigned char header[14], mask[4];
  size_t at = 0;
  header[at++] = 0x80 | (unsigned char)opcode;
  if (len < 126) {
    header[at++] = 0x80 | (unsigned char)len;
  } else if (len < 65536) {
    header[at++] = 0x80 | 126;
    header[at++] = (unsigned char)(len >> 8);
    header[at++] = (unsigned char)len;
  } else {
    header[at++] = 0x80 | 127;
    /* Big-endian 64-bit length; constant shifts avoid a libgcc helper on
     * 32-bit ARM. */
    uint64_t value = len;
    for (int i = 7; i >= 0; i--) {
      header[at + (size_t)i] = (unsigned char)value;
      value >>= 8;
    }
    at += 8;
  }
  if (RAND_bytes(mask, sizeof(mask)) != 1)
    return -1;
  memcpy(header + at, mask, sizeof(mask));
  at += sizeof(mask);
  if (write_all(header, at))
    return -1;

  const unsigned char *src = data;
  unsigned char chunk[1024];
  for (size_t off = 0; off < len;) {
    size_t n = len - off < sizeof(chunk) ? len - off : sizeof(chunk);
    for (size_t i = 0; i < n; i++)
      chunk[i] = src[off + i] ^ mask[(off + i) % 4];
    if (write_all(chunk, n))
      return -1;
    off += n;
  }
  return 0;
}

int transport_fd(void) { return tls ? sock : -1; }

int transport_pending(void) { return tls && SSL_pending(tls) > 0; }

int transport_send_text(const char *text, size_t len) {
  return tls ? ws_send(WS_TEXT, text, len) : -1;
}

int transport_recv(char **text) {
  *text = NULL;
  if (!tls)
    return -1;
  unsigned char header[2], ext[8];
  if (read_all(header, 2))
    return -1;
  int fin = header[0] & 0x80, opcode = header[0] & 0x0f;
  /* Servers must not mask; fragmented messages are not supported. */
  if (!fin || (header[1] & 0x80))
    return -1;
  uint64_t len = header[1] & 0x7f;
  if (len == 126) {
    if (read_all(ext, 2))
      return -1;
    len = ((uint64_t)ext[0] << 8) | ext[1];
  } else if (len == 127) {
    if (read_all(ext, 8))
      return -1;
    len = 0;
    for (int i = 0; i < 8; i++)
      len = (len << 8) | ext[i];
  }
  if (len > MAX_FRAME_BYTES)
    return -1;

  char *data = xmalloc((size_t)len + 1);
  if (read_all(data, (size_t)len)) {
    free(data);
    return -1;
  }
  data[len] = 0;
  if (opcode == WS_TEXT) {
    *text = data;
    return 1;
  }
  int ok = opcode == WS_PONG ||
           (opcode == WS_PING && !ws_send(WS_PONG, data, (size_t)len));
  free(data);
  return ok ? 0 : -1; /* close or unsupported frame ends the session */
}
