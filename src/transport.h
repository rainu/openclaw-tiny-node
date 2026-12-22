/*
 * Certificate-verified TLS plus a minimal RFC 6455 WebSocket client: text
 * frames only, no fragmentation, no extensions. One connection at a time.
 */
#ifndef TINY_NODE_TRANSPORT_H
#define TINY_NODE_TRANSPORT_H

#include <stddef.h>

struct gateway_url {
  char host[256];
  char port[8];
  char path[512];
};

/* Parse wss://HOST[:PORT][/PATH]. 0 on success. */
int gateway_url_parse(const char *url, struct gateway_url *out);

/* Connect, verify the certificate for url->host and upgrade. 0 on success. */
int transport_connect(const struct gateway_url *url);
void transport_close(void);

/* Socket to poll for readability; -1 when not connected. */
int transport_fd(void);
/* 1 if TLS has already buffered data that poll() cannot see. */
int transport_pending(void);

/* Send one masked text frame. 0 on success. */
int transport_send_text(const char *text, size_t len);

/*
 * Read exactly one frame. 1 with *text set to a malloc'ed NUL-terminated
 * message, 0 for an answered ping or a pong (*text NULL), -1 when the
 * connection is closed, broken, or violates the protocol.
 */
int transport_recv(char **text);

#endif
