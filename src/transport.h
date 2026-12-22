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

/* Send one masked text frame. 0 on success. */
int transport_send_text(const char *text, size_t len);

/*
 * Next text message as a malloc'ed NUL-terminated string. Answers pings.
 * NULL when the connection is closed, broken, or violates the protocol.
 */
char *transport_recv_text(void);

#endif
