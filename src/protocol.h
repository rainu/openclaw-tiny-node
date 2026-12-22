/* OpenClaw Gateway protocol frames sent by the node. */
#ifndef TINY_NODE_PROTOCOL_H
#define TINY_NODE_PROTOCOL_H

#include <stdint.h>

#include <json-c/json.h>

/* Send {"type":"req",...}; takes ownership of params. 0 on success. */
int protocol_send_request(const char *method, json_object *params);

/*
 * Answer a connect.challenge: sign it with the device key and authenticate
 * with the stored device token, or with bootstrap_token before pairing.
 */
int protocol_send_connect(const char *nonce, int64_t ts,
                          const char *bootstrap_token);

#endif
