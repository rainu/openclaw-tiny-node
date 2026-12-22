/*
 * Device identity: Ed25519 key (device-key.pem) and the Gateway-issued device
 * token (device-token), both kept owner-only in the state directory.
 */
#ifndef TINY_NODE_IDENTITY_H
#define TINY_NODE_IDENTITY_H

#include <stddef.h>

/* Load or create the identity in state_dir. Terminates on invalid state. */
void identity_load(const char *state_dir);

/* Hex SHA-256 of the raw public key; the Gateway's device id. */
const char *identity_device_id(void);
/* Raw public key, unpadded base64url. */
const char *identity_public_key(void);
/* Stored device token, or "" before the first successful pairing. */
const char *identity_token(void);

/* Persist a device token issued by the Gateway. 0 on success. */
int identity_store_token(const char *token);

/* Ed25519-sign data; writes the unpadded base64url signature to out. */
void identity_sign(const char *data, size_t len, char *out, size_t cap);

#endif
