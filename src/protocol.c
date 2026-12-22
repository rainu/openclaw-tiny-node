#include "protocol.h"

#include <stdio.h>
#include <string.h>

#include "config.h"
#include "identity.h"
#include "log.h"
#include "transport.h"
#include "util.h"

static unsigned long next_request_id = 1;

int protocol_send_request(const char *method, json_object *params) {
  char id[24];
  snprintf(id, sizeof(id), "%lu", next_request_id++);
  json_object *req = json_object_new_object();
  json_add_string(req, "type", "req");
  json_add_string(req, "id", id);
  json_add_string(req, "method", method);
  json_object_object_add(req, "params", params);
  const char *text =
      json_object_to_json_string_ext(req, JSON_C_TO_STRING_PLAIN);
  int rc = transport_send_text(text, strlen(text));
  json_object_put(req);
  return rc;
}

static void append_strings(json_object *array, const char *const *items) {
  for (; *items; items++)
    json_object_array_add(array, json_object_new_string(*items));
}

int protocol_send_connect(const char *nonce, int64_t ts,
                          const char *bootstrap_token, int allow_exec,
                          int allow_files) {
  const char *token = identity_token();
  int use_bootstrap = !token[0];
  const char *auth = use_bootstrap ? bootstrap_token : token;
  if (!auth)
    auth = "";

  /* v3|device|client|mode|role|scopes|signedAt|token|nonce|platform|family */
  char payload[1200], signature[128];
  int n = snprintf(payload, sizeof(payload),
                   "v3|%s|" CLIENT_ID "|node|node||%lld|%s|%s|" CLIENT_PLATFORM
                   "|" CLIENT_PLATFORM,
                   identity_device_id(), (long long)ts, auth, nonce);
  if (n < 0 || n >= (int)sizeof(payload)) {
    log_msg("connect challenge too long");
    return -1;
  }
  identity_sign(payload, (size_t)n, signature, sizeof(signature));

  static const char *const exec_commands[] = {"system.run.prepare",
                                              "system.run", NULL};
  static const char *const file_commands[] = {"file.fetch", "file.write",
                                              "dir.list", "file.stat", NULL};
  json_object *caps = json_object_new_array();
  json_object *commands = json_object_new_array();
  if (allow_exec) {
    json_object_array_add(caps, json_object_new_string("system"));
    append_strings(commands, exec_commands);
  }
  if (allow_files) {
    json_object_array_add(caps, json_object_new_string("file"));
    append_strings(commands, file_commands);
  }
  json_object *params = json_object_new_object();
  json_object_object_add(params, "minProtocol",
                         json_object_new_int(PROTOCOL_VERSION));
  json_object_object_add(params, "maxProtocol",
                         json_object_new_int(PROTOCOL_VERSION));

  json_object *client = json_object_new_object();
  json_add_string(client, "id", CLIENT_ID);
  json_add_string(client, "version", TINY_NODE_VERSION);
  json_add_string(client, "platform", CLIENT_PLATFORM);
  json_add_string(client, "deviceFamily", CLIENT_PLATFORM);
  json_add_string(client, "mode", "node");
  json_object_object_add(params, "client", client);

  json_add_string(params, "role", "node");
  json_object_object_add(params, "scopes", json_object_new_array());
  json_object_object_add(params, "caps", caps);
  json_object_object_add(params, "commands", commands);
  json_object_object_add(params, "permissions", json_object_new_object());

  json_object *auth_obj = json_object_new_object();
  if (*auth)
    json_add_string(auth_obj, use_bootstrap ? "bootstrapToken" : "token", auth);
  json_object_object_add(params, "auth", auth_obj);

  json_object *device = json_object_new_object();
  json_add_string(device, "id", identity_device_id());
  json_add_string(device, "publicKey", identity_public_key());
  json_add_string(device, "signature", signature);
  json_object_object_add(device, "signedAt", json_object_new_int64(ts));
  json_add_string(device, "nonce", nonce);
  json_object_object_add(params, "device", device);

  return protocol_send_request("connect", params);
}
