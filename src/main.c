/*
 * tiny-node: minimal OpenClaw process node.
 *
 * main() validates the command line and local state, then keeps one Gateway
 * session alive: connect, answer the signed challenge, store a newly issued
 * device token, and serve node.invoke.request events until the connection
 * drops; then reconnect with backoff.
 */
#define _XOPEN_SOURCE 700
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "approval.h"
#include "cli.h"
#include "config.h"
#include "identity.h"
#include "invoke.h"
#include "log.h"
#include "protocol.h"
#include "transport.h"
#include "util.h"

struct session {
  char *bootstrap_token; /* "" once a device token exists */
  int approval_mode;
  int connected; /* hello-ok received on the current connection */
};

/* Handle the Gateway's answer to our connect request. 0 to keep going. */
static int handle_hello(struct session *s, json_object *frame) {
  json_object *ok = json_field(frame, "ok");
  if (!ok || !json_object_get_boolean(ok)) {
    json_object *error = json_field(frame, "error");
    const char *code = json_string(error, "code");
    const char *message = json_string(error, "message");
    log_msg("connect rejected: %s%s%s", code ? code : "unknown",
            message ? " - " : "", message ? message : "");
    exit(EXIT_REJECTED);
  }
  json_object *payload = json_field(frame, "payload");
  const char *type = json_string(payload, "type");
  if (!type || strcmp(type, "hello-ok")) {
    log_msg("unexpected connect response from Gateway");
    return -1;
  }
  const char *token = json_string(json_field(payload, "auth"), "deviceToken");
  if (token && *token && strcmp(token, identity_token())) {
    if (identity_store_token(token))
      die("cannot persist device token");
    log_msg("stored new device token");
  }
  if (identity_token()[0] && s->bootstrap_token[0]) {
    /* The one-time bootstrap token is no longer needed. */
    OPENSSL_cleanse(s->bootstrap_token, strlen(s->bootstrap_token));
    s->bootstrap_token[0] = 0;
  }
  s->connected = 1;
  log_msg("connected, id %.12s...", identity_device_id());
  return 0;
}

/* Dispatch one frame. Returns 0 to continue, -1 to drop the connection. */
static int handle_frame(struct session *s, json_object *frame) {
  const char *type = json_string(frame, "type");
  if (!type)
    return 0;
  if (!strcmp(type, "res"))
    return s->connected ? 0 : handle_hello(s, frame);
  if (strcmp(type, "event"))
    return 0;

  const char *event = json_string(frame, "event");
  json_object *payload = json_field(frame, "payload");
  if (!event)
    return 0;
  if (!strcmp(event, "connect.challenge")) {
    const char *nonce = json_string(payload, "nonce");
    json_object *ts = json_field(payload, "ts");
    if (!nonce || !ts || !json_object_is_type(ts, json_type_int)) {
      log_msg("invalid connect challenge from Gateway");
      return -1;
    }
    return protocol_send_connect(nonce, json_object_get_int64(ts),
                                 s->bootstrap_token);
  }
  if (s->connected && !strcmp(event, "node.invoke.request"))
    invoke_handle(payload, s->approval_mode);
  return 0;
}

/* Serve one connected transport until it ends. */
static void run_session(struct session *s) {
  s->connected = 0;
  for (;;) {
    char *text = transport_recv_text();
    if (!text)
      return;
    json_object *frame = json_tokener_parse(text);
    free(text);
    if (!frame)
      continue;
    int rc = handle_frame(s, frame);
    json_object_put(frame);
    if (rc)
      return;
  }
}

int main(int argc, char **argv) {
  struct options opts;
  switch (cli_parse(argc, argv, &opts)) {
  case CLI_EXIT_OK:
    return 0;
  case CLI_EXIT_USAGE:
    return EXIT_USAGE;
  case CLI_RUN:
    break;
  }

  struct gateway_url url;
  if (gateway_url_parse(opts.url, &url)) {
    log_msg("invalid --url '%s': expected wss://HOST[:PORT][/PATH]", opts.url);
    return EXIT_USAGE;
  }
  if (check_private_dir(opts.state_dir))
    die("state dir %s must exist, be owned by this user and have mode 0700",
        opts.state_dir);

  /* A dropped TLS connection must surface as a write error, not kill us. */
  signal(SIGPIPE, SIG_IGN);
  identity_load(opts.state_dir);

  static char bootstrap[MAX_TOKEN_BYTES];
  if (opts.bootstrap_token_file &&
      read_private_text(opts.bootstrap_token_file, bootstrap,
                        sizeof(bootstrap)) <= 0)
    die("bootstrap token file %s is missing, empty, or not private "
        "(regular file, owned by this user, mode 0600)",
        opts.bootstrap_token_file);
  if (!identity_token()[0] && !bootstrap[0])
    log_msg("no device token yet; the Gateway will reject the connection "
            "unless a bootstrap token is given (see --help)");

  struct session session = {.bootstrap_token = bootstrap,
                            .approval_mode = opts.require_approval};
  unsigned failures = 0;
  for (;;) {
    if (transport_connect(&url) == 0) {
      run_session(&session);
      transport_close();
      approval_clear();
      if (session.connected) {
        failures = 0;
        log_msg("WebSocket disconnected; reconnecting");
        sleep(1);
        continue;
      }
      log_msg("Gateway session ended before handshake; retrying");
    } else {
      log_msg("connection to %s:%s failed; retrying", url.host, url.port);
    }
    if (failures < MAX_BACKOFF_SHIFT)
      failures++;
    sleep(1U << failures);
  }
}
