/*
 * tiny-node: minimal OpenClaw process node.
 *
 * main() validates the command line and local state, then keeps one Gateway
 * session alive: connect, answer the signed challenge, store a newly issued
 * device token, report host stats, and serve node.invoke.request events
 * until the connection drops; then reconnect with backoff.
 *
 * One poll() loop multiplexes the Gateway socket and the output pipes of all
 * running commands, so commands run in parallel and the connection (pings,
 * new requests) stays responsive while they run. Commands keep running when
 * the connection drops; their results are delivered after reconnecting.
 */
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/crypto.h>

#include "approval.h"
#include "cli.h"
#include "config.h"
#include "exec.h"
#include "hoststats.h"
#include "identity.h"
#include "invoke.h"
#include "log.h"
#include "protocol.h"
#include "transport.h"
#include "util.h"

struct session {
  char *bootstrap_token; /* "" once a device token exists */
  struct invoke_policy policy;
  int connected;         /* hello-ok received on the current connection */
  int64_t next_stats_ms; /* monotonic time of the next host stats report */
};

/* The one session; read by deliver() when a command finishes. */
static struct session session;

/*
 * exec_done_fn: send a finished command's result while connected. Without a
 * connection the result is kept and sent by exec_flush() after reconnecting.
 */
static int deliver(const char *id, const char *node_id, json_object *result) {
  return session.connected ? invoke_complete(id, node_id, result) : -1;
}

static int64_t monotonic_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void send_host_stats(void) {
  json_object *params = json_object_new_object();
  json_add_string(params, "event", "node.host.stats");
  json_object_object_add(params, "payload", hoststats_collect());
  protocol_send_request("node.event", params);
}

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
  /* Results of commands that finished while disconnected. */
  exec_flush(deliver);
  /* Report immediately, then every HOST_STATS_INTERVAL_MS. */
  s->next_stats_ms = monotonic_ms();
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
                                 s->bootstrap_token, s->policy.allow_exec,
                                 s->policy.allow_files);
  }
  if (s->connected && !strcmp(event, "node.invoke.request"))
    invoke_handle(payload, &s->policy);
  return 0;
}

/* Read and dispatch one Gateway message. 0 to continue. */
static int receive_frame(struct session *s) {
  char *text;
  int rc = transport_recv(&text);
  if (rc <= 0)
    return rc;
  json_object *frame = json_tokener_parse(text);
  free(text);
  if (!frame)
    return 0;
  rc = handle_frame(s, frame);
  json_object_put(frame);
  return rc;
}

/* Serve one connected transport until it ends. */
static void run_session(struct session *s) {
  s->connected = 0;
  struct pollfd fds[1 + 2 * MAX_JOBS];
  for (;;) {
    int64_t now = monotonic_ms();
    if (s->connected && now >= s->next_stats_ms) {
      send_host_stats();
      s->next_stats_ms = now + HOST_STATS_INTERVAL_MS;
    }

    fds[0] = (struct pollfd){.fd = transport_fd(), .events = POLLIN};
    nfds_t count = 1 + exec_poll_fds(fds + 1, 2 * MAX_JOBS);
    /* Running commands need regular timeout and exit checks. */
    int64_t wait = exec_running() ? 100 : 1000;
    if (s->connected && s->next_stats_ms - now < wait)
      wait = s->next_stats_ms - now;
    if (transport_pending() || wait < 0)
      wait = 0;
    if (poll(fds, count, (int)wait) < 0 && errno != EINTR)
      return;

    if ((transport_pending() ||
         (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) &&
        receive_frame(s))
      return;
    exec_service(fds + 1, count - 1, deliver);
  }
}

/* Wait ms milliseconds while keeping running commands serviced. */
static void idle(int64_t ms) {
  int64_t until = monotonic_ms() + ms;
  struct pollfd fds[2 * MAX_JOBS];
  for (int64_t left; (left = until - monotonic_ms()) > 0;) {
    nfds_t count = exec_poll_fds(fds, 2 * MAX_JOBS);
    int64_t wait = exec_running() && left > 100 ? 100 : left;
    if (poll(fds, count, (int)wait) < 0 && errno != EINTR)
      return;
    exec_service(fds, count, deliver);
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

  session.bootstrap_token = bootstrap;
  session.policy =
      (struct invoke_policy){.allow_exec = opts.allow_exec,
                             .allow_files = opts.allow_files,
                             .require_approval = opts.require_approval};
  unsigned failures = 0;
  for (;;) {
    if (transport_connect(&url) == 0) {
      run_session(&session);
      transport_close();
      approval_clear();
      if (session.connected) {
        session.connected = 0;
        failures = 0;
        log_msg("WebSocket disconnected; reconnecting");
        idle(1000);
        continue;
      }
      log_msg("Gateway session ended before handshake; retrying");
    } else {
      log_msg("connection to %s:%s failed; retrying", url.host, url.port);
    }
    if (failures < MAX_BACKOFF_SHIFT)
      failures++;
    /* 32-bit shift on purpose: no 64-bit shift helper on ARM (max 32 s). */
    idle((int64_t)(1000u << failures));
  }
}
