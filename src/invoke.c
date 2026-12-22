#include "invoke.h"

#include <stdlib.h>
#include <string.h>

#include "approval.h"
#include "exec.h"
#include "identity.h"
#include "protocol.h"
#include "util.h"

struct invoke_error {
  const char *code;
  const char *message;
};

static void fail(struct invoke_error *err, const char *code,
                 const char *message) {
  err->code = code;
  err->message = message;
}

/* Plan for full/off mode: echo the request back for the Gateway's policy. */
static void plain_plan(json_object *params, json_object *plan) {
  json_object *argv = json_field(params, "command");
  json_object_object_add(plan, "argv", json_object_get(argv));
  json_add_copy_or_null(plan, "cwd", json_field(params, "cwd"));
  char *text = exec_quote_command(argv);
  json_add_string(plan, "commandText", text);
  free(text);
  json_object_object_add(plan, "commandPreview", json_object_new_null());
  json_add_copy_or_null(plan, "agentId", json_field(params, "agentId"));
  json_add_copy_or_null(plan, "sessionKey", json_field(params, "sessionKey"));
}

static json_object *handle_prepare(json_object *params, int approval_mode,
                                   struct invoke_error *err) {
  if (!exec_valid_argv(json_field(params, "command"))) {
    fail(err, "INVALID_REQUEST", "command required");
    return NULL;
  }
  json_object *plan = json_object_new_object();
  if (approval_mode) {
    const char *message = approval_prepare(params, plan);
    if (message) {
      json_object_put(plan);
      fail(err, "INVALID_REQUEST", message);
      return NULL;
    }
  } else {
    plain_plan(params, plan);
  }

  json_object *payload = json_object_new_object();
  json_object_object_add(payload, "plan", plan);
  json_object *policy = json_object_new_object();
  json_add_string(policy, "security", "full");
  json_add_string(policy, "ask", approval_mode ? "always" : "off");
  json_object_object_add(payload, "execPolicy", policy);
  json_object *coverage = json_object_new_object();
  json_add_bool(coverage, "complete", 0);
  json_object_object_add(coverage, "patterns", json_object_new_array());
  json_object_object_add(payload, "allowAlwaysCoverage", coverage);
  return payload;
}

static int carries_grant(json_object *params) {
  json_object *approved = json_field(params, "approved");
  return (approved && json_object_get_boolean(approved)) ||
         json_string(params, "approvalSource") ||
         json_string(params, "approvalDecision");
}

static json_object *handle_run(json_object *params, int approval_mode,
                               struct invoke_error *err) {
  json_object *pty = json_field(params, "pty");
  json_object *payload = NULL;
  if (approval_mode && !approval_verify(params))
    fail(err, "INVALID_REQUEST",
         "SYSTEM_RUN_DENIED: approval missing, changed, or expired");
  else if (!approval_mode && carries_grant(params))
    fail(err, "INVALID_REQUEST",
         "approval-backed execution is not supported by this node");
  else if (!exec_valid_argv(json_field(params, "command")))
    fail(err, "INVALID_REQUEST", "command must be a non-empty argv array");
  else if (pty && json_object_get_boolean(pty))
    fail(err, "INVALID_REQUEST", "PTY unsupported");
  else if (!exec_valid_env(json_field(params, "env")))
    fail(err, "INVALID_REQUEST", "environment override rejected");
  else if (!(payload = exec_run(params)))
    fail(err, "UNAVAILABLE", "cannot start process");
  /* A plan is single-use, whether or not the run succeeded. */
  if (approval_mode)
    approval_clear();
  return payload;
}

void invoke_handle(json_object *request, int approval_mode) {
  const char *id = json_string(request, "id");
  const char *node_id = json_string(request, "nodeId");
  const char *command = json_string(request, "command");
  const char *raw_params = json_string(request, "paramsJSON");
  if (!id || !node_id || !command || strcmp(node_id, identity_device_id()))
    return;

  json_object *params = raw_params ? json_tokener_parse(raw_params) : NULL;
  if (!params || !json_object_is_type(params, json_type_object)) {
    json_object_put(params);
    params = json_object_new_object();
  }

  struct invoke_error err = {"INVALID_REQUEST", "command unsupported"};
  json_object *payload = NULL;
  if (!strcmp(command, "system.run.prepare"))
    payload = handle_prepare(params, approval_mode, &err);
  else if (!strcmp(command, "system.run"))
    payload = handle_run(params, approval_mode, &err);

  json_object *result = json_object_new_object();
  json_add_string(result, "id", id);
  json_add_string(result, "nodeId", node_id);
  json_add_bool(result, "ok", payload != NULL);
  if (payload) {
    json_add_string(
        result, "payloadJSON",
        json_object_to_json_string_ext(payload, JSON_C_TO_STRING_PLAIN));
    json_object_put(payload);
  } else {
    json_object *error = json_object_new_object();
    json_add_string(error, "code", err.code);
    json_add_string(error, "message", err.message);
    json_object_object_add(result, "error", error);
  }
  protocol_send_request("node.invoke.result", result);
  json_object_put(params);
}
