#include "invoke.h"

#include <stdlib.h>
#include <string.h>

#include "approval.h"
#include "exec.h"
#include "files.h"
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

/* Validate and start system.run. 1 when started; the result is sent later
 * by invoke_complete(). 0 with err set otherwise. */
static int handle_run(json_object *params, int approval_mode, const char *id,
                      const char *node_id, struct invoke_error *err) {
  json_object *pty = json_field(params, "pty");
  const char *message;
  /* Checked first: verification consumes the matching approved plan. */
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
  else if ((message = exec_start(params, id, node_id)))
    fail(err, "UNAVAILABLE", message);
  else
    return 1;
  return 0;
}

static int send_result(const char *id, const char *node_id,
                       json_object *payload, const struct invoke_error *err) {
  json_object *result = json_object_new_object();
  json_add_string(result, "id", id);
  json_add_string(result, "nodeId", node_id);
  json_add_bool(result, "ok", payload != NULL);
  if (payload) {
    json_add_string(
        result, "payloadJSON",
        json_object_to_json_string_ext(payload, JSON_C_TO_STRING_PLAIN));
  } else {
    json_object *error = json_object_new_object();
    json_add_string(error, "code", err->code);
    json_add_string(error, "message", err->message);
    json_object_object_add(result, "error", error);
  }
  return protocol_send_request("node.invoke.result", result);
}

int invoke_complete(const char *id, const char *node_id, json_object *result) {
  return send_result(id, node_id, result, NULL);
}

void invoke_handle(json_object *request, const struct invoke_policy *policy) {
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
  int approval_mode = policy->require_approval;
  if (policy->allow_exec && !strcmp(command, "system.run.prepare")) {
    json_object *payload = handle_prepare(params, approval_mode, &err);
    send_result(id, node_id, payload, &err);
    json_object_put(payload);
  } else if (policy->allow_exec && !strcmp(command, "system.run")) {
    if (!handle_run(params, approval_mode, id, node_id, &err))
      send_result(id, node_id, NULL, &err);
  } else if (policy->allow_files && files_is_command(command)) {
    /* File results travel as payloads; failures are {"ok":false,...}. */
    json_object *payload = files_handle(command, params);
    send_result(id, node_id, payload, &err);
    json_object_put(payload);
  } else {
    send_result(id, node_id, NULL, &err);
  }
  json_object_put(params);
}
