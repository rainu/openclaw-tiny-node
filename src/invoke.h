/*
 * node.invoke.request handling: system.run.prepare / system.run and the
 * file transfer commands.
 */
#ifndef TINY_NODE_INVOKE_H
#define TINY_NODE_INVOKE_H

#include <json-c/json.h>

/* What the operator allowed on the command line. */
struct invoke_policy {
  int allow_exec;       /* system.run.prepare, system.run */
  int allow_files;      /* file.fetch, file.write, dir.list, file.stat */
  int require_approval; /* system.run only with a Gateway-approved plan */
};

/*
 * Handle one request payload. Requests for another node id are ignored.
 * Everything except a started system.run is answered immediately; that one
 * is answered by invoke_complete() when the process finishes.
 */
void invoke_handle(json_object *request, const struct invoke_policy *policy);

/* exec_done_fn: send node.invoke.result for a finished system.run.
 * 0 when the frame was sent. */
int invoke_complete(const char *id, const char *node_id, json_object *result);

#endif
