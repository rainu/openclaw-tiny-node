/* node.invoke.request handling: system.run.prepare and system.run. */
#ifndef TINY_NODE_INVOKE_H
#define TINY_NODE_INVOKE_H

#include <json-c/json.h>

/*
 * Handle one request payload. Requests for another node id are ignored.
 * prepare and rejected runs are answered immediately; a started system.run
 * is answered by invoke_complete() when the process finishes.
 */
void invoke_handle(json_object *request, int approval_mode);

/* exec_done_fn: send node.invoke.result for a finished system.run. */
void invoke_complete(const char *id, const char *node_id, json_object *result);

#endif
