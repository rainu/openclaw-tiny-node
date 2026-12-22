/* node.invoke.request handling: system.run.prepare and system.run. */
#ifndef TINY_NODE_INVOKE_H
#define TINY_NODE_INVOKE_H

#include <json-c/json.h>

/* Handle one request payload and send node.invoke.result. Requests for
 * another node id are ignored. */
void invoke_handle(json_object *request, int approval_mode);

#endif
