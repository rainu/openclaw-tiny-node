/*
 * Host resource snapshot for the Gateway's node.host.stats event: CPU count,
 * load averages, memory and disk capacity of the home volume.
 */
#ifndef TINY_NODE_HOSTSTATS_H
#define TINY_NODE_HOSTSTATS_H

#include <json-c/json.h>

/* New payload object following the Gateway's node.host.stats contract. */
json_object *hoststats_collect(void);

#endif
