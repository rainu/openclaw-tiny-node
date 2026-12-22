/*
 * --require-approval mode: one outstanding prepared plan that a later
 * system.run must match exactly before it may execute.
 */
#ifndef TINY_NODE_APPROVAL_H
#define TINY_NODE_APPROVAL_H

#include <json-c/json.h>

/*
 * Validate a system.run.prepare request and fill plan. On success the plan
 * becomes the single pending approval and NULL is returned; otherwise an
 * error message is returned and no state changes.
 */
const char *approval_prepare(json_object *params, json_object *plan);

/* 1 if params carry an explicit grant for the unexpired pending plan and
 * nothing it pinned (argv, cwd, executable content, env) has changed. */
int approval_verify(json_object *params);

/* Policy reported to the Gateway in plans and prepare responses. */
json_object *approval_policy_snapshot(void);

/* Drop the pending plan (after each run attempt and on disconnect). */
void approval_clear(void);

#endif
