/*
 * --require-approval mode: prepared plans (up to MAX_PENDING_APPROVALS) that
 * a later system.run must match exactly before it may execute.
 */
#ifndef TINY_NODE_APPROVAL_H
#define TINY_NODE_APPROVAL_H

#include <json-c/json.h>

/*
 * Validate a system.run.prepare request and fill plan. On success the plan
 * is stored as pending and NULL is returned; otherwise an error message is
 * returned and nothing is stored.
 */
const char *approval_prepare(json_object *params, json_object *plan);

/*
 * Consume the pending plan equal to params.systemRunPlan. 1 if it exists,
 * is unexpired, carries an explicit grant, and nothing it pinned (argv, cwd,
 * executable content, env) has changed.
 */
int approval_verify(json_object *params);

/* Policy reported to the Gateway in plans and prepare responses. */
json_object *approval_policy_snapshot(void);

/* Drop all pending plans (on disconnect). */
void approval_clear(void);

#endif
