/* Non-interactive process execution for system.run. */
#ifndef TINY_NODE_EXEC_H
#define TINY_NODE_EXEC_H

#include <json-c/json.h>

/* 1 if argv is a JSON array of 1..MAX_ARGV strings. */
int exec_valid_argv(json_object *argv);

/*
 * 1 if env is absent or an object of portable variable names to strings,
 * excluding loader and interpreter hooks such as LD_PRELOAD or PATH.
 */
int exec_valid_env(json_object *env);

/* Display form of an argv array; malloc'ed. */
char *exec_quote_command(json_object *argv);

/*
 * Run params.command (validated argv, no shell) with optional cwd, env and
 * timeoutMs. stdin is /dev/null; the process group is killed on timeout.
 * Returns the system.run result object, or NULL on a local resource error.
 */
json_object *exec_run(json_object *params);

#endif
