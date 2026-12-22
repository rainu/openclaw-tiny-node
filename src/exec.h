/*
 * Non-interactive process execution for system.run.
 *
 * Commands run concurrently (up to MAX_JOBS). The main loop adds the
 * running commands' output pipes to its poll() set and calls exec_service()
 * after every poll; finished commands are reported through a callback.
 */
#ifndef TINY_NODE_EXEC_H
#define TINY_NODE_EXEC_H

#include <poll.h>

#include <json-c/json.h>

/*
 * Called with a finished command's system.run result object (not owned by
 * the callee). Return 0 once delivered; non-zero keeps the result for a
 * later exec_flush(), e.g. while the Gateway connection is down.
 */
typedef int (*exec_done_fn)(const char *request_id, const char *node_id,
                            json_object *result);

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
 * Start params.command (validated argv, no shell) with optional cwd, env and
 * timeoutMs in the background. stdin is /dev/null; the process group is
 * killed on timeout. Returns NULL when started, otherwise an error message.
 */
const char *exec_start(json_object *params, const char *request_id,
                       const char *node_id);

/* Number of commands still running (not counting undelivered results). */
int exec_running(void);

/* Append pollfds for all open output pipes; returns how many were added. */
nfds_t exec_poll_fds(struct pollfd *fds, nfds_t cap);

/* Read ready output, enforce timeouts and report finished commands. */
void exec_service(const struct pollfd *fds, nfds_t count, exec_done_fn done);

/*
 * Retry delivery of results kept while disconnected. Commands keep running
 * across reconnects; a finished command holds its slot until delivered.
 */
void exec_flush(exec_done_fn done);

#endif
