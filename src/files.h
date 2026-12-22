/*
 * File transfer node commands compatible with OpenClaw's File Transfer
 * plugin: file.fetch, file.write, dir.list and file.stat.
 *
 * The Gateway authorizes every path (plugins.entries.file-transfer node
 * policy) and first sends a preflightOnly request; the node answers with the
 * canonical path and a filesystem identity ("binding"), and the real request
 * must still match both. Results always travel as payload objects: failures
 * are {"ok":false,"code":...,"message":...,"canonicalPath"?}.
 */
#ifndef TINY_NODE_FILES_H
#define TINY_NODE_FILES_H

#include <json-c/json.h>

/* 1 if command is one of the file transfer commands. */
int files_is_command(const char *command);

/* Handle one file transfer command; returns a new payload object. */
json_object *files_handle(const char *command, json_object *params);

#endif
