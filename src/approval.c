#define _XOPEN_SOURCE 700
#include "approval.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include "config.h"
#include "exec.h"
#include "util.h"

/* Interpreters would let approved arguments smuggle in arbitrary code. */
static const char *const blocked_programs[] = {
    "sh",   "ash",  "bash", "dash", "zsh", "fish", "env", "python", "python3",
    "perl", "ruby", "node", "lua",  "php", "awk",  "sed", NULL};

/* The only BusyBox applets that may be approved. */
static const char *const busybox_applets[] = {"echo", "printf", "true", "false",
                                              "id",   "uname",  NULL};

static const char *const shell_wrappers[] = {"sh", "ash", "bash", "dash", NULL};

/* One prepared plan awaiting its approved system.run. */
struct pending {
  json_object *plan; /* NULL for a free slot */
  json_object *env;
  char exe[PATH_MAX];
  unsigned char exe_hash[SHA256_DIGEST_LENGTH];
  dev_t cwd_dev;
  ino_t cwd_ino;
  time_t deadline;
};

/*
 * A Gateway denial never reaches the node, so slots are freed by use,
 * expiry, disconnect, or eviction of the oldest entry when all are taken.
 */
static struct pending pending[MAX_PENDING_APPROVALS];

static int in_list(const char *name, const char *const *list) {
  for (; *list; list++)
    if (!strcmp(name, *list))
      return 1;
  return 0;
}

static const char *base_name(const char *path) {
  const char *slash = strrchr(path, '/');
  return slash ? slash + 1 : path;
}

static void free_slot(struct pending *p) {
  if (p->plan)
    json_object_put(p->plan);
  if (p->env)
    json_object_put(p->env);
  memset(p, 0, sizeof(*p));
}

void approval_clear(void) {
  for (int i = 0; i < MAX_PENDING_APPROVALS; i++)
    free_slot(&pending[i]);
}

/* Free expired slots and any slot holding an identical plan; return a free
 * slot, evicting the entry closest to expiry when none is left. */
static struct pending *take_slot(json_object *plan) {
  time_t now = time(NULL);
  struct pending *slot = NULL, *oldest = &pending[0];
  for (int i = 0; i < MAX_PENDING_APPROVALS; i++) {
    struct pending *p = &pending[i];
    if (p->plan && (now > p->deadline || json_object_equal(p->plan, plan)))
      free_slot(p);
    if (!p->plan && !slot)
      slot = p;
    if (p->deadline < oldest->deadline)
      oldest = p;
  }
  if (!slot) {
    free_slot(oldest);
    slot = oldest;
  }
  return slot;
}

json_object *approval_policy_snapshot(void) {
  json_object *snapshot = json_object_new_object();
  json_add_string(snapshot, "security", "full");
  json_add_string(snapshot, "ask", "always");
  json_add_string(snapshot, "askFallback", "deny");
  json_add_bool(snapshot, "autoAllowSkills", 0);
  json_object_object_add(snapshot, "allowlistRules", json_object_new_array());
  return snapshot;
}

static int hash_file(const char *path,
                     unsigned char digest[SHA256_DIGEST_LENGTH]) {
  FILE *f = fopen(path, "rb");
  if (!f)
    return -1;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1;
  unsigned char buf[4096];
  size_t n;
  while (ok && (n = fread(buf, 1, sizeof(buf), f)) > 0)
    ok = EVP_DigestUpdate(ctx, buf, n) == 1;
  ok = ok && !ferror(f);
  unsigned int len = 0;
  ok = ok && EVP_DigestFinal_ex(ctx, digest, &len) == 1 &&
       len == SHA256_DIGEST_LENGTH;
  EVP_MD_CTX_free(ctx);
  fclose(f);
  return ok ? 0 : -1;
}

/*
 * Resolve an absolute program path to a stable, non-writable, non-script,
 * non-interpreter executable and hash its content. 0 on success.
 */
static int pin_executable(const char *input, char out[PATH_MAX],
                          unsigned char digest[SHA256_DIGEST_LENGTH]) {
  if (!input || input[0] != '/' || !realpath(input, out) ||
      in_list(base_name(out), blocked_programs))
    return -1;
  struct stat st;
  if (stat(out, &st) || !S_ISREG(st.st_mode) || access(out, X_OK) ||
      (st.st_mode & 022))
    return -1;
  FILE *f = fopen(out, "rb");
  if (!f)
    return -1;
  int a = fgetc(f), b = fgetc(f);
  fclose(f);
  if (a == '#' && b == '!')
    return -1;
  return hash_file(out, digest);
}

static int simple_word_char(unsigned char c) {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '/' || c == '.' || c == '_' || c == '-';
}

/* Split whitespace-separated words; NULL on any other shell syntax. */
static json_object *split_simple_command(const char *text) {
  if (!text || strlen(text) > MAX_SHELL_TEXT_BYTES)
    return NULL;
  json_object *argv = json_object_new_array();
  const char *p = text;
  for (;;) {
    while (*p == ' ' || *p == '\t')
      p++;
    if (!*p)
      break;
    const char *start = p;
    for (; *p && *p != ' ' && *p != '\t'; p++)
      if (!simple_word_char((unsigned char)*p))
        goto reject;
    if (json_object_array_length(argv) >= MAX_ARGV)
      goto reject;
    json_object_array_add(argv,
                          json_object_new_string_len(start, (int)(p - start)));
  }
  if (json_object_array_length(argv))
    return argv;
reject:
  json_object_put(argv);
  return NULL;
}

/* 1 for [sh|ash|bash|dash, -c|-lc, TEXT] as sent by OpenClaw exec. */
static int is_shell_wrapper(json_object *argv) {
  if (json_object_array_length(argv) != 3)
    return 0;
  const char *program =
      json_object_get_string(json_object_array_get_idx(argv, 0));
  const char *flag = json_object_get_string(json_object_array_get_idx(argv, 1));
  return (!strcmp(flag, "-c") || !strcmp(flag, "-lc")) &&
         in_list(base_name(program), shell_wrappers);
}

static const char *busybox_check(const char *exe, json_object *argv) {
  if (strcmp(base_name(exe), "busybox"))
    return NULL;
  const char *applet =
      json_object_array_length(argv) > 1
          ? json_object_get_string(json_object_array_get_idx(argv, 1))
          : NULL;
  return applet && in_list(applet, busybox_applets)
             ? NULL
             : "BusyBox applet not supported for approval";
}

/* Build the pinned argv: resolved executable plus the original arguments. */
static const char *pin_argv(json_object *argv, const char *exe,
                            json_object **out) {
  json_object *pinned = json_object_new_array();
  json_object_array_add(pinned, json_object_new_string(exe));
  for (size_t i = 1; i < json_object_array_length(argv); i++) {
    json_object *arg = json_object_array_get_idx(argv, i);
    if (strpbrk(json_object_get_string(arg), "\r\n")) {
      json_object_put(pinned);
      return "multiline arguments unsupported for approval";
    }
    json_object_array_add(pinned, json_object_get(arg));
  }
  *out = pinned;
  return NULL;
}

static const char *prepare_checked(json_object *params, json_object *argv,
                                   json_object *plan) {
  json_object *env = json_field(params, "env");
  if (!exec_valid_env(env))
    return "environment override rejected";

  char exe[PATH_MAX], cwd[PATH_MAX];
  unsigned char digest[SHA256_DIGEST_LENGTH];
  if (pin_executable(json_object_get_string(json_object_array_get_idx(argv, 0)),
                     exe, digest))
    return "approval requires a stable direct executable";
  const char *error = busybox_check(exe, argv);
  if (error)
    return error;

  const char *requested_cwd = json_string(params, "cwd");
  struct stat st;
  if (!realpath(requested_cwd ? requested_cwd : ".", cwd))
    return "approval working directory unavailable";
  if (stat(cwd, &st) || !S_ISDIR(st.st_mode))
    return "approval working directory invalid";

  json_object *pinned = NULL;
  if ((error = pin_argv(argv, exe, &pinned)))
    return error;

  json_object_object_add(plan, "argv", pinned);
  json_add_string(plan, "cwd", cwd);
  char *text = exec_quote_command(pinned);
  json_add_string(plan, "commandText", text);
  free(text);
  json_object_object_add(plan, "commandPreview", json_object_new_null());
  json_add_copy_or_null(plan, "agentId", json_field(params, "agentId"));
  json_add_copy_or_null(plan, "sessionKey", json_field(params, "sessionKey"));
  json_object_object_add(plan, "policySnapshot", approval_policy_snapshot());

  struct pending *slot = take_slot(plan);
  slot->plan = json_object_get(plan);
  slot->env = env ? json_object_get(env) : NULL;
  snprintf(slot->exe, sizeof(slot->exe), "%s", exe);
  memcpy(slot->exe_hash, digest, sizeof(digest));
  slot->cwd_dev = st.st_dev;
  slot->cwd_ino = st.st_ino;
  slot->deadline = time(NULL) + APPROVAL_TTL_SECONDS;
  return NULL;
}

const char *approval_prepare(json_object *params, json_object *plan) {
  json_object *argv = json_field(params, "command");
  if (!exec_valid_argv(argv))
    return "direct command required";
  json_object *split = NULL;
  if (is_shell_wrapper(argv)) {
    split = split_simple_command(
        json_object_get_string(json_object_array_get_idx(argv, 2)));
    if (!split)
      return "approval supports only simple direct shell commands";
    argv = split;
  }
  const char *error = prepare_checked(params, argv, plan);
  if (split)
    json_object_put(split);
  return error;
}

static int same_optional(json_object *a, json_object *b) {
  int a_null = !a || json_object_is_type(a, json_type_null);
  int b_null = !b || json_object_is_type(b, json_type_null);
  return a_null || b_null ? a_null && b_null : json_object_equal(a, b);
}

static int explicitly_granted(json_object *params) {
  if (json_field(params, "approvalSource"))
    return 0;
  json_object *approved = json_field(params, "approved");
  const char *decision = json_string(params, "approvalDecision");
  return (approved && json_object_get_boolean(approved)) ||
         (decision && (!strcmp(decision, "allow-once") ||
                       !strcmp(decision, "allow-always")));
}

static int request_matches_plan(json_object *params, const struct pending *p) {
  json_object *plan = p->plan;
  json_object *command = json_field(params, "command");
  return command && json_object_equal(command, json_field(plan, "argv")) &&
         same_optional(json_field(params, "cwd"), json_field(plan, "cwd")) &&
         same_optional(json_field(params, "agentId"),
                       json_field(plan, "agentId")) &&
         same_optional(json_field(params, "sessionKey"),
                       json_field(plan, "sessionKey")) &&
         same_optional(json_field(params, "env"), p->env);
}

static int pinned_state_unchanged(const struct pending *p) {
  const char *cwd = json_string(p->plan, "cwd");
  char resolved[PATH_MAX];
  struct stat st;
  if (!cwd || !realpath(cwd, resolved) || strcmp(cwd, resolved) ||
      stat(cwd, &st) || st.st_dev != p->cwd_dev || st.st_ino != p->cwd_ino)
    return 0;
  unsigned char digest[SHA256_DIGEST_LENGTH];
  return !pin_executable(p->exe, resolved, digest) &&
         !strcmp(resolved, p->exe) &&
         !memcmp(digest, p->exe_hash, sizeof(digest));
}

int approval_verify(json_object *params) {
  json_object *given = json_field(params, "systemRunPlan");
  struct pending *match = NULL;
  for (int i = 0; i < MAX_PENDING_APPROVALS && given && !match; i++)
    if (pending[i].plan && json_object_equal(pending[i].plan, given))
      match = &pending[i];
  if (!match)
    return 0;
  /* A plan is single-use: any run attempt consumes it. */
  int ok = time(NULL) <= match->deadline && explicitly_granted(params) &&
           request_matches_plan(params, match) && pinned_state_unchanged(match);
  free_slot(match);
  return ok;
}
