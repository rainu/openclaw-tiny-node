#include "cli.h"

#include <stdarg.h>
#include <stddef.h>
#include <string.h>

#include "config.h"

static const char help_text[] =
    "Usage: " TINY_NODE_NAME " --url URL --state-dir DIR "
    "(--allow-exec | --allow-files)... [OPTIONS]\n"
    "\n"
    "Minimal OpenClaw node for small Linux/OpenWrt devices. Connects to an\n"
    "OpenClaw Gateway over certificate-verified WSS, runs commands for it in\n"
    "parallel and moves files. Runs in the foreground, reports host stats and\n"
    "reconnects automatically; commands keep running across reconnects.\n"
    "\n"
    "Required:\n"
    "  --url URL                    Gateway URL, wss://HOST[:PORT][/PATH]\n"
    "  --state-dir DIR              Existing directory owned by this user\n"
    "                               with mode 0700; holds device-key.pem and\n"
    "                               device-token\n"
    "\n"
    "Capabilities (at least one; each is explicit consent):\n"
    "  --allow-exec                 The Gateway may run processes on this\n"
    "                               device (system.run.prepare, system.run)\n"
    "  --allow-files                The Gateway may read, list and write "
    "files\n"
    "                               (file.fetch, file.write, dir.list,\n"
    "                               file.stat), as allowed by its file policy\n"
    "\n"
    "Options:\n"
    "  --bootstrap-token-file FILE  File (owned by this user, mode 0600)\n"
    "                               holding a one-time Gateway bootstrap\n"
    "                               token. Needed only for first pairing or\n"
    "                               re-enrollment\n"
    "  --require-approval           Require a Gateway approval for every\n"
    "                               command (restricted command subset;\n"
    "                               needs --allow-exec)\n"
    "  -h, --help                   Show this help and exit\n"
    "  -V, --version                Show the version and exit\n"
    "\n"
    "Options taking a value accept both '--opt VALUE' and '--opt=VALUE'.\n"
    "Tokens are never accepted as arguments; use --bootstrap-token-file.\n"
    "\n"
    "First pairing:\n"
    "  1. Create a short-lived bootstrap token on the Gateway and store it\n"
    "     in a mode-0600 file on this device.\n"
    "  2. Start with --bootstrap-token-file FILE. The node creates its device\n"
    "     key in --state-dir and waits for approval.\n"
    "  3. Approve the device and, separately, its command surface on the\n"
    "     Gateway. The issued device token is saved in --state-dir; delete\n"
    "     the bootstrap file and start without it from then on.\n"
    "\n"
    "Environment:\n"
    "  SSL_CERT_FILE, SSL_CERT_DIR  Override the CA certificates used for TLS\n"
    "\n"
    "Exit status:\n"
    "  0   help or version shown\n"
    "  1   fatal local error (state dir, key, token file, ...)\n"
    "  2   Gateway rejected the connection (not paired, token revoked, ...)\n"
    "  64  invalid command line\n";

void cli_print_help(FILE *out) { fputs(help_text, out); }

static enum cli_result usage_error(const char *fmt, ...)
    __attribute__((format(printf, 1, 2)));

static enum cli_result usage_error(const char *fmt, ...) {
  va_list ap;
  fputs(TINY_NODE_NAME ": ", stderr);
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputs("\nTry '" TINY_NODE_NAME " --help' for more information.\n", stderr);
  return CLI_EXIT_USAGE;
}

static int name_is(const char *arg, size_t len, const char *name) {
  return strlen(name) == len && !strncmp(arg, name, len);
}

/* Field that an option taking a value fills, or NULL for unknown names. */
static const char **value_slot(struct options *opts, const char *name,
                               size_t len) {
  static const struct {
    const char *name;
    size_t offset;
  } table[] = {
      {"--url", offsetof(struct options, url)},
      {"--state-dir", offsetof(struct options, state_dir)},
      {"--bootstrap-token-file",
       offsetof(struct options, bootstrap_token_file)},
  };
  for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++)
    if (name_is(name, len, table[i].name))
      return (const char **)((char *)opts + table[i].offset);
  return NULL;
}

enum cli_result cli_parse(int argc, char **argv, struct options *opts) {
  memset(opts, 0, sizeof(*opts));
  for (int i = 1; i < argc; i++) {
    const char *arg = argv[i];
    if (!strcmp(arg, "-h") || !strcmp(arg, "--help")) {
      cli_print_help(stdout);
      return CLI_EXIT_OK;
    }
    if (!strcmp(arg, "-V") || !strcmp(arg, "--version")) {
      printf("%s %s (OpenClaw protocol v%d)\n", TINY_NODE_NAME,
             TINY_NODE_VERSION, PROTOCOL_VERSION);
      return CLI_EXIT_OK;
    }
    if (!strcmp(arg, "--allow-exec")) {
      opts->allow_exec = 1;
      continue;
    }
    if (!strcmp(arg, "--allow-files")) {
      opts->allow_files = 1;
      continue;
    }
    if (!strcmp(arg, "--require-approval")) {
      opts->require_approval = 1;
      continue;
    }

    const char *eq = strchr(arg, '=');
    size_t name_len = eq ? (size_t)(eq - arg) : strlen(arg);
    const char **slot = value_slot(opts, arg, name_len);
    if (!slot) {
      if (name_is(arg, name_len, "--bootstrap-token") ||
          name_is(arg, name_len, "--token"))
        return usage_error("tokens are not accepted as arguments; "
                           "use --bootstrap-token-file FILE");
      return usage_error("unknown option '%s'", arg);
    }
    const char *value = eq ? eq + 1 : (i + 1 < argc ? argv[++i] : NULL);
    if (!value || !*value)
      return usage_error("option '%.*s' requires a value", (int)name_len, arg);
    if (*slot)
      return usage_error("option '%.*s' given more than once", (int)name_len,
                         arg);
    *slot = value;
  }

  if (!opts->url)
    return usage_error("missing required option --url");
  if (!opts->state_dir)
    return usage_error("missing required option --state-dir");
  if (!opts->allow_exec && !opts->allow_files)
    return usage_error("missing capability: give --allow-exec and/or "
                       "--allow-files (explicit consent)");
  if (opts->require_approval && !opts->allow_exec)
    return usage_error("--require-approval needs --allow-exec");
  return CLI_RUN;
}
