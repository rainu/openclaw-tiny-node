/* Command-line parsing and help text. */
#ifndef TINY_NODE_CLI_H
#define TINY_NODE_CLI_H

#include <stdio.h>

struct options {
  const char *url;
  const char *state_dir;
  const char *bootstrap_token_file;
  int allow_exec;
  int allow_files;
  int require_approval;
};

enum cli_result {
  CLI_RUN,       /* options are complete, start the node */
  CLI_EXIT_OK,   /* --help or --version was printed */
  CLI_EXIT_USAGE /* invalid command line, error already printed */
};

enum cli_result cli_parse(int argc, char **argv, struct options *opts);
void cli_print_help(FILE *out);

#endif
