#define _XOPEN_SOURCE 700
#include "exec.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "util.h"

/* Variables that would let a caller inject code into the started program. */
static const char *const blocked_env[] = {
    "PATH",     "BASH_ENV", "ENV", "NODE_OPTIONS", "PYTHONPATH", "PYTHONHOME",
    "PERL5OPT", "RUBYOPT",  NULL};

int exec_valid_argv(json_object *argv) {
  if (!argv || !json_object_is_type(argv, json_type_array))
    return 0;
  size_t argc = json_object_array_length(argv);
  if (argc < 1 || argc > MAX_ARGV)
    return 0;
  for (size_t i = 0; i < argc; i++) {
    json_object *item = json_object_array_get_idx(argv, i);
    if (!item || !json_object_is_type(item, json_type_string))
      return 0;
  }
  return 1;
}

static int env_name_ok(const char *name) {
  size_t len = strlen(name);
  if (!len || len > MAX_ENV_NAME_BYTES || (name[0] >= '0' && name[0] <= '9'))
    return 0;
  for (size_t i = 0; i < len; i++) {
    char c = name[i];
    if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
          (c >= '0' && c <= '9') || c == '_'))
      return 0;
  }
  if (!strncmp(name, "LD_", 3) || !strncmp(name, "DYLD_", 5))
    return 0;
  for (int i = 0; blocked_env[i]; i++)
    if (!strcmp(name, blocked_env[i]))
      return 0;
  return 1;
}

int exec_valid_env(json_object *env) {
  if (!env)
    return 1;
  if (!json_object_is_type(env, json_type_object))
    return 0;
  json_object_object_foreach(env, name, value) {
    if (!env_name_ok(name) || !json_object_is_type(value, json_type_string) ||
        json_object_get_string_len(value) > MAX_ENV_VALUE_BYTES)
      return 0;
  }
  return 1;
}

char *exec_quote_command(json_object *argv) {
  size_t cap = 256, len = 0;
  char *out = xmalloc(cap);
  size_t argc = json_object_array_length(argv);
  for (size_t i = 0; i < argc; i++) {
    const char *arg =
        json_object_get_string(json_object_array_get_idx(argv, i));
    if (!arg)
      arg = "";
    size_t need = 2 * strlen(arg) + 4;
    while (len + need >= cap)
      out = xrealloc(out, cap *= 2);
    if (i)
      out[len++] = ' ';
    int quoted = !*arg || strpbrk(arg, " \t\r\n\"") != NULL;
    if (quoted)
      out[len++] = '"';
    for (const char *p = arg; *p; p++) {
      if (*p == '"')
        out[len++] = '\\';
      out[len++] = *p;
    }
    if (quoted)
      out[len++] = '"';
  }
  out[len] = 0;
  return out;
}

static _Noreturn void run_child(json_object *params, char **argv,
                                const int out_pipe[2], const int err_pipe[2]) {
  setpgid(0, 0);
  /* The node ignores SIGPIPE; started programs expect the default. */
  signal(SIGPIPE, SIG_DFL);
  int null_fd = open("/dev/null", O_RDONLY);
  if (null_fd >= 0 && null_fd != STDIN_FILENO) {
    dup2(null_fd, STDIN_FILENO);
    close(null_fd);
  }
  dup2(out_pipe[1], STDOUT_FILENO);
  dup2(err_pipe[1], STDERR_FILENO);
  close(out_pipe[0]);
  close(out_pipe[1]);
  close(err_pipe[0]);
  close(err_pipe[1]);

  const char *cwd = json_string(params, "cwd");
  if (cwd && chdir(cwd)) {
    dprintf(STDERR_FILENO, "%s: cannot change directory: %s\n", cwd,
            strerror(errno));
    _exit(127);
  }
  json_object *env = json_field(params, "env");
  if (env) {
    json_object_object_foreach(env, name, value) {
      setenv(name, json_object_get_string(value), 1);
    }
  }
  execvp(argv[0], argv);
  dprintf(STDERR_FILENO, "%s: %s\n", argv[0], strerror(errno));
  _exit(127);
}

static int64_t elapsed_ms(const struct timespec *start) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (int64_t)(now.tv_sec - start->tv_sec) * 1000 +
         (now.tv_nsec - start->tv_nsec) / 1000000;
}

struct stream {
  int fd;
  char *buf;
  size_t len;
};

/* Captured output of the current process; shared MAX_OUTPUT_BYTES budget. */
static char stdout_buf[MAX_OUTPUT_BYTES + 1], stderr_buf[MAX_OUTPUT_BYTES + 1];

static json_object *build_result(const struct stream *out,
                                 const struct stream *err, int status,
                                 int timed_out, int truncated) {
  out->buf[out->len] = 0;
  err->buf[err->len] = 0;
  int exited = WIFEXITED(status);
  json_object *result = json_object_new_object();
  if (exited)
    json_object_object_add(result, "exitCode",
                           json_object_new_int(WEXITSTATUS(status)));
  json_add_bool(result, "timedOut", timed_out);
  json_add_bool(result, "success",
                exited && WEXITSTATUS(status) == 0 && !timed_out);
  json_add_string(result, "stdout", out->buf);
  json_add_string(result, "stderr", err->buf);
  json_add_bool(result, "truncated", truncated);
  if (WIFSIGNALED(status)) {
    char message[64];
    snprintf(message, sizeof(message), "Command terminated by signal %d",
             WTERMSIG(status));
    json_add_string(result, "error", message);
  }
  return result;
}

json_object *exec_run(json_object *params) {
  json_object *argv_json = json_field(params, "command");
  size_t argc = json_object_array_length(argv_json);
  char *argv[MAX_ARGV + 1];
  for (size_t i = 0; i < argc; i++)
    argv[i] =
        (char *)json_object_get_string(json_object_array_get_idx(argv_json, i));
  argv[argc] = NULL;

  json_object *timeout_json = json_field(params, "timeoutMs");
  int64_t timeout =
      timeout_json ? json_object_get_int64(timeout_json) : DEFAULT_TIMEOUT_MS;
  if (timeout <= 0 || timeout > MAX_TIMEOUT_MS)
    timeout = DEFAULT_TIMEOUT_MS;

  int out_pipe[2], err_pipe[2];
  if (pipe(out_pipe))
    return NULL;
  if (pipe(err_pipe)) {
    close(out_pipe[0]);
    close(out_pipe[1]);
    return NULL;
  }
  pid_t pid = fork();
  if (pid == 0)
    run_child(params, argv, out_pipe, err_pipe);
  close(out_pipe[1]);
  close(err_pipe[1]);
  if (pid < 0) {
    close(out_pipe[0]);
    close(err_pipe[0]);
    return NULL;
  }

  struct stream streams[2] = {{out_pipe[0], stdout_buf, 0},
                              {err_pipe[0], stderr_buf, 0}};
  int status = 0, exited = 0, timed_out = 0, truncated = 0;
  struct timespec start;
  clock_gettime(CLOCK_MONOTONIC, &start);

  while (streams[0].fd >= 0 || streams[1].fd >= 0 || !exited) {
    int64_t elapsed = elapsed_ms(&start);
    if (!timed_out && elapsed > timeout) {
      kill(-pid, SIGKILL);
      timed_out = 1;
    }
    /* Descendants outside the process group may hold the pipes open. */
    if (timed_out && elapsed > timeout + KILL_GRACE_MS)
      break;

    struct pollfd fds[2];
    struct stream *owner[2];
    nfds_t count = 0;
    for (int i = 0; i < 2; i++)
      if (streams[i].fd >= 0) {
        fds[count] = (struct pollfd){.fd = streams[i].fd, .events = POLLIN};
        owner[count++] = &streams[i];
      }
    poll(fds, count, 100);

    for (nfds_t i = 0; i < count; i++) {
      if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR)))
        continue;
      struct stream *s = owner[i];
      char chunk[4096];
      ssize_t n = read(s->fd, chunk, sizeof(chunk));
      if (n < 0 && errno == EINTR)
        continue;
      if (n <= 0) {
        close(s->fd);
        s->fd = -1;
        continue;
      }
      size_t space = MAX_OUTPUT_BYTES - streams[0].len - streams[1].len;
      size_t take = (size_t)n < space ? (size_t)n : space;
      memcpy(s->buf + s->len, chunk, take);
      s->len += take;
      if (take < (size_t)n)
        truncated = 1;
    }
    if (!exited && waitpid(pid, &status, WNOHANG) == pid)
      exited = 1;
  }

  for (int i = 0; i < 2; i++)
    if (streams[i].fd >= 0)
      close(streams[i].fd);
  if (!exited) {
    kill(-pid, SIGKILL);
    waitpid(pid, &status, 0);
  }
  return build_result(&streams[0], &streams[1], status, timed_out, truncated);
}
