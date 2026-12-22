#define _XOPEN_SOURCE 700
#include "exec.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "log.h"
#include "util.h"

/* Variables that would let a caller inject code into the started program. */
static const char *const blocked_env[] = {
    "PATH",     "BASH_ENV", "ENV", "NODE_OPTIONS", "PYTHONPATH", "PYTHONHOME",
    "PERL5OPT", "RUBYOPT",  NULL};

struct stream {
  int fd; /* -1 once closed */
  char *data;
  size_t len, cap;
};

struct job {
  int used;
  pid_t pid;
  struct stream out, err;
  int64_t started_ms, timeout_ms;
  int timed_out, truncated, exited, status;
  char *request_id, *node_id;
  json_object *result; /* finished but not yet delivered */
};

static struct job jobs[MAX_JOBS];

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

static int64_t now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static _Noreturn void run_child(json_object *params, char **argv, int out_fd,
                                int err_fd) {
  setpgid(0, 0);
  /* The node ignores SIGPIPE; started programs expect the default. */
  signal(SIGPIPE, SIG_DFL);
  int null_fd = open("/dev/null", O_RDONLY);
  if (null_fd >= 0 && null_fd != STDIN_FILENO) {
    dup2(null_fd, STDIN_FILENO);
    close(null_fd);
  }
  /* dup2 clears FD_CLOEXEC on the new descriptors only. */
  dup2(out_fd, STDOUT_FILENO);
  dup2(err_fd, STDERR_FILENO);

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

/* Pipe whose ends are not inherited by other commands' children. */
static int private_pipe(int fds[2]) {
  if (pipe(fds))
    return -1;
  for (int i = 0; i < 2; i++)
    fcntl(fds[i], F_SETFD, FD_CLOEXEC);
  fcntl(fds[0], F_SETFL, fcntl(fds[0], F_GETFL) | O_NONBLOCK);
  return 0;
}

static void close_pair(int fds[2]) {
  close(fds[0]);
  close(fds[1]);
}

const char *exec_start(json_object *params, const char *request_id,
                       const char *node_id) {
  struct job *job = NULL;
  for (int i = 0; i < MAX_JOBS && !job; i++)
    if (!jobs[i].used)
      job = &jobs[i];
  if (!job)
    return "too many concurrent commands";

  json_object *argv_json = json_field(params, "command");
  size_t argc = json_object_array_length(argv_json);
  char *argv[MAX_ARGV + 1];
  for (size_t i = 0; i < argc; i++)
    argv[i] =
        (char *)json_object_get_string(json_object_array_get_idx(argv_json, i));
  argv[argc] = NULL;

  int out_pipe[2], err_pipe[2];
  if (private_pipe(out_pipe))
    return "cannot start process";
  if (private_pipe(err_pipe)) {
    close_pair(out_pipe);
    return "cannot start process";
  }
  pid_t pid = fork();
  if (pid == 0)
    run_child(params, argv, out_pipe[1], err_pipe[1]);
  /* Also set the group here so an early timeout kill cannot race it. */
  if (pid > 0)
    setpgid(pid, pid);
  close(out_pipe[1]);
  close(err_pipe[1]);
  if (pid < 0) {
    close(out_pipe[0]);
    close(err_pipe[0]);
    return "cannot start process";
  }

  json_object *timeout_json = json_field(params, "timeoutMs");
  int64_t timeout =
      timeout_json ? json_object_get_int64(timeout_json) : DEFAULT_TIMEOUT_MS;
  if (timeout <= 0 || timeout > MAX_TIMEOUT_MS)
    timeout = DEFAULT_TIMEOUT_MS;

  memset(job, 0, sizeof(*job));
  job->used = 1;
  job->pid = pid;
  job->out.fd = out_pipe[0];
  job->err.fd = err_pipe[0];
  job->started_ms = now_ms();
  job->timeout_ms = timeout;
  job->request_id = strdup(request_id);
  job->node_id = strdup(node_id);
  if (!job->request_id || !job->node_id)
    die("out of memory");
  return NULL;
}

int exec_running(void) {
  int count = 0;
  for (int i = 0; i < MAX_JOBS; i++)
    count += jobs[i].used && !jobs[i].result;
  return count;
}

nfds_t exec_poll_fds(struct pollfd *fds, nfds_t cap) {
  nfds_t count = 0;
  for (int i = 0; i < MAX_JOBS; i++) {
    struct stream *streams[2] = {&jobs[i].out, &jobs[i].err};
    for (int s = 0; s < 2 && jobs[i].used; s++)
      if (streams[s]->fd >= 0 && count < cap)
        fds[count++] = (struct pollfd){.fd = streams[s]->fd, .events = POLLIN};
  }
  return count;
}

static void close_stream(struct stream *s) {
  if (s->fd >= 0) {
    close(s->fd);
    s->fd = -1;
  }
}

/* Drain one pipe; the output budget is shared by stdout and stderr. */
static void read_stream(struct job *job, struct stream *s) {
  for (;;) {
    char chunk[4096];
    ssize_t n = read(s->fd, chunk, sizeof(chunk));
    if (n < 0 && errno == EINTR)
      continue;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
      return;
    if (n <= 0) {
      close_stream(s);
      return;
    }
    size_t space = MAX_OUTPUT_BYTES - job->out.len - job->err.len;
    size_t take = (size_t)n < space ? (size_t)n : space;
    if (take < (size_t)n)
      job->truncated = 1;
    if (!take)
      continue;
    if (s->len + take + 1 > s->cap) {
      size_t cap = s->cap ? s->cap : 1024;
      while (cap < s->len + take + 1)
        cap *= 2;
      s->data = xrealloc(s->data, cap);
      s->cap = cap;
    }
    memcpy(s->data + s->len, chunk, take);
    s->len += take;
  }
}

static json_object *build_result(struct job *job) {
  int status = job->status;
  int exited = WIFEXITED(status);
  json_object *result = json_object_new_object();
  if (exited)
    json_object_object_add(result, "exitCode",
                           json_object_new_int(WEXITSTATUS(status)));
  json_add_bool(result, "timedOut", job->timed_out);
  json_add_bool(result, "success",
                exited && WEXITSTATUS(status) == 0 && !job->timed_out);
  json_object_object_add(
      result, "stdout",
      json_object_new_string_len(job->out.data ? job->out.data : "",
                                 (int)job->out.len));
  json_object_object_add(
      result, "stderr",
      json_object_new_string_len(job->err.data ? job->err.data : "",
                                 (int)job->err.len));
  json_add_bool(result, "truncated", job->truncated);
  if (WIFSIGNALED(status)) {
    char message[64];
    snprintf(message, sizeof(message), "Command terminated by signal %d",
             WTERMSIG(status));
    json_add_string(result, "error", message);
  }
  return result;
}

static void release(struct job *job) {
  if (job->result)
    json_object_put(job->result);
  close_stream(&job->out);
  close_stream(&job->err);
  free(job->out.data);
  free(job->err.data);
  free(job->request_id);
  free(job->node_id);
  memset(job, 0, sizeof(*job));
}

/* Timeout, reaping and completion for one job. */
static void check_job(struct job *job, int64_t now, exec_done_fn done) {
  if (job->result)
    return; /* finished, waiting for a connection to deliver the result */
  int64_t elapsed = now - job->started_ms;
  if (!job->timed_out && elapsed > job->timeout_ms) {
    kill(-job->pid, SIGKILL);
    job->timed_out = 1;
  }
  if (!job->exited && waitpid(job->pid, &job->status, WNOHANG) == job->pid)
    job->exited = 1;

  int streams_open = job->out.fd >= 0 || job->err.fd >= 0;
  /* Descendants outside the process group may keep the pipes open. */
  int give_up = job->timed_out && elapsed > job->timeout_ms + KILL_GRACE_MS;
  if (!(job->exited && !streams_open) && !give_up)
    return;
  if (!job->exited) {
    kill(-job->pid, SIGKILL);
    waitpid(job->pid, &job->status, 0);
    job->exited = 1;
  }
  json_object *result = build_result(job);
  if (done(job->request_id, job->node_id, result) == 0) {
    json_object_put(result);
    release(job);
    return;
  }
  /* Keep only the result; the slot stays taken until it is delivered. */
  close_stream(&job->out);
  close_stream(&job->err);
  free(job->out.data);
  free(job->err.data);
  memset(&job->out, 0, sizeof(job->out));
  memset(&job->err, 0, sizeof(job->err));
  job->out.fd = job->err.fd = -1;
  job->result = result;
  log_msg("command %s finished while disconnected; result kept",
          job->request_id);
}

void exec_service(const struct pollfd *fds, nfds_t count, exec_done_fn done) {
  for (nfds_t i = 0; i < count; i++) {
    if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR)))
      continue;
    for (int j = 0; j < MAX_JOBS; j++) {
      if (!jobs[j].used)
        continue;
      if (jobs[j].out.fd == fds[i].fd)
        read_stream(&jobs[j], &jobs[j].out);
      else if (jobs[j].err.fd == fds[i].fd)
        read_stream(&jobs[j], &jobs[j].err);
    }
  }
  int64_t now = now_ms();
  for (int j = 0; j < MAX_JOBS; j++)
    if (jobs[j].used)
      check_job(&jobs[j], now, done);
}

void exec_flush(exec_done_fn done) {
  for (int j = 0; j < MAX_JOBS; j++)
    if (jobs[j].used && jobs[j].result &&
        done(jobs[j].request_id, jobs[j].node_id, jobs[j].result) == 0)
      release(&jobs[j]);
}
