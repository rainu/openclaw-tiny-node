#define _XOPEN_SOURCE 700
#include "hoststats.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <unistd.h>

/* Gateway bounds: cpuCount 1..4096, load averages 0..100000. */
#define MAX_CPU_COUNT 4096
#define MAX_LOAD 100000.0

static void add_load_averages(json_object *stats) {
  double load[3];
  FILE *f = fopen("/proc/loadavg", "r");
  if (!f)
    return;
  int n = fscanf(f, "%lf %lf %lf", &load[0], &load[1], &load[2]);
  fclose(f);
  if (n != 3 || (load[0] == 0 && load[1] == 0 && load[2] == 0))
    return;
  json_object *array = json_object_new_array();
  for (int i = 0; i < 3; i++) {
    double value = load[i] < 0 ? 0 : load[i] > MAX_LOAD ? MAX_LOAD : load[i];
    char text[32];
    snprintf(text, sizeof(text), "%.2f", value);
    json_object_array_add(array, json_object_new_double_s(value, text));
  }
  json_object_object_add(stats, "loadAverage", array);
}

/* MemTotal and MemAvailable (MemFree on old kernels) in bytes. */
static void add_memory(json_object *stats) {
  FILE *f = fopen("/proc/meminfo", "r");
  if (!f)
    return;
  unsigned long long total = 0, available = 0, free_kb = 0, value;
  int have_available = 0;
  char line[128], key[64];
  while (fgets(line, sizeof(line), f)) {
    if (sscanf(line, "%63[^:]: %llu", key, &value) != 2)
      continue;
    if (!strcmp(key, "MemTotal"))
      total = value;
    else if (!strcmp(key, "MemAvailable")) {
      available = value;
      have_available = 1;
    } else if (!strcmp(key, "MemFree"))
      free_kb = value;
  }
  fclose(f);
  if (!total)
    return;
  if (!have_available)
    available = free_kb;
  if (available > total)
    available = total;
  json_object_object_add(stats, "memoryTotalBytes",
                         json_object_new_int64((int64_t)(total * 1024)));
  json_object_object_add(stats, "memoryFreeBytes",
                         json_object_new_int64((int64_t)(available * 1024)));
}

/* Capacity of the volume holding $HOME (or / when unset). */
static void add_disk(json_object *stats) {
  const char *home = getenv("HOME");
  struct statvfs vfs;
  if (statvfs(home && *home ? home : "/", &vfs) || !vfs.f_blocks)
    return;
  unsigned long long unit = vfs.f_frsize ? vfs.f_frsize : vfs.f_bsize;
  unsigned long long total = (unsigned long long)vfs.f_blocks * unit;
  unsigned long long avail = (unsigned long long)vfs.f_bavail * unit;
  if (avail > total)
    avail = total;
  json_object_object_add(stats, "diskTotalBytes",
                         json_object_new_int64((int64_t)total));
  json_object_object_add(stats, "diskAvailableBytes",
                         json_object_new_int64((int64_t)avail));
}

json_object *hoststats_collect(void) {
  json_object *stats = json_object_new_object();
  long cpus = sysconf(_SC_NPROCESSORS_ONLN);
  if (cpus < 1)
    cpus = 1;
  if (cpus > MAX_CPU_COUNT)
    cpus = MAX_CPU_COUNT;
  json_object_object_add(stats, "cpuCount", json_object_new_int((int)cpus));
  add_load_averages(stats);
  add_memory(stats);
  add_disk(stats);
  return stats;
}
