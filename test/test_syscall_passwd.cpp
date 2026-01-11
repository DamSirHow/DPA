#include "dpa.h"
#include <catch2/catch_all.hpp>
#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

#define SYS_getrandom 318
#define SYS_open 2
#define SYS_getuid 102
#define SYS_write 1

TEST_CASE("Tests for syscall") {
  Process proc;
  REQUIRE(launch("../bin/syscall_target", NULL, &proc) == SUCCESS);
  REQUIRE(proc.pid > 0);
  
  REQUIRE(syscall_catch_start(&proc, SYS_getuid, false) == SUCCESS);
  REQUIRE(syscall_hook(&proc, RET_VALUE, 200) == SUCCESS);
  
  unsigned long rax_val = 0;
  register_read(&proc, "rax", &rax_val);
  REQUIRE(rax_val == 200);

  REQUIRE(syscall_catch_start(&proc, SYS_getrandom, false) == SUCCESS);
  int hook_ret = syscall_hook(&proc, PARAM_OUT_1, 0);
  printf("getrandom hook ret=%d\n", hook_ret);
  REQUIRE(hook_ret == SUCCESS);
  unsigned long buf = proc.regs.rdi;
  unsigned long len = proc.regs.rsi;
  REQUIRE(len > 0);
  void* tmp = malloc((size_t)len);
  REQUIRE(tmp != NULL);
  REQUIRE(memory_read(&proc, buf, (size_t)len, tmp) == SUCCESS);
  unsigned char* p = (unsigned char*)tmp;
  for (size_t i = 0; i < (size_t)len; ++i) {
    REQUIRE(p[i] == 0);
  }
  free(tmp);

  REQUIRE(resume(&proc) == SUCCESS);
  int status;
  REQUIRE(waitpid(proc.pid, &status, 0) != -1);
  REQUIRE(WIFEXITED(status));

  FILE *f = fopen("../syscall_file.txt", "r");
  REQUIRE(f != NULL);
  char line[128];
  REQUIRE(fgets(line, sizeof(line), f) != NULL);
  REQUIRE(strncmp(line, "wow!you're root!", 16) == 0);
  fclose(f);
}
