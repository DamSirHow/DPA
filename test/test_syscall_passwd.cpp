#include "dpa.h"
#include <catch2/catch_all.hpp>
#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>


#define SYS_getrandom 318
#define SYS_open 2
#define SYS_getuid 102
#define SYS_write 1

TEST_CASE("Tests for syscall") {
  Process proc;
  REQUIRE(launch("../bin/syscall_target", NULL, &proc) == SUCCESS);
  REQUIRE(proc.pid > 0);
  REQUIRE(proc.status == STOPPED);
  printf("launched process with pid: %d\n", proc.pid);
  printf("rax before any syscall: %llu\n", proc.regs.rax);
  REQUIRE(syscall_catch_start(&proc, SYS_getuid, false) == SUCCESS);
  printf("set syscall catch for getuid\n");
  printf("rax before getuid syscall: %llu\n", proc.regs.rax);
  REQUIRE(syscall_hook(&proc, RET_VALUE, 1020) == SUCCESS);
  void *buffer = malloc(sizeof(unsigned long long));
  memory_read(&proc, proc.regs.rax, sizeof(unsigned long long), buffer);
  printf("value at address %p: %llu\n", (void*)proc.regs.rax, *(unsigned long long*)buffer);
  free(buffer);
  printf("rax after hooking getuid syscall: %llu\n", proc.regs.rax);
  //REQUIRE(resume(&proc) == SUCCESS);  
  //REQUIRE(wait_status(&proc) == SUCCESS);  
  printf("rax after resuming process: %llu\n", proc.regs.rax);

  printf("status after hook getuid: %d\n", proc.status);
  REQUIRE(syscall_catch_stop(&proc) == SUCCESS);
  printf("stopped syscall catch for getuid\n");
  int status;
  printf("process %d exited with status %d\n", proc.pid, status); 
  REQUIRE(WIFEXITED(status));
  printf("process exited normally\n");
  int exit_code = WEXITSTATUS(status);
  REQUIRE(exit_code == 0);  
}
