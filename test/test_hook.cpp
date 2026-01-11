#include "dpa.h"
#include <catch2/catch_test_macros.hpp>
#include <sys/wait.h>
#include <unistd.h>

TEST_CASE("Hook with simple return value", "[hook]") {
  Process proc = {0};
  char *const argv[] = {(char *)"./hook_demo", NULL};

  REQUIRE(launch("./hook_demo", argv, &proc) == SUCCESS);
  REQUIRE(proc.status == STOPPED);

  // Hook foo() to return 11 instead of 42
  REQUIRE(hook_add(&proc, "foo", "b80b000000c3") == SUCCESS);
  REQUIRE(proc.hook != NULL);
  REQUIRE(proc.hook->active == true);

  REQUIRE(resume(&proc) == SUCCESS);
  
  int status;
  waitpid(proc.pid, &status, 0);
  REQUIRE(WIFEXITED(status));
  REQUIRE(WEXITSTATUS(status) == 11);

  if (proc.hook) {
    hook_remove(&proc);
  }
}

TEST_CASE("Hook with multiple instructions", "[hook]") {
  Process proc = {0};
  char *const argv[] = {(char *)"./hook_demo", NULL};

  REQUIRE(launch("./hook_demo", argv, &proc) == SUCCESS);
  REQUIRE(proc.status == STOPPED);

  // mov eax, 42; inc eax; ret -> returns 43
  REQUIRE(hook_add(&proc, "foo", "b82a000000ffc0c3") == SUCCESS);
  REQUIRE(proc.hook != NULL);

  REQUIRE(resume(&proc) == SUCCESS);
  
  int status;
  waitpid(proc.pid, &status, 0);
  REQUIRE(WIFEXITED(status));
  REQUIRE(WEXITSTATUS(status) == 43);

  if (proc.hook) {
    hook_remove(&proc);
  }
}

TEST_CASE("Hook with syscall payload", "[hook]") {
  Process proc = {0};
  char *const argv[] = {(char *)"./hook_demo", NULL};

  REQUIRE(launch("./hook_demo", argv, &proc) == SUCCESS);
  REQUIRE(proc.status == STOPPED);

  // Complex payload: write "Hello\n" to stdout then exit
  const char *payload = "48b848656c6c6f0a0000504889e6b801000000bf01000000ba060000000f05b83c0000004831ff0f05";
  
  REQUIRE(hook_add(&proc, "foo", payload) == SUCCESS);
  REQUIRE(proc.hook != NULL);

  REQUIRE(resume(&proc) == SUCCESS);
  
  int status;
  waitpid(proc.pid, &status, 0);
  REQUIRE(WIFEXITED(status));

  if (proc.hook) {
    hook_remove(&proc);
  }
}
