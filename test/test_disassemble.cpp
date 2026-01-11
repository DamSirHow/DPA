#include <catch2/catch_test_macros.hpp>
#include <dpa.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>

TEST_CASE("Test disassemble function", "[disassemble]") {
  Process proc;
  const char *target = "../bin/helloworld";
  char *const argv[] = {(char *)target, NULL};

  SECTION("Disassemble code at entry point") {
    int result = launch(target, argv, &proc);
    REQUIRE(result == SUCCESS);
    REQUIRE(proc.pid > 0);
    REQUIRE(proc.status == STOPPED);

    unsigned long rip;
    result = register_read(&proc, "rip", &rip);
    REQUIRE(result == SUCCESS);

    // This prints the disassembly to stdout via the API
    result = disassemble(&proc, rip, 64);
    REQUIRE(result == SUCCESS);

    kill(proc.pid, SIGKILL);
    waitpid(proc.pid, NULL, 0);
  }

  SECTION("Disassemble at specific function (main)") {
    int result = launch(target, argv, &proc);
    REQUIRE(result == SUCCESS);
    REQUIRE(proc.status == STOPPED);

    unsigned long main_addr = get_address(proc.pid, target, "main");
    REQUIRE(main_addr != 0);

    // This prints the disassembly to stdout via the API
    result = disassemble(&proc, main_addr, 128);
    REQUIRE(result == SUCCESS);

    kill(proc.pid, SIGKILL);
    waitpid(proc.pid, NULL, 0);
  }
}
