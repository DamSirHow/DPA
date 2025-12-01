#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <catch2/catch_all.hpp>
#include "../include/dpa.h"

TEST_CASE("Tests for register_write") {
    Process proc;
    pid_t pid;
    REQUIRE(launch("../bin/helloworld", &proc) == SUCCESS); 
    pid = proc.pid;
    REQUIRE(proc.pid > 0);
    REQUIRE(proc.status == STOPPED);

    REQUIRE(detach(&proc) == SUCCESS); 
    REQUIRE(attach(pid, &proc) == SUCCESS); 

    const char* reg_name = "rax";
    unsigned long original_value = 0;
    unsigned long new_value = 0xDEADBEEF;

    int read_res = register_read(&proc, reg_name, &original_value);
    REQUIRE(read_res == SUCCESS);
    printf("Original %s value: 0x%lx\n", reg_name, original_value);

    int write_res = register_write(&proc, reg_name, new_value);
    REQUIRE(write_res == SUCCESS);
    printf("Wrote new value 0x%lx to %s\n", new_value, reg_name);

    unsigned long read_back_value = 0;
    read_res = register_read(&proc, reg_name, &read_back_value);
    REQUIRE(read_res == SUCCESS);
    printf("Read back %s value: 0x%lx\n", reg_name, read_back_value);
    REQUIRE(read_back_value == new_value);

    REQUIRE(resume(&proc) == SUCCESS);
}
