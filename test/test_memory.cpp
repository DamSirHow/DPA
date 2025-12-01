#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <catch2/catch_all.hpp>
#include "../include/dpa.h"

TEST_CASE("Tests for memory_write and memory_read") {
    Process proc;
    REQUIRE(launch("../bin/helloworld", &proc) == SUCCESS);
    REQUIRE(proc.pid > 0);
    REQUIRE(proc.status == STOPPED);

    unsigned long addr = proc.regs.rsp - 16;
    unsigned long original_value = 0;
    unsigned long new_value = 0xDEADBEEFCAFEBABE;

    REQUIRE(memory_read(&proc, addr, sizeof(original_value),&original_value) == SUCCESS);
    printf("Original memory value at 0x%lx: 0x%lx\n", addr, original_value);

    REQUIRE(memory_write(&proc, addr,  sizeof(new_value),&new_value) == SUCCESS);
    printf("Wrote 0x%lx to address 0x%lx\n", new_value, addr);

    unsigned long read_back_value = 0;
    REQUIRE(memory_read(&proc, addr, sizeof(read_back_value),&read_back_value) == SUCCESS);
    printf("Read back memory value: 0x%lx\n", read_back_value);
    REQUIRE(read_back_value == new_value);

    REQUIRE(memory_write(&proc, addr, sizeof(original_value),&original_value) == SUCCESS);
    printf("Restored original value.\n");

    REQUIRE(resume(&proc) == SUCCESS);
}