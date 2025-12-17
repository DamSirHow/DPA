#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <catch2/catch_all.hpp>
#include "dpa.h"


TEST_CASE("Tests for register_write 2") {
    Process proc;
    pid_t pid;
    REQUIRE(launch("../bin/registers",NULL, &proc) == SUCCESS); 
    pid = proc.pid;
    REQUIRE(proc.pid > 0);
    REQUIRE(proc.status == STOPPED);

    REQUIRE(detach(&proc) == SUCCESS); 
    REQUIRE(attach(pid, &proc) == SUCCESS); 
    REQUIRE(resume(&proc) == SUCCESS);
    REQUIRE(wait_status(&proc) == SUCCESS);
    unsigned long r13_value = 0;
    REQUIRE(register_read(&proc, "r13", &r13_value) == SUCCESS);
    printf("r13 value: 0x%lx\n", r13_value);
    REQUIRE(r13_value == 0xdeadbeefcafedeaf);    
    REQUIRE(register_write(&proc, "r13", 0x400000) == SUCCESS);
    REQUIRE(register_read(&proc, "r13", &r13_value) == SUCCESS);
    printf("--- After write ---\n");
    REQUIRE(resume(&proc) == SUCCESS);
    printf("After resume\n");
    //REQUIRE(wait_status(&proc) == SUCCESS);
    REQUIRE(r13_value == 0x400000);
    printf("end\n");
    
}