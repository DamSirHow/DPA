#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <catch2/catch_all.hpp>
#include "dpa.h"

TEST_CASE("Test breakpoint_add and breakpoint_remove basic") {
    Process proc = {0};
    
    // Launch the process
    REQUIRE(launch("../bin/helloworld", NULL, &proc) == SUCCESS);
    REQUIRE(proc.pid > 0);
    REQUIRE(proc.status == STOPPED);
    
    // Read RIP to get an address
    unsigned long rip_value = proc.regs.rip;
    printf("RIP at start: 0x%lx\n", rip_value);
    
    // Read original byte
    unsigned char original_byte;
    REQUIRE(memory_read(&proc, rip_value, sizeof(unsigned char), &original_byte) == SUCCESS);
    printf("Original byte: 0x%02x\n", original_byte);
    
    // Add breakpoint
    int bp_id = breakpoint_add(&proc, rip_value);
    REQUIRE(bp_id >= 0);
    REQUIRE(proc.breakpoints != NULL);
    REQUIRE(proc.breakpoints->address == rip_value);
    REQUIRE(proc.breakpoints->id == bp_id);
    printf("Breakpoint [%d] added at 0x%lx\n", bp_id, rip_value);
    
    // Check that byte is now 0xCC
    unsigned char bp_byte;
    REQUIRE(memory_read(&proc, rip_value, sizeof(unsigned char), &bp_byte) == SUCCESS);
    REQUIRE(bp_byte == 0xCC);
    printf("Byte after breakpoint: 0x%02x\n", bp_byte);
    
    // Remove breakpoint
    int result = breakpoint_remove(&proc, bp_id);
    REQUIRE(result == SUCCESS);
    REQUIRE(proc.breakpoints == NULL);
    printf("Breakpoint [%d] removed from 0x%lx\n", bp_id, rip_value);
    
    // Check that byte is restored
    unsigned char restored_byte;
    REQUIRE(memory_read(&proc, rip_value, sizeof(unsigned char), &restored_byte) == SUCCESS);
    REQUIRE(restored_byte == original_byte);
    printf("Restored byte: 0x%02x\n", restored_byte);
}