#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#include <catch2/catch_all.hpp>
#include "dpa.h"

TEST_CASE("Tests for memory_write and memory_read with memory_target") {
    Process proc;
    pid_t pid;
    REQUIRE(launch("../bin/memory_target", NULL, &proc) == SUCCESS);  // Pas d'args, utilise NULL
    pid = proc.pid;
    REQUIRE(proc.pid > 0);
    REQUIRE(proc.status == STOPPED);
    REQUIRE(detach(&proc) == SUCCESS); 
    REQUIRE(attach(pid, &proc) == SUCCESS); 
    REQUIRE(resume(&proc) == SUCCESS);
    printf("After resume\n");
    REQUIRE(wait_status(&proc) == SUCCESS);

    FILE *addr_file = fopen("./another_file.txt", "r");
    REQUIRE(addr_file != NULL);
    char addr_str[32];
    fgets(addr_str, sizeof(addr_str), addr_file);
    unsigned long addr;
    sscanf(addr_str, "%lx", &addr);  
    fclose(addr_file);

    char new_value[6] = "hi\0\0\0";  

    char read_back[6];
    REQUIRE(memory_read(&proc, addr, sizeof(read_back), read_back) == SUCCESS);
    printf("Original memory value at 0x%lx: %s\n", addr, read_back);
    REQUIRE(strcmp(read_back, "hello") == 0);

    REQUIRE(memory_write(&proc, addr, sizeof(new_value), new_value) == SUCCESS);
    printf("Wrote '%s' to address 0x%lx\n", new_value, addr);

    REQUIRE(memory_read(&proc, addr, sizeof(read_back), read_back) == SUCCESS);
    printf("Read back memory value: %s\n", read_back);
    REQUIRE(strcmp(read_back, "hi") == 0);

    REQUIRE(resume(&proc) == SUCCESS);
    REQUIRE(wait_status(&proc) == SUCCESS);  

    FILE *file = fopen("./file.txt", "rb");
    REQUIRE(file != NULL);
    char content[13];
    size_t bytes_read = fread(content, 1, sizeof(content), file);
    fclose(file);
    printf("Content of file.txt (%zu bytes): ", bytes_read);
    for (size_t i = 0; i < bytes_read; i++) printf("%02x ", (unsigned char)content[i]);
    printf("\n");

    REQUIRE(bytes_read == 12);
    REQUIRE(memcmp(content, "hello\0hi\0\0\0\0", 12) == 0);  
}
