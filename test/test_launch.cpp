#include <catch2/catch_test_macros.hpp>
#include <cstdio>
#define CATCH_CONFIG_MAIN
#include <catch2/catch_all.hpp>
#include "dpa.h"

TEST_CASE( "Tests for launch" ) {
    Process proc1;
    printf("Launching helloworld...\n");
    char *const argv[] = {"ok", NULL};
    REQUIRE(launch("../bin/helloworld", argv, &proc1) == SUCCESS); 
    printf("Launched process PID %d\n", proc1.pid);
    char state_proc = get_process_state(proc1.pid);
    REQUIRE(state_proc=='t');
    REQUIRE(proc1.pid > 0);
    REQUIRE(proc1.status==STOPPED);
}

TEST_CASE( "Tests for launch and attach" ) {
    Process proc2;
    REQUIRE(launch("../bin/counter", NULL, &proc2) == SUCCESS);  
    char state_proc2 = get_process_state(proc2.pid);
    REQUIRE(state_proc2=='t');
    REQUIRE(proc2.pid > 0);
    REQUIRE((proc2.status==RUNNING || proc2.status==STOPPED|| proc2.status==TERMINATED));
    printf("Detaching from process PID %d\n", proc2.pid);
    REQUIRE(detach(&proc2)==SUCCESS);
    state_proc2 = get_process_state(proc2.pid);
    REQUIRE(state_proc2=='R');
    REQUIRE(proc2.pid > 0);
    printf("Attaching to process PID %d\n", proc2.pid);
    REQUIRE(attach(proc2.pid,&proc2)==SUCCESS);
    state_proc2 = get_process_state(proc2.pid);
    REQUIRE(state_proc2=='t');
    REQUIRE(proc2.pid > 0);
    REQUIRE((proc2.status==RUNNING || proc2.status==STOPPED|| proc2.status==TERMINATED));
}



/*TEST_CASE( "Tests for detach" ) {
    Process proc;
    printf("=== AVANT attach ===\n");
    printf("Process: pid=%d, status=%c\n", proc.pid, proc.status);

    printf("attach\n");
    //REQUIRE(attach(93857,&proc)==SUCCESS);
    REQUIRE(launch_attach("../bin/helloworld",&proc)==SUCCESS);
    printf("=== APRÈS attach ===\n");
    printf("Process: pid=%d, status=%c\n", proc.pid, proc.status);

    printf("detach\n");
    REQUIRE(detach(&proc)==SUCCESS);
    printf("=== APRÈS detach ===\n");
    printf("Process: pid=%d, status=%c\n", proc.pid, proc.status);

    REQUIRE(proc.pid > 0);
    printf("Status final: %c\n", proc.status);
    REQUIRE((proc.status!='t'));

}*/
