#include <sys/types.h>
#include <sys/ptrace.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

struct Process {
  pid_t pid;
  char status;
};

struct Process launch(char* path_to_software) {

  struct Process proc;
  proc.pid = fork();
  
  if(proc.pid<0){

    perror("fork");
    exit(EXIT_FAILURE); 
  
  }
  
  if (proc.pid == 0) {

    if(ptrace(PTRACE_TRACEME,0,NULL,NULL)==-1){

      perror("ptrace traceme");
      exit(EXIT_FAILURE);
    
    }
    
    execve("path_to_software", NULL, NULL);
    perror("execve");
    exit(EXIT_FAILURE);

  } else { 

    waitpid(proc.pid,&proc.status,0);
    return proc;

  }

}

struct Process attach(pid_t pid) {

  struct Process proc;
  proc.pid = pid;

  if(ptrace(PTRACE_ATTACH,proc.pid,NULL,NULL)==-1){

    perror("ptrace attach");
    exit(EXIT_FAILURE);
  
  }

  waitpid(proc.pid,&proc.status,0);
  return proc;

}
