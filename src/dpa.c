#include "dpa.h"
#include <stdio.h>

// TODO
// Test with watch2 launch

char get_process_state(pid_t pid) {
  char path[256];
  char line[256];
  char state = '?';
  FILE *fp;

  snprintf(path, sizeof(path), "/proc/%d/status", pid);
  fp = fopen(path, "r");
  if (!fp) {
    return '?';
  }
  while (fgets(line, sizeof(line), fp)) {
    if (sscanf(line, "State:\t%c", &state) == 1) {
      break;
    }
  }

  fclose(fp);
  return state;
}

int wait_status(Process *proc) {
  int status;
  printf("wait status called\n");

  pid_t result = waitpid(proc->pid, &status, 0); //| WNOHANG);

  if (result == -1) {
    return ERR_WAIT;
  }

  if (WIFSTOPPED(status)) {
    proc->status = STOPPED;
    printf("im here\n");
    if (ptrace(PTRACE_GETREGS, proc->pid, NULL, &proc->regs) == -1) {

      return ERR_PTRACE;
    }
    if (proc->syscall && WSTOPSIG(status) == (SIGTRAP | 0x80)) {
      proc->status = SYSCALLED;
    }
  } else if (WIFEXITED(status) || WIFSIGNALED(status)) {
    proc->status = TERMINATED;
    syscall_catch_stop(proc);
  } else {
    proc->status = RUNNING;
  }

  return SUCCESS;
}
int launch(const char *path_to_software, char *const argv[], Process *proc) {
  if (!path_to_software || !proc)
    return ERR_FAIL;

  pid_t pid = fork();
  if (pid < 0)
    return ERR_FORK;

  if (pid == 0) {
    ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    char *const default_argv[] = {(char *)path_to_software, NULL};
    char *const *exec_argv = argv ? argv : default_argv;
    execv(path_to_software, exec_argv);
    return ERR_FAIL;
  }

  else {
    proc->pid = pid;
    proc->kill_on_exit = true;

    int res = wait_status(proc);
    if (res != SUCCESS) {
      return res;
    }

    return SUCCESS;
  }
}

int attach(const pid_t pid, Process *proc) {
  if (pid <= 0 || !proc)
    return ERR_FAIL;
  if (kill(pid, 0) == -1)
    return ERR_FAIL;

  proc->pid = pid;
  proc->kill_on_exit = false;

  if (ptrace(PTRACE_ATTACH, proc->pid, NULL, NULL) == -1) {
    return ERR_PTRACE_A;
  }

  if (wait_status(proc) != SUCCESS) {
    return ERR_WAIT;
  }

  if (proc->status != STOPPED) {
    return ERR_FAIL;
  }

  return SUCCESS;
}

int resume(struct Process *proc) {
  if (proc->status != STOPPED) {
    return ERR_STATUS;
  }

  if (ptrace(PTRACE_CONT, proc->pid, 0, 0) == -1) {
    return ERR_PTRACE_C;
  }

  // wait_status(proc);
  proc->status = RUNNING;
  return SUCCESS;
}
int exit_p(Process *proc) {
  if (kill(proc->pid, 15) == -1) {
    return ERR_KILL;
  }
  return SUCCESS;
}

int detach(Process *proc) {
  if (proc->status == RUNNING) {
    if (kill(proc->pid, SIGSTOP) == -1)
      return ERR_KILL;

    int status;
    if (waitpid(proc->pid, &status, WUNTRACED) == -1)
      return ERR_WAIT;
    proc->status = STOPPED;
  }

  if (ptrace(PTRACE_DETACH, proc->pid, 0, SIGCONT) == -1) {
    return ERR_PTRACE_D;
  }

  proc->status = RUNNING;
  return SUCCESS;
}

int register_read(Process *proc, const char *reg_name,
                  unsigned long *reg_value) {
  if (proc->status != STOPPED) {
    return ERR_STATUS;
  }
  if (reg_name != NULL) {
    if (get_reg(&proc->regs, reg_from_name(reg_name), reg_value) != SUCCESS) {
      return ERR_UNKNOWN_REG;
    };
  }
  return SUCCESS;
}

reg_id_t reg_from_name(const char *name) {
  if (!strcmp(name, "r15"))
    return DPA_REG_R15;
  if (!strcmp(name, "r14"))
    return DPA_REG_R14;
  if (!strcmp(name, "r13"))
    return DPA_REG_R13;
  if (!strcmp(name, "r12"))
    return DPA_REG_R12;
  if (!strcmp(name, "rbp"))
    return DPA_REG_RBP;
  if (!strcmp(name, "rbx"))
    return DPA_REG_RBX;
  if (!strcmp(name, "r11"))
    return DPA_REG_R11;
  if (!strcmp(name, "r10"))
    return DPA_REG_R10;
  if (!strcmp(name, "r9"))
    return DPA_REG_R9;
  if (!strcmp(name, "r8"))
    return DPA_REG_R8;
  if (!strcmp(name, "rax"))
    return DPA_REG_RAX;
  if (!strcmp(name, "rcx"))
    return DPA_REG_RCX;
  if (!strcmp(name, "rdx"))
    return DPA_REG_RDX;
  if (!strcmp(name, "rsi"))
    return DPA_REG_RSI;
  if (!strcmp(name, "rdi"))
    return DPA_REG_RDI;
  if (!strcmp(name, "orig_rax"))
    return DPA_REG_ORIG_RAX;
  if (!strcmp(name, "rip"))
    return DPA_REG_RIP;
  if (!strcmp(name, "cs"))
    return DPA_REG_CS;
  if (!strcmp(name, "eflags"))
    return DPA_REG_EFLAGS;
  if (!strcmp(name, "rsp"))
    return DPA_REG_RSP;
  if (!strcmp(name, "ss"))
    return DPA_REG_SS;
  if (!strcmp(name, "fs_base"))
    return DPA_REG_FS_BASE;
  if (!strcmp(name, "gs_base"))
    return DPA_REG_GS_BASE;
  if (!strcmp(name, "ds"))
    return DPA_REG_DS;
  if (!strcmp(name, "es"))
    return DPA_REG_ES;
  if (!strcmp(name, "fs"))
    return DPA_REG_FS;
  if (!strcmp(name, "gs"))
    return DPA_REG_GS;

  return ERR_UNKNOWN_REG;
}

int set_reg(struct user_regs_struct *regs, reg_id_t id, unsigned long value) {
  switch (id) {
  case DPA_REG_R15:
    regs->r15 = value;
    break;
  case DPA_REG_R14:
    regs->r14 = value;
    break;
  case DPA_REG_R13:
    regs->r13 = value;
    break;
  case DPA_REG_R12:
    regs->r12 = value;
    break;
  case DPA_REG_RBP:
    regs->rbp = value;
    break;
  case DPA_REG_RBX:
    regs->rbx = value;
    break;
  case DPA_REG_R11:
    regs->r11 = value;
    break;
  case DPA_REG_R10:
    regs->r10 = value;
    break;
  case DPA_REG_R9:
    regs->r9 = value;
    break;
  case DPA_REG_R8:
    regs->r8 = value;
    break;
  case DPA_REG_RAX:
    regs->rax = value;
    break;
  case DPA_REG_RCX:
    regs->rcx = value;
    break;
  case DPA_REG_RDX:
    regs->rdx = value;
    break;
  case DPA_REG_RSI:
    regs->rsi = value;
    break;
  case DPA_REG_RDI:
    regs->rdi = value;
    break;
  case DPA_REG_ORIG_RAX:
    regs->orig_rax = value;
    break;
  case DPA_REG_RIP:
    regs->rip = value;
    break;
  case DPA_REG_CS:
    regs->cs = value;
    break;
  case DPA_REG_EFLAGS:
    regs->eflags = value;
    break;
  case DPA_REG_RSP:
    regs->rsp = value;
    break;
  case DPA_REG_SS:
    regs->ss = value;
    break;
  case DPA_REG_FS_BASE:
    regs->fs_base = value;
    break;
  case DPA_REG_GS_BASE:
    regs->gs_base = value;
    break;
  case DPA_REG_DS:
    regs->ds = value;
    break;
  case DPA_REG_ES:
    regs->es = value;
    break;
  case DPA_REG_FS:
    regs->fs = value;
    break;
  case DPA_REG_GS:
    regs->gs = value;
    break;
  default:
    return ERR_UNKNOWN_REG;
  }
  return SUCCESS;
}

int get_reg(struct user_regs_struct *regs, reg_id_t id, unsigned long *value) {
  switch (id) {
  case DPA_REG_R15:
    *value = regs->r15;
    break;
  case DPA_REG_R14:
    *value = regs->r14;
    break;
  case DPA_REG_R13:
    *value = regs->r13;
    break;
  case DPA_REG_R12:
    *value = regs->r12;
    break;
  case DPA_REG_RBP:
    *value = regs->rbp;
    break;
  case DPA_REG_RBX:
    *value = regs->rbx;
    break;
  case DPA_REG_R11:
    *value = regs->r11;
    break;
  case DPA_REG_R10:
    *value = regs->r10;
    break;
  case DPA_REG_R9:
    *value = regs->r9;
    break;
  case DPA_REG_R8:
    *value = regs->r8;
    break;
  case DPA_REG_RAX:
    *value = regs->rax;
    break;
  case DPA_REG_RCX:
    *value = regs->rcx;
    break;
  case DPA_REG_RDX:
    *value = regs->rdx;
    break;
  case DPA_REG_RSI:
    *value = regs->rsi;
    break;
  case DPA_REG_RDI:
    *value = regs->rdi;
    break;
  case DPA_REG_ORIG_RAX:
    *value = regs->orig_rax;
    break;
  case DPA_REG_RIP:
    *value = regs->rip;
    break;
  case DPA_REG_CS:
    *value = regs->cs;
    break;
  case DPA_REG_EFLAGS:
    *value = regs->eflags;
    break;
  case DPA_REG_RSP:
    *value = regs->rsp;
    break;
  case DPA_REG_SS:
    *value = regs->ss;
    break;
  case DPA_REG_FS_BASE:
    *value = regs->fs_base;
    break;
  case DPA_REG_GS_BASE:
    *value = regs->gs_base;
    break;
  case DPA_REG_DS:
    *value = regs->ds;
    break;
  case DPA_REG_ES:
    *value = regs->es;
    break;
  case DPA_REG_FS:
    *value = regs->fs;
    break;
  case DPA_REG_GS:
    *value = regs->gs;
    break;
  default:
    return ERR_UNKNOWN_REG;
  }
  return SUCCESS;
}

int register_write(Process *proc, const char *reg_name, unsigned long new_val) {
  if (proc->status != STOPPED) {
    return ERR_STATUS;
  }

  reg_id_t id = reg_from_name(reg_name);
  if (id == ERR_UNKNOWN_REG) {
    return ERR_UNKNOWN_REG;
  }

  if (ptrace(PTRACE_GETREGS, proc->pid, NULL, &proc->regs) == -1) {
    return ERR_PTRACE;
  }

  if (set_reg(&proc->regs, id, new_val) != SUCCESS) {
    return ERR_UNKNOWN_REG;
  }

  if (ptrace(PTRACE_SETREGS, proc->pid, NULL, &proc->regs) == -1) {
    return ERR_PTRACE;
  }

  return SUCCESS;
}

int memory_read(Process *proc, unsigned long address, size_t size,
                void *buffer) {
  if (proc->status != STOPPED) {
    return ERR_STATUS;
  }

  char mem_path[128];
  snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", proc->pid);

  int fd = open(mem_path, O_RDONLY);
  if (fd == -1) {
    return ERR_OPEN;
  }

  if (lseek(fd, (off_t)address, SEEK_SET) == -1) {
    close(fd);
    return ERR_LSEEK;
  }

  if (read(fd, buffer, size) != (ssize_t)size) {
    close(fd);
    return ERR_READ;
  }

  close(fd);
  return SUCCESS;
}

int memory_write(Process *proc, unsigned long address, size_t size,
                 void *buffer) {
  if (proc->status != STOPPED) {
    return ERR_STATUS;
  }

  char mem_path[256];
  snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", proc->pid);

  int fd = open(mem_path, O_WRONLY);
  if (fd == -1) {
    return ERR_OPEN;
  }

  if (lseek(fd, (off_t)address, SEEK_SET) == -1) {
    close(fd);
    return ERR_LSEEK;
  }

  if (write(fd, buffer, size) != (ssize_t)size) {
    close(fd);
    return ERR_WRITE;
  }

  close(fd);
  return SUCCESS;
}

int syscall_catch_start(Process *proc, int syscall_ID, bool persistent) {
  Syscall_t *new_syscall = (Syscall_t *)malloc(sizeof(Syscall_t));
  if (!new_syscall) {
    return ERR_FAIL;
  }
  new_syscall->syscall_ID = syscall_ID;
  new_syscall->persistent = persistent;
  proc->syscall = new_syscall;

  return SUCCESS;
}
int syscall_hook(Process *proc, hookType type, unsigned long new_value) {
  if (proc->status != STOPPED) {
    return ERR_STATUS_HOOK;
  }
  if (!proc->syscall) {
    return ERR_FAIL;
  }

  if (ptrace(PTRACE_SETOPTIONS, proc->pid, 0, PTRACE_O_TRACESYSGOOD) == -1) {
    return ERR_PTRACE;
  }

  do {
    if (ptrace(PTRACE_SYSCALL, proc->pid, 0, 0) == -1) {
      return ERR_PTRACE;
    }
    if (wait_status(proc) != SUCCESS) {
      return ERR_WAIT;
    }

    unsigned long syscall_id = proc->regs.orig_rax;

    if (syscall_id == (unsigned long long)proc->syscall->syscall_ID) {
      switch (type) {
      case PARAM_OUT_1:
        memory_write(proc, proc->regs.rdi, sizeof(new_value), &new_value);
        break;
      case PARAM_OUT_2:
        memory_write(proc, proc->regs.rsi, sizeof(new_value), &new_value);
        break;
      case PARAM_OUT_3:
        memory_write(proc, proc->regs.rdx, sizeof(new_value), &new_value);
        break;
      case PARAM_OUT_4:
        memory_write(proc, proc->regs.r10, sizeof(new_value), &new_value);
        break;
      case PARAM_OUT_5:
        memory_write(proc, proc->regs.r8, sizeof(new_value), &new_value);
        break;
      case PARAM_OUT_6:
        memory_write(proc, proc->regs.r9, sizeof(new_value), &new_value);
        break;
      case NOTHING:
        break;
      default:
        return ERR_TYPE;
      }
    }

    if (ptrace(PTRACE_SYSCALL, proc->pid, 0, 0) == -1) {
      return ERR_PTRACE;
    }
    if (wait_status(proc) != SUCCESS) {
      printf("proc status %d\n", proc->status);
      return ERR_WAIT;
    }

    if (syscall_id == (unsigned long long)proc->syscall->syscall_ID &&
        type == RET_VALUE) {
      return memory_write(proc, proc->regs.rax, sizeof(new_value), &new_value);
    }

    if (!proc->syscall->persistent) {
      break;
    }
  } while (proc->syscall->persistent);

  return SUCCESS;
}

int syscall_catch_stop(Process *proc) {
  if (proc->syscall) {
    proc->syscall->persistent = false;
  }
  return SUCCESS;
}
