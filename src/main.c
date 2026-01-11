#include "dpa.h"
#include <argp.h>
#include <readline/history.h>
#include <readline/readline.h>
#include <string.h>
#include <sys/types.h>

#define SUCCESS_EXIT 1111

static char doc[] = "DPA";

static char args_doc[] = "[program] [args...]";

static struct argp_option options[] = {
    {"help", 'h', 0, 0, "Display this help and exit"},
    {"pid", 'P', "PID", 0, "Attach to the process with the specified PID"},
    {0}};

struct arguments {
  char *program_path;
  pid_t pid;
  char **remaining_args;
  int remaining_count;
};

static error_t parse_opt(int key, char *arg, struct argp_state *state) {
  struct arguments *arguments = state->input;

  switch (key) {
  case ARGP_KEY_ARG:
    // Collecter les args non-optionnels
    arguments->remaining_args =
        realloc(arguments->remaining_args,
                (arguments->remaining_count + 1) * sizeof(char *));
    arguments->remaining_args[arguments->remaining_count] = arg;
    arguments->remaining_count++;
    break;
  case 'h':
    argp_state_help(state, stdout, ARGP_HELP_STD_HELP);
    exit(0);
  case 'P':
    arguments->pid = atoi(arg);
    break;
  default:
    return ARGP_ERR_UNKNOWN;
  }
  return 0;
}

static struct argp argp = {
    .options = options, .parser = parse_opt, .args_doc = args_doc, .doc = doc};

void print_registers(Process *proc) {
  struct user_regs_struct *regs = &proc->regs;
  printf("R15: 0x%llx R14: 0x%llx R13: 0x%llx R12: 0x%llx\n", regs->r15,
         regs->r14, regs->r13, regs->r12);
  printf("RBP: 0x%llx RBX: 0x%llx R11: 0x%llx R10: 0x%llx\n", regs->rbp,
         regs->rbx, regs->r11, regs->r10);
  printf("R9 : 0x%llx R8 : 0x%llx RAX: 0x%llx RCX: 0x%llx\n", regs->r9,
         regs->r8, regs->rax, regs->rcx);
  printf("RDX: 0x%llx RSI: 0x%llx RDI: 0x%llx ORIG_RAX: 0x%llx\n", regs->rdx,
         regs->rsi, regs->rdi, regs->orig_rax);
  printf("RIP: 0x%llx CS : 0x%llx EFLAGS: 0x%llx RSP: 0x%llx\n", regs->rip,
         regs->cs, regs->eflags, regs->rsp);
  printf("SS : 0x%llx FS_BASE: 0x%llx GS_BASE: 0x%llx DS : 0x%llx\n", regs->ss,
         regs->fs_base, regs->gs_base, regs->ds);
  printf("ES : 0x%llx FS : 0x%llx GS : 0x%llx\n", regs->es, regs->fs, regs->gs);
}

void print_help(char *arg) {
  printf("Available commands:\n");
  printf("\nProcess Control:\n");
  printf("  launch <bin> [args...]              : Launch a binary with optional arguments\n");
  printf("  attach <pid>                        : Attach to a running process\n");
  printf("  detach                              : Detach from the process\n");
  printf("  resume                              : Resume execution\n");
  printf("  exit                                : Exit the program\n");
  
  printf("\nMemory Operations:\n");
  printf("  memory read <addr> <size>           : Read <size> bytes from address\n");
  printf("  memory write <addr> <size> <data>   : Write hex data to address\n");
  
  printf("\nRegister Operations:\n");
  printf("  register read [reg]                 : Read register or all registers\n");
  printf("  register write <reg> <value>        : Write value to register\n");
  
  printf("\nBreakpoint Operations:\n");
  printf("  breakpoint add <addr>               : Add breakpoint at address\n");
  printf("  breakpoint remove <id>              : Remove breakpoint by ID\n");
  printf("  breakpoint list                     : List all breakpoints\n");
  printf("  breakpoint <func_name>              : Add breakpoint at function\n");
  
  printf("\nSyscall Tracking:\n");
  printf("  syscall start <id> <persistent>     : Start tracking syscall (persistent: 0/1)\n");
  printf("  syscall stop                        : Stop tracking syscalls\n");
  printf("  syscall hook <type> <value>         : Hook syscall (type: 0=RET, 1-6=PARAM_OUT)\n");
  
  printf("\nFunction Hooking:\n");
  printf("  hook add <func_name> <hex_bytes>    : Inject code at function (e.g., b801000000c3)\n");
  printf("  hook remove                         : Remove active hook\n");
  
  printf("\nDisassembly:\n");
  printf("  disassemble <addr> [size]           : Disassemble at address (default: 64 bytes)\n");
  printf("  disassemble <func_name> [size]      : Disassemble function\n");
  
  printf("\nOther:\n");
  printf("  help                                : Display this help\n");
}

void print_mem_hex(const void *data, size_t size) {
  const unsigned char *byte = (const unsigned char *)data;
  for (size_t i = 0; i < size; ++i) {
    printf("%02x ", byte[i]);
    if ((i + 1) % 16 == 0) {
      printf("\n");
    } else if ((i + 1) % 8 == 0) {
      printf(" ");
    }
  }
  printf("\n");
}

int parse_cmd(char *buffer, Process *proc) {
  char *cmd = strtok(buffer, " \t\n");
  if (!cmd)
    return SUCCESS;

  if (strcmp(cmd, "launch") == 0) {
    char *bin = strtok(NULL, " \t\n");
    if (!bin) {
      printf("Error: Specify a binary for launch\n");
      return SUCCESS;
    }
    char *argv[256];
    argv[0] = bin;
    int argc = 1;
    char *arg;
    while ((arg = strtok(NULL, " \t\n")) && argc < 255) {
      argv[argc++] = arg;
    }
    argv[argc] = NULL;
    launch(bin, (char *const *)argv, proc);
    return SUCCESS;
  } else if (strcmp(cmd, "syscall") == 0) {
    char *subcmd = strtok(NULL, " \t\n");
    if (!subcmd) {
      printf("Error: Specify start or stop for syscall\n");
      return SUCCESS;
    }
    if (strcmp(subcmd, "start") == 0) {
      char *id_str = strtok(NULL, " \t\n");
      char *persistent_str = strtok(NULL, " \t\n");
      if (!id_str || !persistent_str) {
        printf("Error: Specify <id> and <persistent> for syscall start\n");
        return SUCCESS;
      }
      int id = atoi(id_str);
      bool persistent = atoi(persistent_str);
      syscall_catch_start(proc, id, persistent);
      return SUCCESS;
    } else if (strcmp(subcmd, "stop") == 0) {
      syscall_catch_stop(proc);
      return SUCCESS;
    } else {
      printf("Error: Unknown subcommand for syscall\n");
      return SUCCESS;
    }
  } else if (strcmp(cmd, "memory") == 0) {
    char *subcmd = strtok(NULL, " \t\n");
    if (!subcmd) {
      printf("Error: Specify read or write for memory\n");
      return SUCCESS;
    }
    if (strcmp(subcmd, "read") == 0) {
      char *addr_str = strtok(NULL, " \t\n");
      char *size_str = strtok(NULL, " \t\n");
      if (!addr_str || !size_str) {
        printf("Error: Specify <addr> and <size> for memory read\n");
        return SUCCESS;
      }
      unsigned long addr = strtoul(addr_str, NULL, 16);
      size_t size = strtoul(size_str, NULL, 10);
      char *data = malloc(size);
      if (!data) {
        printf("Error: Memory allocation failed\n");
        return SUCCESS;
      }
      if (memory_read(proc, addr, size, data) == SUCCESS) {
        printf("Memory at 0x%lx:\n", addr);
        print_mem_hex(data, size);
      } else {
        printf("Error: Memory read failed\n");
      }
      free(data);
      return SUCCESS;
    } else if (strcmp(subcmd, "write") == 0) {
      char *addr_str = strtok(NULL, " \t\n");
      char *size_str = strtok(NULL, " \t\n");
      char *data_str = strtok(NULL, " \t\n");
      if (!addr_str || !size_str || !data_str) {
        printf("Error: Specify <addr>, <size> and <data> for memory write\n");
        return SUCCESS;
      }
      unsigned long addr = strtoul(addr_str, NULL, 16);
      size_t size = strtoul(size_str, NULL, 10);
      char *data = malloc(size);
      if (!data) {
        printf("Error: Memory allocation failed\n");
        return SUCCESS;
      }
      for (size_t i = 0; i < size && i < strlen(data_str) / 2; i++) {
        sscanf(data_str + 2 * i, "%2hhx", &data[i]);
      }
      if (memory_write(proc, addr, size, data) != SUCCESS) {
        printf("Error: Memory write failed\n");
      }
      free(data);
      return SUCCESS;
    } else {
      printf("Error: Unknown subcommand for memory\n");
      return SUCCESS;
    }
  } else if (strcmp(cmd, "register") == 0) {
    char *subcmd = strtok(NULL, " \t\n");
    if (!subcmd) {
      printf("Error: Specify read or write for register\n");
      return SUCCESS;
    }
    if (strcmp(subcmd, "read") == 0) {
      char *reg_name = strtok(NULL, " \t\n");
      if (!reg_name) {
        print_registers(proc);
        return SUCCESS;
      }
      unsigned long value;
      if (register_read(proc, reg_name, &value) == SUCCESS) {
        printf("Register %s: 0x%lx\n", reg_name, value);
      } else {
        printf("Error: Register read failed\n");
      }
      return SUCCESS;
    } else if (strcmp(subcmd, "write") == 0) {
      char *reg_name = strtok(NULL, " \t\n");
      char *value_str = strtok(NULL, " \t\n");
      if (!reg_name || !value_str) {
        printf("Error: Specify <reg> and <value> for register write\n");
        return SUCCESS;
      }
      unsigned long value = strtoul(value_str, NULL, 16);
      if (register_write(proc, reg_name, value) != SUCCESS) {
        printf("Error: Register write failed\n");
      }
      return SUCCESS;
    } else {
      printf("Error: Unknown subcommand for register\n");
      return SUCCESS;
    }
  } else if (strcmp(cmd, "attach") == 0) {
    char *pid_str = strtok(NULL, " \t\n");
    if (!pid_str) {
      printf("Error: Specify a PID for attach\n");
      return SUCCESS;
    }
    pid_t pid = atoi(pid_str);
    if (attach(pid, proc) != SUCCESS) {
      printf("Error: Attach failed\n");
    }
    return SUCCESS;
  } else if (strcmp(cmd, "detach") == 0) {
    if (detach(proc) != SUCCESS) {
      printf("Error: Detach failed\n");
    }
    return SUCCESS;
  } else if (strcmp(cmd, "resume") == 0) {
    if (resume(proc) != SUCCESS) {
      printf("Error: Resume failed\n");
    }
    return SUCCESS;
  } else if (strcmp(cmd, "breakpoint") == 0) {
    char *subcmd = strtok(NULL, " \t\n");
    if (!subcmd) {
      printf("Error: Specify add, remove, list or a function name for breakpoint\n");
      return SUCCESS;
    }
    if (strcmp(subcmd, "add") == 0) {
      char *addr_str = strtok(NULL, " \t\n");
      if (!addr_str) {
        printf("Error: Specify <addr> for breakpoint add\n");
        return SUCCESS;
      }
      unsigned long addr = strtoul(addr_str, NULL, 16);
      int bp_id = breakpoint_add(proc, addr);
      if (bp_id < 0) {
        printf("Error: Breakpoint add failed\n");
      } else {
        printf("Breakpoint [%d] added at 0x%lx\n", bp_id, addr);
      }
      return SUCCESS;
    } else if (strcmp(subcmd, "remove") == 0) {
      char *id_str = strtok(NULL, " \t\n");
      if (!id_str) {
        printf("Error: Specify <id> for breakpoint remove\n");
        return SUCCESS;
      }
      int bp_id = atoi(id_str);
      if (breakpoint_remove(proc, bp_id) != SUCCESS) {
        printf("Error: Breakpoint remove failed (ID not found)\n");
      } else {
        printf("Breakpoint [%d] removed\n", bp_id);
      }
      return SUCCESS;
    } else if (strcmp(subcmd, "list") == 0) {
      if (!proc->breakpoints) {
        printf("No breakpoints set\n");
      } else {
        printf("Breakpoints:\n");
        Breakpoint *current = proc->breakpoints;
        while (current) {
          printf("  [%d] 0x%lx\n", current->id, current->address);
          current = current->next;
        }
      }
      return SUCCESS;
    } else {
      // Assume subcmd is a function name
      char *func_name = subcmd;
      char binary_path[256] = "";
      // Try to find the binary path from the process
      char cmdline_path[256];
      snprintf(cmdline_path, sizeof(cmdline_path), "/proc/%d/exe", proc->pid);
      if (readlink(cmdline_path, binary_path, sizeof(binary_path) - 1) > 0) {
        unsigned long addr = get_address(proc->pid, binary_path, func_name);
        if (addr == 0) {
          printf("Error: Could not resolve function %s\n", func_name);
          return SUCCESS;
        }
        int bp_id = breakpoint_add(proc, addr);
        if (bp_id < 0) {
          printf("Error: Breakpoint add failed\n");
        } else {
          printf("Breakpoint [%d] added at function %s (0x%lx)\n", bp_id, func_name, addr);
        }
      } else {
        printf("Error: Could not determine binary path\n");
      }
      return SUCCESS;
    }
  } else if (strcmp(cmd, "disassemble") == 0) {
    char *arg1 = strtok(NULL, " \t\n");
    if (!arg1) {
      printf("Error: Specify <addr> or <func_name> for disassemble\n");
      return SUCCESS;
    }
    char *size_str = strtok(NULL, " \t\n");
    size_t size = size_str ? strtoul(size_str, NULL, 10) : 64;
    
    // Try to parse as hex address first
    unsigned long addr = strtoul(arg1, NULL, 16);
    if (addr == 0 && strcmp(arg1, "0") != 0) {
      // Not a valid hex address, try as function name
      char binary_path[256] = "";
      char cmdline_path[256];
      snprintf(cmdline_path, sizeof(cmdline_path), "/proc/%d/exe", proc->pid);
      if (readlink(cmdline_path, binary_path, sizeof(binary_path) - 1) > 0) {
        addr = get_address(proc->pid, binary_path, arg1);
        if (addr == 0) {
          printf("Error: Could not resolve function %s\n", arg1);
          return SUCCESS;
        }
        printf("Disassembling function %s at 0x%lx:\n", arg1, addr);
      } else {
        printf("Error: Could not determine binary path\n");
        return SUCCESS;
      }
    }
    
    if (disassemble(proc, addr, size) != SUCCESS) {
      printf("Error: Disassemble failed\n");
    }
    return SUCCESS;
  } else if (strcmp(cmd, "hook") == 0) {
    char *subcmd = strtok(NULL, " \t\n");
    if (!subcmd) {
      printf("Error: Specify add or remove for hook\n");
      return SUCCESS;
    }
    if (strcmp(subcmd, "add") == 0) {
      char *func_name = strtok(NULL, " \t\n");
      char *hex_bytes = strtok(NULL, " \t\n");
      if (!func_name || !hex_bytes) {
        printf("Error: Specify <func_name> and <hex_bytes> for hook add\n");
        return SUCCESS;
      }
      int res = hook_add(proc, func_name, hex_bytes);
      if (res != SUCCESS) {
        printf("Error: Hook add failed (%d)\n", res);
      } else {
        printf("Hooked %s with %s\n", func_name, hex_bytes);
      }
      return SUCCESS;
    } else if (strcmp(subcmd, "remove") == 0) {
      int res = hook_remove(proc);
      if (res != SUCCESS) {
        printf("Error: Hook remove failed (%d)\n", res);
      } else {
        printf("Hook removed\n");
      }
      return SUCCESS;
    } else {
      printf("Error: Unknown hook subcommand\n");
      return SUCCESS;
    }
  } else if (strcmp(cmd, "exit") == 0) {
    exit_p(proc);
    return SUCCESS_EXIT;
  } else if (strcmp(cmd, "help") == 0) {
    print_help(NULL);
    return SUCCESS;
  } else {
    printf("Unknown command: %s\n", cmd);
    return SUCCESS;
  }
  return SUCCESS;
}

int main(int argc, char *argv[]) {
  struct arguments arguments = {0};
  argp_parse(&argp, argc, argv, 0, 0, &arguments);

  Process proc = {0};

  if (arguments.remaining_count > 0) {
    char *const *argv_launch = (char *const *)arguments.remaining_args;
    launch(arguments.remaining_args[0], argv_launch, &proc);
    detach(&proc);
    attach(proc.pid, &proc);
  }

  if (arguments.pid > 0) {
    attach(arguments.pid, &proc);
  }

  char *line;

  while (1) {
    line = readline("DPA> ");

    if (line == NULL) {
      break;
    }

    if (*line) {
      add_history(line);
    }

    if (parse_cmd(line, &proc) == SUCCESS_EXIT) {
      free(line);
      break;
    }

    free(line);
  }

  if (proc.hook) {
    hook_remove(&proc);
  }

  rl_clear_history();
  rl_free_line_state();
  rl_cleanup_after_signal();
  free(arguments.remaining_args);
  return 0;
}
