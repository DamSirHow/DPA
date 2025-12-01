#include "dpa.h"
#include <argp.h>
#include <readline/history.h>
#include <readline/readline.h>
#include <string.h>
#include <sys/types.h>

static char doc[] = "DPA";

static char args_doc[] = "";

static struct argp_option options[] = {
    {"help", 'h', 0, 0, "Display this help and exit"},
    {"pid", 'P', "PID", 0, "Attach to the process with the specified PID"},
    {0}};

struct arguments {
  char *program_path;
  int pid;
};

static error_t parse_opt(int key, char *arg, struct argp_state *state) {
  struct arguments *arguments = state->input;

  switch (key) {
  case 'h':
    argp_state_help(state, stdout, ARGP_HELP_STD_HELP);
    break;
  case 'P':
    arguments->pid = atoi(arg);
    break;
  case ARGP_KEY_ARG:
    arguments->program_path = arg;
    break;
  default:
    return ARGP_ERR_UNKNOWN;
  }
  return 0;
}

static struct argp argp = {.options = options,
                           .parser = parse_opt,
                           .args_doc = args_doc,
                           .doc = doc,
                           .children = NULL,
                           .help_filter = NULL,
                           .argp_domain = NULL};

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

int print_help(char *arg) {
  if (arg == NULL) {
    printf("Available commands:\n");
    printf("  help              - Show this help message\n");
    printf("  attach <pid>      - Attach to a process with the given PID\n");
    printf("  detach [None|<pid>]       - Detach from the process with the "
           "given PID\n");
    printf("  cont              - Continue/resume the attached process\n");
    printf("  register [read <reg>|write <reg> <value>]          - Read or "
           "write registers\n");
    printf("  memory [read|write] ... - Read or write to process memory\n");
    printf("  exit              - Detach from the process and exit\n");
    printf(
        "\nUse 'help <command>' for more information on a specific command.\n");
  } else if (strcmp(arg, "attach") == 0) {
    printf("attach <pid>\n");
    printf("  Attach to a process with the given PID.\n");
    printf("  The process must exist and you must have permission to attach to "
           "it.\n");
    printf("  You may need to run as root or adjust ptrace_scope.\n");
  } else if (strcmp(arg, "detach") == 0) {
    printf("detach <pid>\n");
    printf("  Detach from the process with the given PID.\n");
    printf("  The process must be currently attached.\n");
  } else if (strcmp(arg, "cont") == 0) {
    printf("cont\n");
    printf("  Continue/resume the attached process.\n");
    printf("  The process must be stopped (status 'T' or 't').\n");
  } else if (strcmp(arg, "exit") == 0) {
    printf("exit\n");
    printf("  Detach from the attached process and exit the debugger.\n");
  } else if (strcmp(arg, "help") == 0) {
    printf("help [command]\n");
    printf("  Show help message. If a command is specified, show detailed help "
           "for that command.\n");
  } else if (strcmp(arg, "register") == 0) {
    printf("register [read <reg>|write <reg> <value>]\n");
    printf("  Interact with the process's registers.\n\n");
    printf("  register read\n");
    printf("    Show all registers and their values.\n\n");
    printf("  register read <reg_name>\n");
    printf(
        "    Show the value of a specific register (e.g., rax, rbx, rip).\n\n");
    printf("  register write <reg_name> <value>\n");
    printf("    Write a new value to a specific register.\n");
  } else if (strcmp(arg, "memory") == 0) {
    printf("memory [read|write] [args...]\n");
    printf("  Interact with the process's memory.\n\n");
    printf("  memory read <address> <size>\n");
    printf("    Read <size> bytes from <address> and display as hex dump.\n\n");
    printf("  memory write <address> <value>\n");
    printf("    Write a new value to a specific address. The value can be a\n");
    printf("    decimal or hexadecimal (e.g., 0xdeadbeef) number.\n");
  } else {
    printf("Unknown command: %s\n", arg);
    printf("Use 'help' to see available commands.\n");
  }
  return 0;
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

  buffer[strcspn(buffer, "\n")] = '\0';
  if (strlen(buffer) == 0) {
    return 1;
  }
  char *cmd = strtok(buffer, " ");
  char *arg = strtok(NULL, " ");
  char *arg2 = strtok(NULL, " ");
  char *arg3 = strtok(NULL, " ");

  if (!cmd) {
    return -1;
  }
  if (strcmp(cmd, "help") == 0) {
    print_help(arg);
  } else if (strcmp(cmd, "exit") == 0) {
    detach(proc);
    exit_p(proc);
    return 0;
  } else if (strcmp(cmd, "attach") == 0) {
    if (!arg) {
      printf("Usage: attach <pid>\n");
      return 1;
    }
    int pid = atoi(arg);
    int result = attach(pid, proc);
    if (result != SUCCESS) {
      printf("Error: Failed to attach to process %d\n", pid);
      if (result == ERR_PTRACE_A) {
        printf("Check permissions: you may need to run as root or adjust "
               "ptrace_scope\n");
      }
      return 1;
    }
  } else if (strcmp(cmd, "detach") == 0) {
    if (!arg) {
      // printf("Usage: detach <pid>\n");
      detach(proc);
      return 1;
    }
    int pid = atoi(arg);
    if (proc->pid != pid) {
      printf("Not attached to process %d.\n", pid);
      return 1;
    }
    detach(proc);
  } else if (strcmp(cmd, "cont") == 0) {
    if (proc->pid <= 0) {
      printf("No process attached.\n");
      return 1;
    }
    int result = resume(proc);
    if (result != SUCCESS) {
      printf("Error: Failed to continue process\n");
      return 1;
    }
  } else if (strcmp(cmd, "register") == 0) {
    if (!arg) {
      printf("Usage: register [read | read <regID> | write <regID> val ]\n");
      return 1;
    }
    if (strcmp(arg, "read") == 0) {
      if (!arg2) {
        register_read(proc, NULL, NULL);
        print_registers(proc);
        return 1;
      } else {
        unsigned long value = 0;
        register_read(proc, arg2, &value);
        printf("%s: 0x%lx\n", arg2, value);
        return 1;
      }
    } else if (strcmp(arg, "write") == 0) {
      if (!arg2 || !arg3) {
        printf("Usage: register write <regID> val \n");
        return 1;
      } else {
        unsigned long value = strtoul(arg3, NULL, 0);
        register_write(proc, arg2, value);
        register_read(proc, arg2, &value);
        printf("%s: 0x%lx\n", arg2, value);
        print_registers(proc);
        return 1;
      }
    } else {
      print_help("register");
    }
  } else if (strcmp(cmd, "memory") == 0) {
    if (!arg) {
      print_help("memory");
      return 1;
    }
    if (strcmp(arg, "read") == 0) {
      if (!arg2 || !arg3) {
        printf("Usage: memory read <address> <size>\n");
        return 1;
      }
      unsigned long address = strtoul(arg2, NULL, 0);
      size_t size = strtoul(arg3, NULL, 0);
      char *buffer = malloc(size);
      if (!buffer)
        return 1;
      if (memory_read(proc, address, size, buffer) == SUCCESS) {
        print_mem_hex(buffer, size);
      } else {
        printf("Error: Failed to read memory at address 0x%lx\n", address);
      }
      free(buffer);
    } else if (strcmp(arg, "write") == 0) {
      if (!arg2 || !arg3) {
        printf("Usage: memory write <address> <value>\n");
        return 1;
      }
      unsigned long address = strtoul(arg2, NULL, 0);
      unsigned long value = strtoul(arg3, NULL, 0);
      memory_write(proc, address, sizeof(value), &value);
      printf("Wrote 0x%lx to address 0x%lx\n", value, address);
    }
  } else {
    printf("Unknown command: %s\n", cmd);
  }
  return 1;
}

int main(int argc, char *argv[]) {
  struct arguments arguments = {.program_path = NULL, .pid = -1};

  argp_parse(&argp, argc, argv, 0, 0, &arguments);
  Process proc = {0};
  if (arguments.program_path) {
    printf("Program: %s\n", arguments.program_path);
    launch(arguments.program_path, &proc);
    detach(&proc);
    attach(proc.pid, &proc);
    // attach(arguments.pid, &proc);
  }
  if (arguments.pid >= 0) {
    printf("PID: %d\n", arguments.pid);
    attach(arguments.pid, &proc);
  }
  /*char buffer[256];
  while (1) {
    printf("DPA> ");
    fflush(stdout);
    if (fgets(buffer, sizeof(buffer), stdin) == NULL) {
      break;
    }

    if (!parse_cmd(buffer, &proc)) {
      break;
    }
  }*/
  char *line;

  while (1) {
    line = readline("DPA> ");

    if (line == NULL) {
      break;
    }

    // Ajouter à l'historique si non vide
    if (*line) {
      add_history(line);
    }

    if (!parse_cmd(line, &proc)) {
      free(line);
      break;
    }

    free(line);
  }

  return EXIT_SUCCESS;
}
