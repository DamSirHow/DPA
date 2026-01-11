#include "dpa.h"

// TODO
// Test with watch2 launch

/**
 * @brief Return the single-letter state of a process from /proc/<pid>/status.
 * @param pid Target process id.
 * @return char State letter (e.g., 'R','S','T','Z') or '?' on error.
 */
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

/**
 * @brief Get base load address of an ELF mapping from /proc/<pid>/maps.
 * @param pid Target process id.
 * @param elf_path Path to the mapped ELF file.
 * @return unsigned long Base virtual address (start - offset) or 0 on error.
 */
unsigned long get_base_address(pid_t pid, const char *elf_path) {
  /* Parse /proc/<pid>/maps to find the mapping for this exact ELF path.
   * Choose an RX mapping, then compute base = start - file offset.
   */
  char maps_path[256];
  char line[512];
  FILE *fp;
  unsigned long base_addr = 0;

  // Get the real path to compare (in case of symlinks)
  char real_path[256];
  if (!realpath(elf_path, real_path)) {
    return 0;
  }

  snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
  fp = fopen(maps_path, "r");
  if (!fp) {
    return 0;
  }

  // Parse /proc/pid/maps to find the binary's base address
  while (fgets(line, sizeof(line), fp)) {
    unsigned long start, end, offset;
    char perms[5];
    char path[256] = {0};

    // Format: address           perms offset  dev   inode      pathname
    // Example: 56559a635000-56559a836000 r-xp 00000000 08:03 1234567
    // /path/to/binary
    if (sscanf(line, "%lx-%lx %4s %lx %*s %*d %255s", &start, &end, perms,
               &offset, path) >= 3) {
      if (perms[0] == 'r' && perms[2] == 'x') { // Readable and executable
        char real_map_path[256];
        if (path[0] != '\0' && realpath(path, real_map_path)) {
          if (!strcmp(real_map_path, real_path)) {
            // Base address accounts for the mapping offset
            base_addr = start - offset;
            break;
          }
        }
      }
    }
  }

  fclose(fp);
  return base_addr;
}

/**
 * @brief Get a symbol value (offset) from an ELF file (no relocation).
 * @param elf_path Path to the ELF file.
 * @param symbol_name Symbol name to locate.
 * @return unsigned long Symbol value (offset) or 0 if not found/error.
 */
unsigned long get_symbol_offset(const char *elf_path, const char *symbol_name) {
  int fd;
  unsigned char e_ident[EI_NIDENT];
  Elf64_Ehdr ehdr;
  Elf64_Shdr shdr;
  Elf64_Sym sym;

  // Open ELF file and validate format
  fd = open(elf_path, O_RDONLY);
  if (fd < 0) {
    return 0;
  }

  if (read(fd, e_ident, EI_NIDENT) != EI_NIDENT) {
    close(fd);
    return 0;
  }

  if (e_ident[EI_MAG0] != ELFMAG0 || e_ident[EI_MAG1] != ELFMAG1 ||
      e_ident[EI_MAG2] != ELFMAG2 || e_ident[EI_MAG3] != ELFMAG3) {
    close(fd);
    return 0;
  }

  // Read ELF header
  lseek(fd, 0, SEEK_SET);
  if (read(fd, &ehdr, sizeof(Elf64_Ehdr)) != sizeof(Elf64_Ehdr)) {
    close(fd);
    return 0;
  }

  // Iterate through section headers to find symbol tables
  for (int i = 0; i < ehdr.e_shnum; i++) {
    lseek(fd, ehdr.e_shoff + i * ehdr.e_shentsize, SEEK_SET);
    if (read(fd, &shdr, sizeof(Elf64_Shdr)) != sizeof(Elf64_Shdr)) {
      continue;
    }

    // Process symbol tables (SHT_SYMTAB or SHT_DYNSYM)
    if ((shdr.sh_type == SHT_SYMTAB || shdr.sh_type == SHT_DYNSYM) &&
        shdr.sh_entsize > 0) {
      for (unsigned int j = 0; j < shdr.sh_size / shdr.sh_entsize; j++) {
        lseek(fd, shdr.sh_offset + j * shdr.sh_entsize, SEEK_SET);
        if (read(fd, &sym, sizeof(Elf64_Sym)) != sizeof(Elf64_Sym)) {
          continue;
        }

        // Get symbol name from string table
        Elf64_Shdr strtab_shdr;
        lseek(fd, ehdr.e_shoff + shdr.sh_link * ehdr.e_shentsize, SEEK_SET);
        if (read(fd, &strtab_shdr, sizeof(Elf64_Shdr)) != sizeof(Elf64_Shdr)) {
          continue;
        }

        lseek(fd, strtab_shdr.sh_offset + sym.st_name, SEEK_SET);
        char sym_name[256] = {0};
        read(fd, sym_name, sizeof(sym_name) - 1);

        if (!strcmp(sym_name, symbol_name)) {
          close(fd);
          return sym.st_value;
        }
      }
    }
  }

  close(fd);
  return 0;
}

/**
 * @brief Compute runtime address of a symbol.
 * @param pid Target process id.
 * @param elf_path Binary path.
 * @param function_name Symbol name.
 * @return unsigned long Runtime address or 0 on error.
 */
unsigned long get_address(pid_t pid, const char *elf_path,
                          const char *function_name) {
  struct stat st;
  unsigned long base_addr = 0;
  unsigned long symbol_offset = 0;

  // Validate executable file
  if (stat(elf_path, &st) != 0) {
    fprintf(stderr, "Error: Cannot stat file %s\n", elf_path);
    return 0;
  }

  if (!(st.st_mode & S_IXUSR)) {
    fprintf(stderr, "Error: %s is not executable\n", elf_path);
    return 0;
  }

  // Read ELF header to determine ET_EXEC vs ET_DYN (PIE)
  int fd = open(elf_path, O_RDONLY);
  if (fd < 0) {
    return 0;
  }
  Elf64_Ehdr ehdr_local;
  if (read(fd, &ehdr_local, sizeof(ehdr_local)) != sizeof(ehdr_local)) {
    close(fd);
    return 0;
  }
  close(fd);

  // Get symbol offset from ELF file
  symbol_offset = get_symbol_offset(elf_path, function_name);
  if (symbol_offset == 0) {
    fprintf(stderr, "Error: Cannot find symbol %s in %s\n", function_name,
            elf_path);
    return 0;
  }

  // PIE executables need base address; ET_EXEC symbols are already absolute
  if (ehdr_local.e_type == ET_DYN) {
    base_addr = get_base_address(pid, elf_path);
    if (base_addr == 0) {
      fprintf(stderr, "Error: Cannot determine base address for %s\n", elf_path);
      return 0;
    }
    return base_addr + symbol_offset;
  } else {
    return symbol_offset;
  }
}
/**
 * @brief Wait for the tracee and update status/registers.
 * @param proc Process handle (updated in-place).
 * @return int SUCCESS or error code.
 */
int wait_status(Process *proc) {
  int status;

  pid_t result = waitpid(proc->pid, &status, 0); //| WNOHANG);

  if (result == -1) {
    return ERR_WAIT;
  }

  // Update process status based on wait result
  if (WIFSTOPPED(status)) {
    proc->status = STOPPED;
    if (ptrace(PTRACE_GETREGS, proc->pid, NULL, &proc->regs) == -1) {

      return ERR_PTRACE;
    }
    // Detect syscall stop (SIGTRAP | 0x80)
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
/**
 * @brief Launch a process under ptrace and wait initial stop.
 * @param path_to_software Executable path.
 * @param argv Arguments array (or NULL for default).
 * @param proc Output process handle.
 * @return int SUCCESS or error code.
 */
int launch(const char *path_to_software, char *const argv[], Process *proc) {
  if (!path_to_software || !proc)
    return ERR_FAIL;

  pid_t pid = fork();
  if (pid < 0)
    return ERR_FORK;

  // Child process: enable tracing and exec target
  if (pid == 0) {
    ptrace(PTRACE_TRACEME, 0, NULL, NULL);
    char *const default_argv[] = {(char *)path_to_software, NULL};
    char *const *exec_argv = argv ? argv : default_argv;
    execv(path_to_software, exec_argv);
    return ERR_FAIL;
  }

  // Parent: initialize Process structure and wait for initial stop
  else {
    proc->pid = pid;
    proc->kill_on_exit = true;
    proc->breakpoints = NULL;
    proc->next_breakpoint_id = 0;

    int res = wait_status(proc);
    if (res != SUCCESS) {
      return res;
    }

    return SUCCESS;
  }
}

/**
 * @brief Attach to an existing process and sync state.
 * @param pid Target process id.
 * @param proc Output process handle.
 * @return int SUCCESS or error code.
 */
int attach(const pid_t pid, Process *proc) {
  if (pid <= 0 || !proc)
    return ERR_FAIL;
  // Verify process exists
  if (kill(pid, 0) == -1)
    return ERR_FAIL;

  // Initialize Process structure
  proc->pid = pid;
  proc->kill_on_exit = false;
  proc->breakpoints = NULL;
  proc->next_breakpoint_id = 0;

  // Attach to running process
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

/**
 * @brief Resume the target (PTRACE_CONT).
 * @param proc Process handle (must be STOPPED or SYSCALLED).
 * @return int SUCCESS or error code.
 */
int resume(struct Process *proc) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS;
  }

  if (ptrace(PTRACE_CONT, proc->pid, 0, 0) == -1) {
    return ERR_PTRACE_C;
  }

  proc->status = RUNNING;
  return SUCCESS;
}
/**
 * @brief Send SIGTERM to the target process.
 * @param proc Process handle.
 * @return int SUCCESS or ERR_KILL.
 */
int exit_p(Process *proc) {
  if (kill(proc->pid, 15) == -1) {
    return ERR_KILL;
  }
  return SUCCESS;
}

/**
 * @brief Detach from the target and let it continue.
 * @param proc Process handle.
 * @return int SUCCESS or error code.
 */
int detach(Process *proc) {
  // Stop process if it's running before detaching
  if (proc->status == RUNNING) {
    if (kill(proc->pid, SIGSTOP) == -1)
      return ERR_KILL;

    int status;
    if (waitpid(proc->pid, &status, WUNTRACED) == -1)
      return ERR_WAIT;
    proc->status = STOPPED;
  }

  // Detach and let process continue
  if (ptrace(PTRACE_DETACH, proc->pid, 0, SIGCONT) == -1) {
    return ERR_PTRACE_D;
  }

  proc->status = RUNNING;
  return SUCCESS;
}

/**
 * @brief Read a register by name from cached registers.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param reg_name Register name (e.g., "rip").
 * @param reg_value Output value.
 * @return int SUCCESS or error code.
 */
int register_read(Process *proc, const char *reg_name,
                  unsigned long *reg_value) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS;
  }
  if (reg_name != NULL) {
    if (get_reg(&proc->regs, reg_from_name(reg_name), reg_value) != SUCCESS) {
      return ERR_UNKNOWN_REG;
    };
  }
  return SUCCESS;
}

/**
 * @brief Map a textual register name to reg_id_t.
 * @param name Register name string.
 * @return reg_id_t Register id or ERR_UNKNOWN_REG.
 */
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

/**
 * @brief Set a register in user_regs_struct by id (no ptrace).
 * @param regs Registers struct to modify.
 * @param id Register id.
 * @param value New value.
 * @return int SUCCESS or ERR_UNKNOWN_REG.
 */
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

/**
 * @brief Get a register value by id from user_regs_struct (no ptrace).
 * @param regs Registers struct to read.
 * @param id Register id.
 * @param value Output value.
 * @return int SUCCESS or ERR_UNKNOWN_REG.
 */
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

/**
 * @brief Write a register by name using GETREGS/SETREGS.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param reg_name Register name.
 * @param new_val New value.
 * @return int SUCCESS or error code.
 */
int register_write(Process *proc, const char *reg_name, unsigned long new_val) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS;
  }

  // Convert register name to ID
  reg_id_t id = reg_from_name(reg_name);
  if (id == ERR_UNKNOWN_REG) {
    return ERR_UNKNOWN_REG;
  }

  // Read current register state
  if (ptrace(PTRACE_GETREGS, proc->pid, NULL, &proc->regs) == -1) {
    return ERR_PTRACE;
  }

  // Modify register in local copy
  if (set_reg(&proc->regs, id, new_val) != SUCCESS) {
    return ERR_UNKNOWN_REG;
  }

  // Write modified registers back to process
  if (ptrace(PTRACE_SETREGS, proc->pid, NULL, &proc->regs) == -1) {
    return ERR_PTRACE;
  }

  return SUCCESS;
}

/**
 * @brief Read target memory via /proc/<pid>/mem.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param address Start address.
 * @param size Byte count.
 * @param buffer Output buffer.
 * @return int SUCCESS or error code.
 */
int memory_read(Process *proc, unsigned long address, size_t size,
                void *buffer) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS;
  }

  // Open /proc/<pid>/mem for reading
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

/**
 * @brief Write target memory via /proc/<pid>/mem.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param address Start address.
 * @param size Byte count.
 * @param buffer Input buffer.
 * @return int SUCCESS or error code.
 */
int memory_write(Process *proc, unsigned long address, size_t size,
                 void *buffer) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS;
  }

  // Open /proc/<pid>/mem for writing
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

/**
 * @brief Begin catching a specific syscall (TRACESYSGOOD).
 * @param proc Process handle.
 * @param syscall_ID Syscall number to catch.
 * @param persistent If true, continue catching; else one-shot.
 * @return int SUCCESS or error code.
 */
int syscall_catch_start(Process *proc, int syscall_ID, bool persistent) {
  // Allocate and configure syscall tracking structure
  Syscall_t *new_syscall = (Syscall_t *)malloc(sizeof(Syscall_t));
  if (!new_syscall) {
    return ERR_FAIL;
  }
  new_syscall->syscall_ID = syscall_ID;
  new_syscall->persistent = persistent;
  proc->syscall = new_syscall;

  // Enable syscall tracing with TRACESYSGOOD option
  if (ptrace(PTRACE_SETOPTIONS, proc->pid, 0, PTRACE_O_TRACESYSGOOD) == -1) {
    free(new_syscall);
    return ERR_PTRACE;
  }

  return SUCCESS;
}
/**
 * @brief Intercept syscalls and modify return value or out-params on match.
 * @param proc Process handle.
 * @param type Hook type (RET_VALUE or PARAM_OUT_X or NOTHING).
 * @param new_value Replacement value/byte.
 * @return int SUCCESS or error code.
 */
int syscall_hook(Process *proc, hookType type, unsigned long new_value) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS_HOOK;
  }
  if (!proc->syscall) {
    return ERR_FAIL;
  }

  if (ptrace(PTRACE_SETOPTIONS, proc->pid, 0, PTRACE_O_TRACESYSGOOD) == -1) {
    return ERR_PTRACE;
  }

  // Step through syscalls (entry and exit) until we find a match
  while (1) {
    // Step to syscall entry
    if (ptrace(PTRACE_SYSCALL, proc->pid, 0, 0) == -1) {
      return ERR_PTRACE;
    }
    if (wait_status(proc) != SUCCESS) {
      return ERR_WAIT;
    }

    unsigned long syscall_id = proc->regs.orig_rax;

    // Step to syscall exit
    if (ptrace(PTRACE_SYSCALL, proc->pid, 0, 0) == -1) {
      return ERR_PTRACE;
    }
    if (wait_status(proc) != SUCCESS) {
      return ERR_WAIT;
    }

    if (ptrace(PTRACE_GETREGS, proc->pid, NULL, &proc->regs) == -1) {
      return ERR_PTRACE;
    }

    // Check if this is the syscall we're looking for
    if (syscall_id == (unsigned long)proc->syscall->syscall_ID) {
      // Modify return value in RAX
      if (type == RET_VALUE) {
        proc->regs.rax = new_value;
        if (ptrace(PTRACE_SETREGS, proc->pid, NULL, &proc->regs) == -1) {
          return ERR_PTRACE;
        }
      } else if (type != NOTHING) {
        // Fill output parameter buffer based on type
        unsigned long addr = 0;
        size_t size = 0;
        switch (type) {
        case PARAM_OUT_1:
          addr = proc->regs.rdi;
          size = (size_t)proc->regs.rsi;
          break;
        case PARAM_OUT_2:
          addr = proc->regs.rsi;
          size = (size_t)proc->regs.rdx;
          break;
        case PARAM_OUT_3:
          addr = proc->regs.rdx;
          size = (size_t)proc->regs.r10;
          break;
        case PARAM_OUT_4:
          addr = proc->regs.r10;
          size = (size_t)proc->regs.r8;
          break;
        case PARAM_OUT_5:
          addr = proc->regs.r8;
          size = (size_t)proc->regs.r9;
          break;
        case PARAM_OUT_6:
          addr = proc->regs.r9;
          size = 0;
          break;
        default:
          return ERR_TYPE;
        }

        if (addr != 0 && size > 0) {
          if (size > (1 << 20)) {
            size = 1 << 12;
          }
          unsigned char *buf = malloc(size);
          if (!buf)
            return ERR_FAIL;
          memset(buf, (unsigned char)(new_value & 0xFF), size);
          if (memory_write(proc, addr, size, buf) != SUCCESS) {
            free(buf);
            return ERR_FAIL;
          }
          free(buf);
        }
      }

      if (!proc->syscall->persistent) {
        return SUCCESS;
      }
    }
  }

  return SUCCESS;
}

/**
 * @brief Stop catching syscalls (disable persistence).
 * @param proc Process handle.
 * @return int SUCCESS.
 */
int syscall_catch_stop(Process *proc) {
  if (proc->syscall) {
    proc->syscall->persistent = false;
  }
  return SUCCESS;
}

/**
 * @brief Resolve /proc/<pid>/exe to an absolute path.
 * @param pid Process id.
 * @param out Output buffer.
 * @param out_len Buffer length.
 * @return int SUCCESS or ERR_FAIL.
 */
static int read_exe_path(pid_t pid, char *out, size_t out_len) {
  // Read /proc/<pid>/exe symlink to get executable path
  char cmdline_path[256];
  snprintf(cmdline_path, sizeof(cmdline_path), "/proc/%d/exe", pid);
  ssize_t len = readlink(cmdline_path, out, out_len - 1);
  if (len <= 0) {
    return ERR_FAIL;
  }
  out[len] = '\0';
  return SUCCESS;
}

/**
 * @brief Find libc base address in target maps (start - offset).
 * @param pid Process id.
 * @return unsigned long Base address or 0.
 */
static unsigned long find_libc_base(pid_t pid) {
  char maps_path[256];
  char line[512];
  FILE *fp;
  unsigned long base_addr = 0;

  // Open /proc/<pid>/maps to scan memory mappings
  snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
  fp = fopen(maps_path, "r");
  if (!fp) {
    return 0;
  }

  // Scan for executable libc mapping
  while (fgets(line, sizeof(line), fp)) {
    unsigned long start, end, offset;
    char perms[5];
    char path[256] = {0};

    if (sscanf(line, "%lx-%lx %4s %lx %*s %*d %255s", &start, &end, perms,
               &offset, path) >= 3) {
      if (perms[0] == 'r' && perms[2] == 'x') {
        if (strstr(path, "libc.so") || strstr(path, "libc-")) {
          // Compute base as start - file offset
          base_addr = start - offset;
          break;
        }
      }
    }
  }

  fclose(fp);
  return base_addr;
}

/**
 * @brief Resolve a libc function runtime address.
 * @param pid Process id.
 * @param func_name Function name (e.g., "malloc").
 * @return unsigned long Address or 0.
 */
static unsigned long resolve_libc_function(pid_t pid, const char *func_name) {
  char maps_path[256];
  char line[512];
  FILE *fp;
  char libc_path[256] = {0};

  // Find actual libc path in /proc/<pid>/maps
  snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
  fp = fopen(maps_path, "r");
  if (!fp) {
    return 0;
  }

  while (fgets(line, sizeof(line), fp)) {
    char path[256] = {0};
    if (sscanf(line, "%*s %*s %*s %*s %*s %255s", path) == 1) {
      if (strstr(path, "libc.so") || strstr(path, "libc-")) {
        strncpy(libc_path, path, sizeof(libc_path) - 1);
        break;
      }
    }
  }
  fclose(fp);

  if (libc_path[0] == '\0') {
    return 0;
  }

  // Get libc base address (accounting for mapping offset)
  unsigned long libc_base = find_libc_base(pid);
  if (libc_base == 0) {
    return 0;
  }

  // Read ELF symbol offset
  unsigned long func_offset = get_symbol_offset(libc_path, func_name);
  if (func_offset == 0) {
    return 0;
  }

  // Return runtime address (base + offset)
  return libc_base + func_offset;
}

/**
 * @brief Call a function inside the target process.
 * @param proc Process handle.
 * @param func_addr Function address.
 * @param arg1 First argument (RDI).
 * @param arg2 Second argument (RSI).
 * @param arg3 Third argument (RDX).
 * @param ret_addr Return address to push on stack.
 * @param ret_val Output return value (RAX) or NULL.
 * @return int SUCCESS or error code.
 */
static int call_function(Process *proc, unsigned long func_addr,
                         unsigned long arg1, unsigned long arg2,
                         unsigned long arg3, unsigned long ret_addr,
                         unsigned long *ret_val) {
  // Save current register state
  struct user_regs_struct saved_regs;
  memcpy(&saved_regs, &proc->regs, sizeof(saved_regs));

  // Set up function call (x86-64 SysV ABI: RDI, RSI, RDX for first 3 args)
  proc->regs.rip = func_addr;
  proc->regs.rdi = arg1;
  proc->regs.rsi = arg2;
  proc->regs.rdx = arg3;
  proc->regs.rsp -= 8;

  // Push return address on target's stack
  if (memory_write(proc, proc->regs.rsp, sizeof(ret_addr), &ret_addr) !=
      SUCCESS) {
    return ERR_WRITE;
  }

  if (ptrace(PTRACE_SETREGS, proc->pid, NULL, &proc->regs) == -1) {
    return ERR_PTRACE;
  }

  // Execute function until it returns
  if (ptrace(PTRACE_CONT, proc->pid, 0, 0) == -1) {
    return ERR_PTRACE;
  }

  int status;
  if (waitpid(proc->pid, &status, 0) == -1) {
    return ERR_WAIT;
  }

  // Capture return value from RAX
  if (ptrace(PTRACE_GETREGS, proc->pid, NULL, &proc->regs) == -1) {
    return ERR_PTRACE;
  }

  if (ret_val) *ret_val = proc->regs.rax;

  // Restore original register state
  memcpy(&proc->regs, &saved_regs, sizeof(saved_regs));
  if (ptrace(PTRACE_SETREGS, proc->pid, NULL, &proc->regs) == -1) {
    return ERR_PTRACE;
  }

  return SUCCESS;
}

/**
 * @brief Parse an ASCII hex string into raw bytes (no separators).
 * @param hex Input hex string.
 * @param buf Output buffer.
 * @param out_len Output length written.
 * @param max_len Buffer capacity.
 * @return int SUCCESS or ERR_HOOK_PARSE.
 */
static int parse_hex_bytes(const char *hex, unsigned char *buf, size_t *out_len,
                           size_t max_len) {
  // Validate hex string length (must be even)
  size_t hex_len = strlen(hex);
  if (hex_len == 0 || hex_len % 2 != 0) {
    return ERR_HOOK_PARSE;
  }
  size_t bytes = hex_len / 2;
  if (bytes > max_len) {
    return ERR_HOOK_PARSE;
  }
  // Convert pairs of hex digits to bytes
  for (size_t i = 0; i < bytes; i++) {
    if (sscanf(hex + 2 * i, "%2hhx", &buf[i]) != 1) {
      return ERR_HOOK_PARSE;
    }
  }
  *out_len = bytes;
  return SUCCESS;
}

/**
 * @brief Install a 5-byte JMP trampoline to a payload allocated in target.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param target_func Symbol name in main binary to hook.
 * @param hex_bytes Payload bytes as hex string.
 * @return int SUCCESS or error code.
 */
int hook_add(Process *proc, const char *target_func, const char *hex_bytes) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS;
  }
  if (proc->hook && proc->hook->active) {
    return ERR_HOOK_ACTIVE;
  }

  // Resolve target function address in binary
  char binary_path[256] = "";
  if (read_exe_path(proc->pid, binary_path, sizeof(binary_path)) != SUCCESS) {
    return ERR_FAIL;
  }

  unsigned long target_addr = get_address(proc->pid, binary_path, target_func);
  if (target_addr == 0) {
    return ERR_FAIL;
  }

  // Parse payload bytes to inject
  unsigned char payload[512];
  size_t payload_len = 0;
  if (parse_hex_bytes(hex_bytes, payload, &payload_len, sizeof(payload)) !=
      SUCCESS) {
    return ERR_HOOK_PARSE;
  }

  // Set temporary breakpoint and run until hit (ensures libc is loaded)
  int bp_id = breakpoint_add(proc, target_addr);
  if (bp_id < 0) {
    return ERR_FAIL;
  }

  while (1) {
    if (resume(proc) != SUCCESS) return ERR_FAIL;
    if (wait_status(proc) != SUCCESS) return ERR_WAIT;
    if (proc->status == TERMINATED) return ERR_FAIL;
    if (proc->status == STOPPED) {
      if (proc->regs.rip - 1 == target_addr) break;
    }
  }

  // Resolve libc malloc and mprotect addresses
  unsigned long malloc_addr = resolve_libc_function(proc->pid, "malloc");
  if (malloc_addr == 0) {
    breakpoint_remove(proc, bp_id);
    return ERR_FAIL;
  }

  unsigned long mprotect_addr = resolve_libc_function(proc->pid, "mprotect");
  if (mprotect_addr == 0) {
    breakpoint_remove(proc, bp_id);
    return ERR_FAIL;
  }

  // Allocate memory in target process via malloc
  unsigned long hook_mem = 0;
  if (call_function(proc, malloc_addr, payload_len, 0, 0, target_addr, &hook_mem) != SUCCESS) {
    breakpoint_remove(proc, bp_id);
    return ERR_FAIL;
  }
  if (hook_mem == 0) {
    breakpoint_remove(proc, bp_id);
    return ERR_FAIL;
  }

  // Make region executable via mprotect (PROT_READ | PROT_WRITE | PROT_EXEC = 7)
  unsigned long page_size = 4096;
  unsigned long aligned_addr = (hook_mem / page_size) * page_size;
  unsigned long aligned_size = ((hook_mem + payload_len - aligned_addr + page_size - 1) / page_size) * page_size;
  if (call_function(proc, mprotect_addr, aligned_addr, aligned_size, 7, target_addr, NULL) != SUCCESS) {
    breakpoint_remove(proc, bp_id);
    return ERR_FAIL;
  }

  // Write payload to allocated RWX memory
  if (memory_write(proc, hook_mem, payload_len, payload) != SUCCESS) {
    breakpoint_remove(proc, bp_id);
    return ERR_WRITE;
  }

  // Prepare hook metadata structure
  Hook *h = (Hook *)calloc(1, sizeof(Hook));
  if (!h) {
    breakpoint_remove(proc, bp_id);
    return ERR_FAIL;
  }

  // Save original 5 bytes for later restoration
  if (memory_read(proc, target_addr, 5, h->original) != SUCCESS) {
    free(h);
    breakpoint_remove(proc, bp_id);
    return ERR_READ;
  }

  // Remove breakpoint, then install JMP trampoline
  if (breakpoint_remove(proc, bp_id) != SUCCESS) {
    free(h);
    return ERR_FAIL;
  }

  // Build 5-byte near JMP (E9 + 32-bit relative offset)
  unsigned char trampoline[5];
  trampoline[0] = 0xE9;
  int32_t offset = (int32_t)(hook_mem - (target_addr + 5));
  memcpy(&trampoline[1], &offset, 4);
  if (memory_write(proc, target_addr, 5, trampoline) != SUCCESS) {
    free(h);
    return ERR_WRITE;
  }

  // Rewind RIP to execute trampoline on next continue
  if (ptrace(PTRACE_GETREGS, proc->pid, NULL, &proc->regs) == -1) {
    free(h);
    return ERR_PTRACE;
  }
  proc->regs.rip = target_addr;
  if (ptrace(PTRACE_SETREGS, proc->pid, NULL, &proc->regs) == -1) {
    free(h);
    return ERR_PTRACE;
  }

  h->target_addr = target_addr;
  h->hook_addr = hook_mem;
  h->code_size = payload_len;
  h->active = true;
  proc->hook = h;
  proc->status = STOPPED;
  return SUCCESS;
}

/**
 * @brief Remove an active hook and restore original bytes.
 * @param proc Process handle.
 * @return int SUCCESS or error code.
 */
int hook_remove(Process *proc) {
  if (!proc->hook || !proc->hook->active) {
    return ERR_FAIL;
  }

  // Check if process is still running
  if (proc->status == RUNNING) {
    int status;
    pid_t result = waitpid(proc->pid, &status, WNOHANG);
    if (result > 0) {
      if (WIFEXITED(status) || WIFSIGNALED(status)) {
        proc->status = TERMINATED;
      }
    }
  }

  // If terminated or not stoppable, just cleanup
  if (proc->status == TERMINATED) {
    free(proc->hook);
    proc->hook = NULL;
    return SUCCESS;
  }

  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    free(proc->hook);
    proc->hook = NULL;
    return SUCCESS;
  }

  // Free allocated hook memory in target process
  unsigned long free_addr = resolve_libc_function(proc->pid, "free");
  if (free_addr != 0 && proc->hook->hook_addr != 0) {
    call_function(proc, free_addr, proc->hook->hook_addr, 0, 0, proc->hook->target_addr, NULL);
  }

  // Restore original 5 bytes at target address
  int write_result = memory_write(proc, proc->hook->target_addr, 5, proc->hook->original);
  
  free(proc->hook);
  proc->hook = NULL;
  
  if (write_result != SUCCESS) {
    return ERR_WRITE;
  }
  
  return SUCCESS;
}

/**
 * @brief Add a breakpoint by writing INT3 and saving original byte.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param address Breakpoint address.
 * @return int Breakpoint id or negative error code.
 */
int breakpoint_add(Process *proc, unsigned long address) {
  if (proc->status != STOPPED && proc->status != SYSCALLED) {
    return ERR_STATUS;
  }

  Breakpoint *new_bp = (Breakpoint *)malloc(sizeof(Breakpoint));
  if (!new_bp) {
    return ERR_FAIL;
  }

  // Save original byte at breakpoint address
  unsigned char original_byte;
  if (memory_read(proc, address, sizeof(unsigned char), &original_byte) !=
      SUCCESS) {
    free(new_bp);
    return ERR_READ;
  }

  // Initialize breakpoint structure and link to list
  new_bp->context = (unsigned long)original_byte;
  new_bp->address = address;
  new_bp->id = proc->next_breakpoint_id++;
  new_bp->next = proc->breakpoints;

  // Write INT3 instruction (0xCC)
  unsigned char int3_byte = 0xCC;
  if (memory_write(proc, address, sizeof(unsigned char), &int3_byte) !=
      SUCCESS) {
    free(new_bp);
    return ERR_WRITE;
  }

  proc->breakpoints = new_bp;
  return new_bp->id;
}
/**
 * @brief Remove a breakpoint by id and restore original byte.
 * @param proc Process handle.
 * @param breakpoint_id Breakpoint id.
 * @return int SUCCESS or error code.
 */
int breakpoint_remove(Process *proc, int breakpoint_id) {
  if (!proc->breakpoints) {
    return ERR_FAIL;
  }

  Breakpoint *current = proc->breakpoints;
  Breakpoint *prev = NULL;

  // Find breakpoint by ID in linked list
  while (current) {
    if (current->id == breakpoint_id) {
      // Restore original byte
      unsigned char original_byte = (unsigned char)(current->context & 0xFF);
      if (memory_write(proc, current->address, sizeof(unsigned char), &original_byte) != SUCCESS) {
        return ERR_WRITE;
      }

      // Unlink from list and free
      if (prev) {
        prev->next = current->next;
      } else {
        proc->breakpoints = current->next;
      }

      free(current);
      return SUCCESS;
    }
    prev = current;
    current = current->next;
  }

  return ERR_FAIL;
}
/**
 * @brief Check if a breakpoint exists at the given address.
 * @param process Process handle.
 * @param range Address to check.
 * @return int 1 if present, else 0.
 */
int breakpoint_contains_range(Process *process, unsigned long range) {
  Breakpoint *current = process->breakpoints;
  while (current) {
    if (current->address == range) {
      return 1;
    }
    current = current->next;
  }
  return 0;
}
/**
 * @brief Disassemble and print instructions using Capstone.
 * @param proc Process handle.
 * @param address Start address.
 * @param size Byte size to decode.
 * @return int SUCCESS or error code.
 */
int disassemble(Process *proc, unsigned long address, size_t size) {
  if (!proc || size == 0) {
    return ERR_FAIL;
  }

  // Allocate buffer and read target memory
  unsigned char *buffer = (unsigned char *)malloc(size);
  if (!buffer) {
    return ERR_FAIL;
  }

  if (memory_read(proc, address, size, buffer) != SUCCESS) {
    free(buffer);
    return ERR_READ;
  }

  // Initialize Capstone disassembler for x86-64
  csh handle;
  cs_insn *insn;
  size_t count;

  if (cs_open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
    free(buffer);
    return ERR_CAPSTONE_INIT;
  }

  // Disassemble and print instructions
  count = cs_disasm(handle, buffer, size, address, 0, &insn);
  if (count > 0) {
    printf("Disassembly at address 0x%lx:\n", address);
    for (size_t i = 0; i < count; i++) {
      printf("0x%lx:\t%s\t\t%s\n", insn[i].address, insn[i].mnemonic, insn[i].op_str);
    }
    
    cs_free(insn, count);
  } else {
    printf("Failed to disassemble at address 0x%lx\n", address);
    cs_close(&handle);
    free(buffer);
    return ERR_CAPSTONE;
  }

  cs_close(&handle);
  free(buffer);
  return SUCCESS;
}
