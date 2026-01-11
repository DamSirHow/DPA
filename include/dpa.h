/**
 * @file dpa.h
 * @brief Public API for attaching to a process, inspecting/modifying state,
 *        intercepting syscalls, installing hooks, and disassembling.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>
#include <elf.h>
#include <link.h>
#include <sys/stat.h>
#include <capstone/capstone.h>

#define ERR_FAIL -1
#define ERR_STATUS -2
#define ERR_PTRACE -3
#define ERR_FORK -4
#define ERR_PTRACE_D -5
#define ERR_PTRACE_C -6
#define ERR_PTRACE_A -7
#define ERR_WAIT -8
#define ERR_KILL -9
#define ERR_REGNAME -10
#define ERR_UNKNOWN_REG -11
#define ERR_CHILD -12
#define ERR_OPEN -13
#define ERR_LSEEK -14
#define ERR_READ -15
#define ERR_WRITE -16
#define ERR_NOT_IMPLEMENTED -17
#define ERR_UNDEFINED -18
#define ERR_TYPE -19
#define ERR_STATUS_HOOK -20
#define ERR_CAPSTONE -21
#define ERR_CAPSTONE_INIT -22
#define ERR_HOOK_ACTIVE -23
#define ERR_HOOK_PARSE -24

#define SUCCESS 0

/**
 * @brief CPU register identifiers (x86-64 SysV ABI).
 */
typedef enum {
  DPA_REG_R15,
  DPA_REG_R14,
  DPA_REG_R13,
  DPA_REG_R12,
  DPA_REG_RBP,
  DPA_REG_RBX,
  DPA_REG_R11,
  DPA_REG_R10,
  DPA_REG_R9,
  DPA_REG_R8,
  DPA_REG_RAX,
  DPA_REG_RCX,
  DPA_REG_RDX,
  DPA_REG_RSI,
  DPA_REG_RDI,
  DPA_REG_ORIG_RAX,
  DPA_REG_RIP,
  DPA_REG_CS,
  DPA_REG_EFLAGS,
  DPA_REG_RSP,
  DPA_REG_SS,
  DPA_REG_FS_BASE,
  DPA_REG_GS_BASE,
  DPA_REG_DS,
  DPA_REG_ES,
  DPA_REG_FS,
  DPA_REG_GS
} reg_id_t;
/**
 * @brief Process state tracked by the library.
 */
typedef enum { STOPPED, RUNNING, TERMINATED, SYSCALLED } status_t;

/**
 * @brief Syscall capture configuration.
 */
typedef struct Syscall {
  int syscall_ID;
  bool persistent;
} Syscall_t;
/**
 * @brief Software breakpoint metadata.
 */
typedef struct Breakpoint {
  int id;
  unsigned long address;
  unsigned long context;
  struct Breakpoint *next;
} Breakpoint;
/**
 * @brief Hook installation metadata.
 */
typedef struct Hook {
  unsigned long target_addr;
  unsigned long hook_addr;
  size_t code_size;
  unsigned char original[16];
  bool active;
} Hook;
/**
 * @brief Process handle used by the API.
 */
typedef struct Process {
  pid_t pid;
  status_t status;
  bool kill_on_exit;
  struct user_regs_struct regs;
  Syscall_t *syscall;
  Breakpoint *breakpoints;
  int next_breakpoint_id;
  Hook *hook;
} Process;

/**
 * @brief Hook behavior selection for syscall interception.
 */
typedef enum {
  RET_VALUE,
  PARAM_OUT_1,
  PARAM_OUT_2,
  PARAM_OUT_3,
  PARAM_OUT_4,
  PARAM_OUT_5,
  PARAM_OUT_6,
  NOTHING
} hookType;

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Launch a process under ptrace and wait for the initial stop.
 * @param path_to_software Executable path.
 * @param argv Arguments array (or NULL for default).
 * @param proc Output process handle.
 * @return int SUCCESS or error code.
 */
int launch(const char *path_to_software, char *const argv[], Process *proc);
/**
 * @brief Attach to an existing process and synchronize state.
 * @param pid Target PID.
 * @param proc Output process handle.
 * @return int SUCCESS or error code.
 */
int attach(const pid_t pid, Process *proc);
// int launch_attach(const char *path_to_software, Process *proc);
/**
 * @brief Resume the target (PTRACE_CONT).
 * @param proc Process handle (must be STOPPED or SYSCALLED).
 * @return int SUCCESS or error code.
 */
int resume(Process *proc);
/**
 * @brief Detach from the target and let it continue.
 * @param proc Process handle.
 * @return int SUCCESS or error code.
 */
int detach(Process *proc);
/**
 * @brief Wait for the tracee and update status/registers.
 * @param proc Process handle (updated in-place).
 * @return int SUCCESS or error code.
 */
int wait_status(Process *proc);
/**
 * @brief Send SIGTERM to the target process.
 * @param proc Process handle.
 * @return int SUCCESS or ERR_KILL.
 */
int exit_p(Process *proc);
/**
 * @brief Map a textual register name to reg_id_t.
 * @param name Register name string.
 * @return reg_id_t Register id or ERR_UNKNOWN_REG.
 */
reg_id_t reg_from_name(const char *name);
/**
 * @brief Set a register in user_regs_struct by id (no ptrace).
 * @param regs Registers struct to modify.
 * @param id Register id.
 * @param value New value.
 * @return int SUCCESS or ERR_UNKNOWN_REG.
 */
int set_reg(struct user_regs_struct *regs, reg_id_t id, unsigned long value);
/**
 * @brief Get a register value by id from user_regs_struct (no ptrace).
 * @param regs Registers struct to read.
 * @param id Register id.
 * @param value Output value.
 * @return int SUCCESS or ERR_UNKNOWN_REG.
 */
int get_reg(struct user_regs_struct *regs, reg_id_t id, unsigned long *value);
/**
 * @brief Read a register by name from cached registers.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param reg_name Register name (e.g., "rip").
 * @param reg_value Output value.
 * @return int SUCCESS or error code.
 */
int register_read(Process *proc, const char *reg_name,
                  unsigned long *reg_value);
/**
 * @brief Write a register by name using GETREGS/SETREGS.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param reg_name Register name.
 * @param new_val New value.
 * @return int SUCCESS or error code.
 */
int register_write(Process *proc, const char *reg_name, unsigned long new_val);

/**
 * @brief Write target memory via /proc/<pid>/mem.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param address Start address.
 * @param size Byte count.
 * @param buffer Input buffer.
 * @return int SUCCESS or error code.
 */
int memory_write(Process *proc, unsigned long address, size_t size,
                 void *buffer);
/**
 * @brief Read target memory via /proc/<pid>/mem.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param address Start address.
 * @param size Byte count.
 * @param buffer Output buffer.
 * @return int SUCCESS or error code.
 */
int memory_read(Process *proc, unsigned long address, size_t size,
                void *buffer);
/**
 * @brief Print the cached registers (debug).
 * @param proc Process handle.
 */
void print_registers(Process *proc);
/**
 * @brief Return the single-letter state of a process from /proc/<pid>/status.
 * @param pid Target process id.
 * @return char State letter (e.g., 'R','S','T','Z') or '?' on error.
 */
char get_process_state(pid_t pid);

/**
 * @brief Begin catching a specific syscall (TRACESYSGOOD).
 * @param proc Process handle.
 * @param syscall_ID Syscall number to catch.
 * @param persistent If true, continue catching; else one-shot.
 * @return int SUCCESS or error code.
 */
int syscall_catch_start(Process *proc, int syscall_ID, bool persistent);
/**
 * @brief Intercept syscalls and modify return value or out-params on match.
 * @param proc Process handle.
 * @param type Hook type (RET_VALUE or PARAM_OUT_X or NOTHING).
 * @param new_value Replacement value/byte.
 * @return int SUCCESS or error code.
 */
int syscall_hook(Process *proc, hookType type, unsigned long new_value);
/**
 * @brief Stop catching syscalls (disable persistence).
 * @param proc Process handle.
 * @return int SUCCESS.
 */
int syscall_catch_stop(Process *proc);

/**
 * @brief Install a 5-byte JMP trampoline to a payload allocated in target.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param target_func Symbol name in main binary to hook.
 * @param hex_bytes Payload bytes as hex string.
 * @return int SUCCESS or error code.
 */
int hook_add(Process *proc, const char *target_func, const char *hex_bytes);
/**
 * @brief Remove an active hook and restore original bytes.
 * @param proc Process handle.
 * @return int SUCCESS or error code.
 */
int hook_remove(Process *proc);

/**
 * @brief Add a breakpoint by writing INT3 and saving original byte.
 * @param proc Process handle (STOPPED or SYSCALLED).
 * @param address Breakpoint address.
 * @return int Breakpoint id or negative error code.
 */
int breakpoint_add(Process *proc, unsigned long address);
/**
 * @brief Remove a breakpoint by id and restore original byte.
 * @param proc Process handle.
 * @param breakpoint_id Breakpoint id.
 * @return int SUCCESS or error code.
 */
int breakpoint_remove(Process *proc, int breakpoint_id);
/**
 * @brief Check if a breakpoint exists at the given address.
 * @param process Process handle.
 * @param range Address to check.
 * @return int 1 if present, else 0.
 */
int breakpoint_contains_range(Process *process, unsigned long range);

/**
 * @brief Compute runtime address of a symbol.
 * @param pid Target process id.
 * @param elf_path Binary path.
 * @param function_name Symbol name.
 * @return unsigned long Runtime address or 0 on error.
 */
unsigned long get_address(pid_t pid, const char *elf_path, const char *function_name);
/**
 * @brief Disassemble and print instructions using Capstone.
 * @param proc Process handle.
 * @param address Start address.
 * @param size Byte size to decode.
 * @return int SUCCESS or error code.
 */
int disassemble(Process *proc, unsigned long address, size_t size);

#ifdef __cplusplus
}
#endif