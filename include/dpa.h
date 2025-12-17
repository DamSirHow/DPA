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

#define SUCCESS 0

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
typedef enum { STOPPED, RUNNING, TERMINATED, SYSCALLED } status_t;

typedef struct Syscall {
  int syscall_ID;
  bool persistent;
} Syscall_t;
typedef struct Process {
  pid_t pid;
  status_t status;
  bool kill_on_exit;
  struct user_regs_struct regs;
  Syscall_t *syscall;
} Process;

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

int launch(const char *path_to_software, char *const argv[], Process *proc);
int attach(const pid_t pid, Process *proc);
// int launch_attach(const char *path_to_software, Process *proc);
int resume(Process *proc);
int detach(Process *proc);
int wait_status(Process *proc);
int exit_p(Process *proc);
reg_id_t reg_from_name(const char *name);
int set_reg(struct user_regs_struct *regs, reg_id_t id, unsigned long value);

int get_reg(struct user_regs_struct *regs, reg_id_t id, unsigned long *value);
int register_read(Process *proc, const char *reg_name,
                  unsigned long *reg_value);
int register_write(Process *proc, const char *reg_name, unsigned long new_val);

int memory_write(Process *proc, unsigned long address, size_t size,
                 void *buffer);
int memory_read(Process *proc, unsigned long address, size_t size,
                void *buffer);
void print_registers(Process *proc);

char get_process_state(pid_t pid);

int syscall_catch_start(Process *proc, int syscall_ID, bool persistent);
int syscall_hook(Process *proc, hookType type, unsigned long new_value);
int syscall_catch_stop(Process *proc);
#ifdef __cplusplus
}
#endif