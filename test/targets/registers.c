#include <signal.h>
#include <stdio.h>

int main() {
  unsigned long new_rax_value = 0xdeadbeefcafedeaf;
  unsigned long r13_val = 0;
  asm volatile("movq %0, %%r13" ::"r"(new_rax_value) : "%r13");
  raise(SIGTRAP);
  asm volatile("mov %%r13, %0" : "=r"(r13_val));
  printf("RBX = 0x%llx\n", r13_val);
  return 0;
}
