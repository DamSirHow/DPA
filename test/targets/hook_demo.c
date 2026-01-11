#include <stdio.h>

int foo(void) {
  return 42;
}

int main(void) {
  int v = foo();
  printf("foo() = %d\n", v);
  return v;
}
