#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>

#define DEFAULT_MAX_ITERATIONS 80000

int main(int argc, char *argv[]) {
  int i = 0;

  int max_iterations = DEFAULT_MAX_ITERATIONS;
  if (argc > 1) {
    max_iterations = atoi(argv[1]);
  }
  while (i < max_iterations) {

    printf("Hello World %d\n", i);
    i += 1;
    // sleep(1);
  }
  return 0;
}
