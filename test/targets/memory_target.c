#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>

char hello[] = "hello";

int main() {
  int another_file = open("./another_file.txt", O_CREAT | O_WRONLY, 0644);
  if (another_file < 0) {
    close(another_file);
    return 1;
  }
  int file1 = open("./file.txt", O_CREAT | O_WRONLY, 0644);
  if (file1 < 0){
    close(file1);
    return 1;
  } 

  char buf[32];
  snprintf(buf, sizeof(buf), "%p\n", (void *)hello);  // Décommenté : Écrire l'adresse de hello
  if (write(another_file, buf, strlen(buf)) < 0) {
    return 1;
  }

  if (write(file1, hello, sizeof(hello)) < 0) {
    return 1;
  }
  raise(SIGTRAP);
  if (write(file1, hello, sizeof(hello)) < 0) {
    return 1;
  }
  close(file1);
  close(another_file);

  return 0;
}