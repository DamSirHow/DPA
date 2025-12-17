#include <fcntl.h>
#include <unistd.h>
#include <sys/random.h>
#include <stdio.h>

void write_hex(int fd, const char *data, size_t size) {
  for (size_t i = 0; i < size; i++) {
    char hex[3];
    sprintf(hex, "%02x", (unsigned char)data[i]);
    write(fd, hex, 2);
  }
  write(fd, "\n", 1);
}
int main() {
  int uid = getuid();
  int file = open("./syscall_file.txt", O_CREAT | O_WRONLY, 0644);
  if (file < 0) {
    return 1;
  }
  if (uid == 0) {
    write(file, "wow!you're root!\n", 17);
  }
  char key[16];
  getrandom(key, sizeof(key), 0);
  write_hex(file, key, sizeof(key));
  close(file);

  return 0;
}
