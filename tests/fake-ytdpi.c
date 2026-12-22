/* Заглушка вместо бинарника ytdpi для тестов установщика и init-скрипта: игнорирует аргументы и ждёт SIGTERM. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static void on_term(int s) { (void)s; _exit(0); }
int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "--help")) { puts("fake ytdpi"); return 0; }
  signal(SIGTERM, on_term);
#ifdef BROKEN
  return 1; /* «битая» новая версия: сразу падает */
#endif
  for (int i = 1; i + 1 < argc; i++) {
    if (strcmp(argv[i], "--listen")) continue;
    const char *c = strrchr(argv[i + 1], ':');
    int fd = socket(AF_INET, SOCK_STREAM, 0), on = 1;
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)atoi(c ? c + 1 : "0"));
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) || listen(fd, 4)) return 1;
  }
  for (;;) pause();
}
