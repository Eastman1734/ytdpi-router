/* Заглушка вместо бинарника ytdpi для тестов установщика и init-скрипта: игнорирует аргументы и ждёт SIGTERM. */
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static void on_term(int s) { (void)s; _exit(0); }
int main(int argc, char **argv) {
  if (argc > 1 && !strcmp(argv[1], "--help")) { puts("fake ytdpi"); return 0; }
  signal(SIGTERM, on_term);
  for (;;) pause();
}
