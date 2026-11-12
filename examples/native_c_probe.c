/* Small C specimen: intentionally built without DWARF. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

struct Endpoint {
    char url[96];
    int listener;
};

static struct Endpoint *volatile live_endpoint;

__attribute__((noinline)) int write_marker(const char *marker) {
    FILE *out = fopen("/tmp/native_c_probe.log", "a");
    if (out == NULL) return -1;
    int count = fprintf(out, "%s\n", marker);
    fclose(out);
    return count;
}

int main(void) {
    struct Endpoint *endpoint = calloc(1, sizeof(*endpoint));
    if (endpoint == NULL) return 1;
    strcpy(endpoint->url, "https://c-native.example.test/upload");
    live_endpoint = endpoint;
    write_marker("native-c-probe-ready");
    endpoint->listener = socket(AF_INET, SOCK_STREAM, 0);
    puts("native-c-probe-ready");
    for (;;) sleep(60);
}
