// Controlled, non-malicious memory specimen for the native analyzer.
// Compile without DWARF to test what Core + manifest alone can establish.
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
#include <chrono>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>

class Endpoint {
public:
    explicit Endpoint(std::string url) : url_(std::move(url)) {}
    virtual ~Endpoint() = default;
    virtual const std::string& url() const { return url_; }
private:
    std::string url_;
};

static Endpoint* volatile live_endpoint = nullptr;

extern "C" int write_marker(const char* marker) {
    FILE* output = std::fopen("/tmp/native_probe.log", "a");
    if (!output) return -1;
    const int count = std::fprintf(output, "%s\n", marker);
    std::fclose(output);
    return count;
}

int main() {
    auto endpoint = std::make_unique<Endpoint>("https://native.example.test/upload");
    live_endpoint = endpoint.get();
    write_marker("native-cpp-probe-ready");
    int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener >= 0) {
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(0);
        if (::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0)
            ::listen(listener, 1);
    }
    std::puts("native-cpp-probe-ready");
    for (;;) std::this_thread::sleep_for(std::chrono::seconds(60));
}
