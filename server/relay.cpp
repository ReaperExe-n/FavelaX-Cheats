#include "App.h"
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <cstdio>
#include <cstdint>

constexpr uint16_t PORT = 8443;
constexpr size_t MAX_MSG_SIZE = 4096;

struct Client {
    uWS::WebSocket<false, true, std::string>* ws;
    bool is_pc;
};

static std::unordered_map<std::string, Client> g_clients;
static std::mutex g_mutex;

static void log_msg(const std::string& m) {
    std::printf("[relay] %s\n", m.c_str());
    std::fflush(stdout);
}

int main() {
    log_msg("starting relay");
    log_msg("listening on port " + std::to_string(PORT));

    uWS::App()
        .ws<std::string>("/*", {
            .maxPayloadLength = MAX_MSG_SIZE,
            .idleTimeout      = 120,
            .compression      = uWS::DISABLED,

            .upgrade = [](auto* res, auto* req, auto* context) {
                std::string url(req->getQuery());
                std::printf("[relay] upgrade url='%s'\n", url.c_str());
                std::fflush(stdout);
                res->template upgrade<std::string>(
                    std::move(url),
                    req->getHeader("sec-websocket-key"),
                    req->getHeader("sec-websocket-protocol"),
                    req->getHeader("sec-websocket-extensions"),
                    context
                );
            },

            .open = [](auto* ws) {
                std::string q = *ws->getUserData();
                std::printf("[relay] open query='%s'\n", q.c_str());
                std::fflush(stdout);

                auto find_param = [&](const std::string& key) -> std::string {
                    std::string pat = key + "=";
                    size_t p = q.find(pat);
                    if (p == std::string::npos) return "";
                    size_t start = p + pat.size();
                    size_t end = q.find("&", start);
                    if (end == std::string::npos) end = q.size();
                    return q.substr(start, end - start);
                };

                std::string role = find_param("role");
                std::string cid  = find_param("id");

                if (cid.empty() || (role != "pc" && role != "phone")) {
                    std::printf("[relay] rejecting: id='%s' role='%s'\n",
                                cid.c_str(), role.c_str());
                    std::fflush(stdout);
                    ws->close();
                    return;
                }

                {
                    std::lock_guard<std::mutex> lk(g_mutex);
                    g_clients[cid] = Client{ ws, role == "pc" };
                }

                std::printf("[relay] client connected: %s %s (total %zu)\n",
                            role.c_str(), cid.c_str(), g_clients.size());
                std::fflush(stdout);
            },

            .message = [](auto* ws, std::string_view message, uWS::OpCode opcode) {
                if (opcode != uWS::BINARY) return;
                if (message.size() < 11) return;

                std::string target_id(message.data() + 1, 8);
                std::string_view inner = message.substr(9);

                uWS::WebSocket<false, true, std::string>* target = nullptr;
                {
                    std::lock_guard<std::mutex> lk(g_mutex);
                    auto it = g_clients.find(target_id);
                    if (it != g_clients.end()) target = it->second.ws;
                }

                if (!target) {
                    std::printf("[relay] target not connected: '%s'\n", target_id.c_str());
                    std::fflush(stdout);
                    return;
                }

                target->send(inner, uWS::OpCode::BINARY);

                static std::atomic<uint64_t> counter{0};
                uint64_t n = ++counter;
                if (n % 20 == 1) {
                    std::printf("[relay] forwarded %zu bytes to %s\n",
                                inner.size(), target_id.c_str());
                    std::fflush(stdout);
                }
            },

            .close = [](auto* ws, int, std::string_view) {
                std::string q = *ws->getUserData();
                std::string pat = "id=";
                size_t p = q.find(pat);
                if (p == std::string::npos) return;
                size_t start = p + pat.size();
                size_t end = q.find("&", start);
                if (end == std::string::npos) end = q.size();
                std::string cid = q.substr(start, end - start);

                {
                    std::lock_guard<std::mutex> lk(g_mutex);
                    g_clients.erase(cid);
                }
                std::printf("[relay] client disconnected: %s\n", cid.c_str());
                std::fflush(stdout);
            }
        })
        .listen(PORT, [](auto* token) {
            if (token) log_msg("listen succeeded on port " + std::to_string(PORT));
            else       log_msg("listen FAILED on port " + std::to_string(PORT));
        })
        .run();

    log_msg("relay shutting down");
    return 0;
}
