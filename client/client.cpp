// client/client.cpp — Reaper PC client
// Self-contained WebSocket client. No external libraries except sockets.

#include <atomic>
#include <mutex>
#include <string>
#include <vector>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <thread>
#include <chrono>

#include "cheat/behavior.h"
#include "cheat/aim.h"
#include "cheat/esp.h"
#include "cheat/speed.h"
#include "anti/anti_forensics.h"
#include "persist/scrubber.h"
#include "persist/defender.h"

// ─────────────────────────────────────────────────────────────
// PLATFORM SOCKET SHIM
// ─────────────────────────────────────────────────────────────
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
    using socket_t = SOCKET;
    #define CLOSE_SOCKET closesocket
    #define SOCK_ERR INVALID_SOCKET
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <netinet/tcp.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <unistd.h>
    #include <fcntl.h>
    using socket_t = int;
    #define CLOSE_SOCKET close
    #define SOCK_ERR (-1)
#endif

// ─────────────────────────────────────────────────────────────
// CONFIG
// ─────────────────────────────────────────────────────────────
static const std::string RELAY_HOST = "192.168.18.118";
static const int         RELAY_PORT = 8443;
static const std::string PC_ID      = "pc-00001";
static const uint8_t     SHARED_KEY[32] = { 0 };

enum : uint8_t {
    OP_ESP_ON=0x01, OP_ESP_OFF=0x02, OP_ESP_BOX=0x03, OP_ESP_SKELETON=0x04,
    OP_ESP_NAME=0x05, OP_ESP_HP=0x06, OP_ESP_LINE=0x07, OP_ESP_ALL_OFF=0x08,
    OP_AIM_ON=0x10, OP_AIM_OFF=0x11, OP_AIM_TARGET=0x12,
    OP_SPEED_SET=0x20, OP_SPEED_RESET=0x21,
    OP_SESSION_START=0x30, OP_SESSION_STOP=0x31,
    OP_MODE_SET=0x40,
    OP_CFG_AIM_LEVEL    =0x50, OP_CFG_AIM_HEADSHOT=0x51, OP_CFG_AIM_REACTION=0x52,
    OP_CFG_AIM_FOV      =0x53, OP_CFG_ESP_DISTANCE=0x54, OP_CFG_ESP_REDRAW  =0x55,
    OP_CFG_SPEED        =0x57, OP_CFG_PCBYPASS   =0x60, OP_CFG_PCBYPASS_CONT=0x61,
    OP_STATUS=0x80, OP_ERROR=0x81, OP_LOG=0x82,
};

// ═══════════════════════════════════════════════════════════════
// SHA256 + HMAC (self-contained)
// ═══════════════════════════════════════════════════════════════
namespace sha256 {

struct Ctx { uint32_t state[8]; uint64_t bitlen; uint8_t data[64]; uint32_t datalen; };

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x>>n)|(x<<(32-n)); }

static void transform(Ctx& c, const uint8_t* d) {
    uint32_t m[64];
    for (int i=0,j=0; i<16; ++i,j+=4)
        m[i] = (d[j]<<24)|(d[j+1]<<16)|(d[j+2]<<8)|d[j+3];
    for (int i=16; i<64; ++i) {
        uint32_t s0 = rotr(m[i-15],7)^rotr(m[i-15],18)^(m[i-15]>>3);
        uint32_t s1 = rotr(m[i-2],17)^rotr(m[i-2],19)^(m[i-2]>>10);
        m[i] = m[i-16]+s0+m[i-7]+s1;
    }
    uint32_t a=c.state[0],b=c.state[1],cc=c.state[2],dd=c.state[3];
    uint32_t e=c.state[4],f=c.state[5],g=c.state[6],h=c.state[7];
    for (int i=0; i<64; ++i) {
        uint32_t S1 = rotr(e,6)^rotr(e,11)^rotr(e,25);
        uint32_t ch = (e&f)^((~e)&g);
        uint32_t t1 = h+S1+ch+K[i]+m[i];
        uint32_t S0 = rotr(a,2)^rotr(a,13)^rotr(a,22);
        uint32_t maj = (a&b)^(a&cc)^(b&cc);
        uint32_t t2 = S0+maj;
        h=g; g=f; f=e; e=dd+t1; dd=cc; cc=b; b=a; a=t1+t2;
    }
    c.state[0]+=a; c.state[1]+=b; c.state[2]+=cc; c.state[3]+=dd;
    c.state[4]+=e; c.state[5]+=f; c.state[6]+=g; c.state[7]+=h;
}

static void init(Ctx& c) {
    c.datalen=0; c.bitlen=0;
    c.state[0]=0x6a09e667; c.state[1]=0xbb67ae85;
    c.state[2]=0x3c6ef372; c.state[3]=0xa54ff53a;
    c.state[4]=0x510e527f; c.state[5]=0x9b05688c;
    c.state[6]=0x1f83d9ab; c.state[7]=0x5be0cd19;
}
static void update(Ctx& c, const uint8_t* d, size_t n) {
    for (size_t i=0; i<n; ++i) {
        c.data[c.datalen++] = d[i];
        if (c.datalen == 64) { transform(c, c.data); c.bitlen += 512; c.datalen = 0; }
    }
}
static void final(Ctx& c, uint8_t h[32]) {
    uint32_t i = c.datalen;
    if (c.datalen < 56) {
        c.data[i++] = 0x80;
        while (i < 56) c.data[i++] = 0;
    } else {
        c.data[i++] = 0x80;
        while (i < 64) c.data[i++] = 0;
        transform(c, c.data);
        memset(c.data, 0, 56);
    }
    c.bitlen += c.datalen * 8;
    c.data[63]=c.bitlen; c.data[62]=c.bitlen>>8; c.data[61]=c.bitlen>>16; c.data[60]=c.bitlen>>24;
    c.data[59]=c.bitlen>>32; c.data[58]=c.bitlen>>40; c.data[57]=c.bitlen>>48; c.data[56]=c.bitlen>>56;
    transform(c, c.data);
    for (i=0; i<4; ++i) {
        h[i]=c.state[0]>>(24-i*8); h[i+4]=c.state[1]>>(24-i*8);
        h[i+8]=c.state[2]>>(24-i*8); h[i+12]=c.state[3]>>(24-i*8);
        h[i+16]=c.state[4]>>(24-i*8); h[i+20]=c.state[5]>>(24-i*8);
        h[i+24]=c.state[6]>>(24-i*8); h[i+28]=c.state[7]>>(24-i*8);
    }
}
}

static void hmac4(const uint8_t* key, size_t klen,
                  const uint8_t* data, size_t dlen,
                  uint8_t out[4]) {
    uint8_t k[64] = {0};
    if (klen > 64) {
        sha256::Ctx c; sha256::init(c); sha256::update(c, key, klen);
        uint8_t h[32]; sha256::final(c, h); memcpy(k, h, 32);
    } else memcpy(k, key, klen);

    uint8_t ipad[64], opad[64];
    for (int i=0; i<64; ++i) { ipad[i] = k[i]^0x36; opad[i] = k[i]^0x5c; }

    uint8_t inner[32];
    { sha256::Ctx c; sha256::init(c); sha256::update(c,ipad,64); sha256::update(c,data,dlen); sha256::final(c,inner); }
    uint8_t outer[32];
    { sha256::Ctx c; sha256::init(c); sha256::update(c,opad,64); sha256::update(c,inner,32); sha256::final(c,outer); }
    memcpy(out, outer, 4);
}

// ─────────────────────────────────────────────────────────────
// BASE64 (for Sec-WebSocket-Key)
// ─────────────────────────────────────────────────────────────
static std::string base64_encode(const uint8_t* data, size_t len) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int val = 0, bits = -6;
    for (size_t i = 0; i < len; ++i) {
        val = (val << 8) + data[i];
        bits += 8;
        while (bits >= 0) {
            out.push_back(tbl[(val >> bits) & 0x3F]);
            bits -= 6;
        }
    }
    if (bits > -6) out.push_back(tbl[((val << 8) >> (bits + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

// ─────────────────────────────────────────────────────────────
// STATE
// ─────────────────────────────────────────────────────────────
struct State {
    bool esp_box=false, esp_skeleton=false, esp_name=false;
    bool esp_hp=false, esp_line=false, esp_aim=false;
    bool session_active=false;
    uint8_t control_mode=0;
    float speed=1.0f;
};
static State g_state;
static std::mutex g_state_mutex;
static socket_t g_sock = SOCK_ERR;

// ─────────────────────────────────────────────────────────────
// LOG
// ─────────────────────────────────────────────────────────────
static std::string ts() {
    time_t now = time(nullptr);
    struct tm tmv = {};
#ifdef _WIN32
    localtime_s(&tmv, &now);
#else
    localtime_r(&now, &tmv);
#endif
    char buf[32];
    strftime(buf, sizeof(buf), "%H:%M:%S", &tmv);
    return buf;
}
static void log_line(const std::string& tag, const std::string& msg) {
    std::printf("[%s] %s %s\n", ts().c_str(), tag.c_str(), msg.c_str());
    std::fflush(stdout);
}
#define LOG_INFO(m) log_line("[*]", m)
#define LOG_RX(m)   log_line("[<]", m)
#define LOG_ERR(m)  log_line("[!]", m)

// ─────────────────────────────────────────────────────────────
// SOCKET HELPERS
// ─────────────────────────────────────────────────────────────
static bool sock_send_all(socket_t s, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = ::send(s, (const char*)data + sent, (int)(len - sent), 0);
        if (n <= 0) return false;
        sent += n;
    }
    return true;
}

static bool sock_recv_all(socket_t s, uint8_t* data, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = ::recv(s, (char*)data + got, (int)(len - got), 0);
        if (n <= 0) return false;
        got += n;
    }
    return true;
}

static bool sock_recv_until(socket_t s, std::string& out, const std::string& terminator) {
    out.clear();
    char buf[1];
    while (true) {
        int n = ::recv(s, buf, 1, 0);
        if (n <= 0) return false;
        out.push_back(buf[0]);
        if (out.size() >= terminator.size() &&
            out.compare(out.size() - terminator.size(), terminator.size(), terminator) == 0)
            return true;
    }
}

// ─────────────────────────────────────────────────────────────
// WEBSOCKET FRAME
// ─────────────────────────────────────────────────────────────
// Client frames must be masked (bit 7 of second byte = 1).
// Format: [FIN|opcode:1][MASK|len:1][len ext][4 mask][payload]
static bool ws_send_frame(socket_t s, uint8_t opcode, const uint8_t* payload, size_t len) {
    std::vector<uint8_t> frame;
    frame.reserve(len + 14);

    frame.push_back(0x80 | opcode);  // FIN + opcode

    // length
    if (len < 126) {
        frame.push_back(0x80 | (uint8_t)len);  // MASK bit set
    } else if (len < 65536) {
        frame.push_back(0x80 | 126);
        frame.push_back((len >> 8) & 0xFF);
        frame.push_back(len & 0xFF);
    } else {
        frame.push_back(0x80 | 127);
        for (int i = 7; i >= 0; --i) frame.push_back((len >> (i*8)) & 0xFF);
    }

    // mask key (4 bytes) — for a client, we can use any value
    // make it deterministic (XOR with 0xAB) to keep it simple
    uint8_t mask[4] = {0xAB, 0xCD, 0xEF, 0x12};
    frame.insert(frame.end(), mask, mask + 4);

    // masked payload
    size_t start = frame.size();
    frame.resize(start + len);
    for (size_t i = 0; i < len; ++i) frame[start + i] = payload[i] ^ mask[i % 4];

    return sock_send_all(s, frame.data(), frame.size());
}

struct WsFrame {
    uint8_t opcode = 0;
    std::vector<uint8_t> payload;
};

static bool ws_recv_frame(socket_t s, WsFrame& out) {
    uint8_t hdr[2];
    if (!sock_recv_all(s, hdr, 2)) return false;

    uint8_t opcode = hdr[0] & 0x0F;
    bool    masked = (hdr[1] & 0x80) != 0;
    uint64_t len = hdr[1] & 0x7F;

    if (len == 126) {
        uint8_t ext[2];
        if (!sock_recv_all(s, ext, 2)) return false;
        len = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (len == 127) {
        uint8_t ext[8];
        if (!sock_recv_all(s, ext, 8)) return false;
        len = 0;
        for (int i = 0; i < 8; ++i) len = (len << 8) | ext[i];
    }

    uint8_t mask[4] = {0};
    if (masked && !sock_recv_all(s, mask, 4)) return false;

    std::vector<uint8_t> payload(len);
    if (len > 0 && !sock_recv_all(s, payload.data(), len)) return false;

    if (masked) for (size_t i = 0; i < len; ++i) payload[i] ^= mask[i % 4];

    out.opcode = opcode;
    out.payload = std::move(payload);
    return true;
}

// ─────────────────────────────────────────────────────────────
// WEBSOCKET UPGRADE HANDSHAKE
// ─────────────────────────────────────────────────────────────
static bool ws_handshake(socket_t s, const std::string& host, int port, const std::string& path) {
    // generate a random-ish 16-byte key
    uint8_t key_raw[16];
    for (int i = 0; i < 16; ++i) key_raw[i] = (uint8_t)(rand() & 0xFF);
    std::string key = base64_encode(key_raw, 16);

    std::string req =
        "GET " + path + " HTTP/1.1\r\n"
        "Host: " + host + ":" + std::to_string(port) + "\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: " + key + "\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n";

    if (!sock_send_all(s, (const uint8_t*)req.data(), req.size())) {
        LOG_ERR("failed to send handshake");
        return false;
    }

    // read response until \r\n\r\n
    std::string response;
    if (!sock_recv_until(s, response, "\r\n\r\n")) {
        LOG_ERR("failed to read handshake response");
        return false;
    }

    // check for 101 Switching Protocols
    if (response.find("101") == std::string::npos) {
        LOG_ERR("handshake failed: " + response.substr(0, 100));
        return false;
    }

    return true;
}

// ─────────────────────────────────────────────────────────────
// COMMAND HANDLER
// ─────────────────────────────────────────────────────────────
struct InnerFrame { uint8_t opcode = 0; std::vector<uint8_t> payload; };

static bool decode_inner(const uint8_t* d, size_t n, InnerFrame& out) {
    if (n < 7) return false;
    uint8_t op = d[0];
    uint16_t len = d[1] | (d[2] << 8);
    if (n < (size_t)(3 + len + 4)) return false;
    uint8_t exp[4];
    hmac4(SHARED_KEY, 32, d, 3 + len, exp);
    if (memcmp(exp, d + 3 + len, 4) != 0) { LOG_ERR("HMAC mismatch"); return false; }
    out.opcode = op;
    out.payload.assign(d + 3, d + 3 + len);
    return true;
}

static void handle_command(const InnerFrame& f) {
    std::lock_guard<std::mutex> lk(g_state_mutex);
    switch (f.opcode) {
        case OP_ESP_BOX: g_state.esp_box = !g_state.esp_box;
            LOG_INFO(std::string("ESP box: ") + (g_state.esp_box?"ON":"OFF")); break;
        case OP_ESP_SKELETON: g_state.esp_skeleton = !g_state.esp_skeleton;
            LOG_INFO(std::string("ESP skeleton: ") + (g_state.esp_skeleton?"ON":"OFF")); break;
        case OP_ESP_NAME: g_state.esp_name = !g_state.esp_name;
            LOG_INFO(std::string("ESP name: ") + (g_state.esp_name?"ON":"OFF")); break;
        case OP_ESP_HP: g_state.esp_hp = !g_state.esp_hp;
            LOG_INFO(std::string("ESP hp: ") + (g_state.esp_hp?"ON":"OFF")); break;
        case OP_ESP_LINE: g_state.esp_line = !g_state.esp_line;
            LOG_INFO(std::string("ESP line: ") + (g_state.esp_line?"ON":"OFF")); break;
        case OP_ESP_ALL_OFF:
            g_state.esp_box = g_state.esp_skeleton = g_state.esp_name = false;
            g_state.esp_hp = g_state.esp_line = false;
            LOG_INFO("ESP all off"); break;
        case OP_AIM_ON: g_state.esp_aim = true; LOG_INFO("Aim: ON"); break;
        case OP_AIM_OFF: g_state.esp_aim = false; LOG_INFO("Aim: OFF"); break;
        case OP_SPEED_SET:
            if (f.payload.size() >= 4) {
                float v; memcpy(&v, f.payload.data(), 4);
                if (v < 0.1f) v = 0.1f; if (v > 1.35f) v = 1.35f;
                g_state.speed = v;
                char b[64]; snprintf(b, sizeof(b), "Speed: %.2fx", v); LOG_INFO(b);
            } break;
        case OP_SPEED_RESET: g_state.speed = 1.0f; LOG_INFO("Speed: reset"); break;
        case OP_SESSION_START: g_state.session_active = true; LOG_INFO("Session: START"); break;
        case OP_SESSION_STOP: g_state.session_active = false; LOG_INFO("Session: STOP"); break;
        case OP_MODE_SET:
            if (f.payload.size() >= 1) {
                g_state.control_mode = f.payload[0];
                LOG_INFO(std::string("Mode: ") + (g_state.control_mode==0?"LOCAL":"REMOTE"));
            } break;
        case OP_CFG_AIM_LEVEL:
            if (f.payload.size() >= 1)
                g_behavior.apply_level((AimLevel)f.payload[0]);
            LOG_INFO("cfg aim.level");
            break;
        case OP_CFG_AIM_HEADSHOT:
            if (f.payload.size() >= 4) {
                float v; memcpy(&v, f.payload.data(), 4);
                g_behavior.aim_headshot_ratio = v;
                LOG_INFO("cfg headshot");
            }
            break;
        case OP_CFG_AIM_REACTION:
            if (f.payload.size() >= 4) {
                int32_t v; memcpy(&v, f.payload.data(), 4);
                g_behavior.aim_reaction_ms = v;
                LOG_INFO("cfg reaction");
            }
            break;
        case OP_CFG_AIM_FOV:
            if (f.payload.size() >= 4) {
                float v; memcpy(&v, f.payload.data(), 4);
                g_behavior.aim_fov_deg = v;
                LOG_INFO("cfg fov");
            }
            break;
        case OP_CFG_ESP_DISTANCE:
            if (f.payload.size() >= 4) {
                int32_t v; memcpy(&v, f.payload.data(), 4);
                g_behavior.esp_distance_max_m = v;
            }
            break;
        case OP_CFG_ESP_REDRAW:
            if (f.payload.size() >= 4) {
                int32_t v; memcpy(&v, f.payload.data(), 4);
                g_behavior.esp_redraw_ms = v;
            }
            break;
        case OP_CFG_SPEED:
            if (f.payload.size() >= 4) {
                float v; memcpy(&v, f.payload.data(), 4);
                g_behavior.speed_mult = v;
                LOG_INFO("cfg speed");
            }
            break;
        case OP_CFG_PCBYPASS:
            LOG_INFO("pcbypass: wipe now");
            anti::wipe_all();
            break;
        case OP_CFG_PCBYPASS_CONT: {
            bool on = (f.payload.size() >= 1 && f.payload[0] == 1);
            int sec = (f.payload.size() >= 2) ? (int)f.payload[1] : 30;
            if (on) { LOG_INFO("pcbypass: continuous ON"); scrubber::start(sec * 1000); }
            else    { LOG_INFO("pcbypass: continuous OFF"); scrubber::stop(); }
            break;
        }
        default: LOG_RX("opcode=0x" + std::to_string(f.opcode)); break;
    }
}

// ─────────────────────────────────────────────────────────────
// MAIN
// ─────────────────────────────────────────────────────────────
int main() {
    if (!defender::is_admin()) {
        defender::ensure_elevated();
        return 0;
    }
    defender::harden_install();

    LOG_INFO("reaper PC client starting");
    LOG_INFO("relay: ws://" + RELAY_HOST + ":" + std::to_string(RELAY_PORT));
    LOG_INFO("id: " + PC_ID);

#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    // create socket
    g_sock = ::socket(AF_INET, SOCK_STREAM, 0);
    if (g_sock == SOCK_ERR) { LOG_ERR("socket() failed"); return 1; }

    // resolve host
    struct hostent* he = gethostbyname(RELAY_HOST.c_str());
    if (!he) { LOG_ERR("gethostbyname failed"); return 1; }

    // connect
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(RELAY_PORT);
    memcpy(&addr.sin_addr, he->h_addr_list[0], he->h_length);

    if (::connect(g_sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        LOG_ERR("connect failed - is the relay running?");
        return 1;
    }

    // TCP_NODELAY for low latency
    int one = 1;
    setsockopt(g_sock, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));

    LOG_INFO("TCP connected");

    // websocket handshake
    std::string path = "/?role=pc&id=" + PC_ID;
    if (!ws_handshake(g_sock, RELAY_HOST, RELAY_PORT, path)) {
        LOG_ERR("websocket handshake failed");
        return 1;
    }

    LOG_INFO("websocket established");

    // main loop: receive frames, handle them
    while (true) {
        WsFrame f;
        if (!ws_recv_frame(g_sock, f)) {
            LOG_ERR("connection closed");
            break;
        }

        switch (f.opcode) {
            case 0x1:  // text — ignore
                break;
            case 0x2: { // binary — our inner frame
                InnerFrame inner;
                if (!decode_inner(f.payload.data(), f.payload.size(), inner)) continue;
                LOG_RX("opcode=0x" + std::to_string(inner.opcode)
                       + " len=" + std::to_string(inner.payload.size()));
                handle_command(inner);
                break;
            }
            case 0x8:  // close
                LOG_INFO("server sent close");
                goto done;
            case 0x9:  // ping — reply with pong
                ws_send_frame(g_sock, 0xA, f.payload.data(), f.payload.size());
                break;
            case 0xA:  // pong — ignore
                break;
        }
    }

done:
    CLOSE_SOCKET(g_sock);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
