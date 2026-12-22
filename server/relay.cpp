#include "App.h"
#include "auth.hpp"
#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <cstdio>
#include <cstdint>
#include <vector>
#include <array>

constexpr uint16_t PORT = 8443;
constexpr size_t MAX_MSG_SIZE = 4096;

static auth::AuthStore g_auth;
static std::mutex g_mtx;

struct SessionData {
  std::string token, pc_id, role;
  std::array<uint8_t,32> channel_key{};
};

static std::unordered_map<std::string, uWS::WebSocket<false, true, SessionData>*> g_ws_by_token;
static std::unordered_map<std::string, uWS::WebSocket<false, true, SessionData>*> g_pc_ws;
static std::unordered_map<std::string, uWS::WebSocket<false, true, SessionData>*> g_phone_ws;

static void log_msg(const std::string& m){
  std::printf("[relay] %s\n", m.c_str());
  std::fflush(stdout);
}

static std::string find_param(const std::string& q, const std::string& key){
  std::string pat = key + "=";
  size_t p = q.find(pat);
  if(p==std::string::npos) return "";
  size_t start = p + pat.size();
  size_t end = q.find("&", start);
  if(end==std::string::npos) end = q.size();
  return q.substr(start, end-start);
}

static void respond_json(auto* res, const std::string& body){
  res->writeStatus("200 OK")
     ->writeHeader("Content-Type","application/json")
     ->writeHeader("Access-Control-Allow-Origin","*")
     ->end(body);
}

int main(int argc, char** argv){
  std::string lic_path = "licenses.json";
  if(const char* env = std::getenv("LICENSE_FILE")) lic_path = env;
  if(argc > 1) lic_path = argv[1];

  if(!g_auth.load(lic_path)){
    log_msg("failed to load licenses from " + lic_path);
    return 1;
  }
  log_msg("start relay port " + std::to_string(PORT));

  uWS::App()
    .ws<SessionData>("/*", {
      .compression = uWS::DISABLED,
      .maxPayloadLength = MAX_MSG_SIZE,
      .idleTimeout = 120,

      .upgrade = [](auto* res, auto* req, auto* context){
        std::string q(req->getQuery());
        std::string token = find_param(q, "token");
        std::string role = find_param(q, "role");
        std::string id = find_param(q, "id");

        auto sess = g_auth.get_session(token);
        if(!sess || sess->role != role || sess->pc_id != id){
          res->writeStatus("401 Unauthorized")->end("unauthorized");
          return;
        }

        SessionData ud;
        ud.token = sess->token;
        ud.pc_id = sess->pc_id;
        ud.role = sess->role;
        ud.channel_key = sess->channel_key;

        res->template upgrade<SessionData>(
          std::move(ud),
          req->getHeader("sec-websocket-key"),
          req->getHeader("sec-websocket-protocol"),
          req->getHeader("sec-websocket-extensions"),
          context
        );
      },

      .open = [](auto* ws){
        SessionData* ud = ws->getUserData();
        std::lock_guard<std::mutex> lk(g_mtx);
        auto& map = (ud->role=="pc") ? g_pc_ws : g_phone_ws;
        auto it = map.find(ud->pc_id);
        if(it != map.end() && it->second && it->second != ws){
          it->second->close();
        }
        map[ud->pc_id] = ws;
        g_ws_by_token[ud->token] = ws;
        log_msg("connected role=" + ud->role + " pc=" + ud->pc_id);
      },

      .message = [](auto* ws, std::string_view message, uWS::OpCode opCode){
        if(opCode != uWS::BINARY) return;
        if(message.size() < 7) return;
        SessionData* ud = ws->getUserData();

        auto sess = g_auth.get_session(ud->token);
        if(!sess){ ws->close(); return; }

        const uint8_t* p = (const uint8_t*)message.data();
        uint16_t len = (uint16_t)p[1] | ((uint16_t)p[2] << 8);
        if(message.size() < (size_t)3 + len + 4) return;

        auto hmac = auth::hmac_sha256(ud->channel_key.data(), 32, p, 3 + len);
        const uint8_t* sig = p + 3 + len;
        if(hmac[0]!=sig[0] || hmac[1]!=sig[1] || hmac[2]!=sig[2] || hmac[3]!=sig[3]) return;

        uWS::WebSocket<false, true, SessionData>* target = nullptr;
        {
          std::lock_guard<std::mutex> lk(g_mtx);
          if(ud->role=="phone"){
            auto it = g_pc_ws.find(ud->pc_id);
            if(it != g_pc_ws.end()) target = it->second;
          } else {
            auto it = g_phone_ws.find(ud->pc_id);
            if(it != g_phone_ws.end()) target = it->second;
          }
        }
        if(target) target->send(message, uWS::BINARY);
      },

      .close = [](auto* ws, int code, std::string_view message){
        SessionData* ud = ws->getUserData();
        std::lock_guard<std::mutex> lk(g_mtx);
        auto& map = (ud->role=="pc") ? g_pc_ws : g_phone_ws;
        auto it = map.find(ud->pc_id);
        if(it != map.end() && it->second == ws) map.erase(it);
        auto it2 = g_ws_by_token.find(ud->token);
        if(it2 != g_ws_by_token.end() && it2->second == ws) g_ws_by_token.erase(it2);
        log_msg("closed role=" + ud->role + " pc=" + ud->pc_id);
      }
    })
    .post("/auth", [](auto* res, auto* req){
      res->onData([res, body = std::make_shared<std::string>()](std::string_view chunk, bool isLast){
        body->append(chunk.data(), chunk.size());
        if(!isLast) return;
        auth::Json j;
        if(!auth::parse_json(*body, j) || j.type != auth::Json::OBJ){
          respond_json(res, "{\"ok\":false,\"err\":\"bad json\"}");
          return;
        }
        std::string username = j.get_str("username");
        std::string password = j.get_str("password");
        std::string license_key = j.get_str("license_key");
        std::string hwid = j.get_str("hwid");
        std::string role = j.get_str("role");

        auto lr = g_auth.login(username, password, license_key, hwid, role);
        std::string resp;
        if(lr.ok){
          resp = "{\"ok\":true,\"token\":\"" + lr.token +
                 "\",\"channel_key\":\"" + lr.channel_key_hex +
                 "\",\"pc_id\":\"" + lr.pc_id + "\"}";
        } else {
          resp = "{\"ok\":false,\"err\":\"" + auth::json_escape(lr.err) + "\"}";
        }
        {
          std::lock_guard<std::mutex> lk(g_mtx);
          for(auto& t : lr.revoked){
            auto it = g_ws_by_token.find(t);
            if(it != g_ws_by_token.end()){
              if(it->second) it->second->close();
              g_ws_by_token.erase(it);
            }
          }
        }
        respond_json(res, resp);
      });
      res->onAborted([](){});
    })
    .post("/admin/reset", [](auto* res, auto* req){
      res->onData([res, body = std::make_shared<std::string>()](std::string_view chunk, bool isLast){
        body->append(chunk.data(), chunk.size());
        if(!isLast) return;
        auth::Json j;
        if(!auth::parse_json(*body, j) || j.type != auth::Json::OBJ){
          respond_json(res, "{\"ok\":false,\"err\":\"bad json\"}");
          return;
        }
        std::string username = j.get_str("username");
        std::string admin_key = j.get_str("admin_key");
        bool ok = g_auth.reset_hwid(username, admin_key);
        respond_json(res, ok ? "{\"ok\":true}" : "{\"ok\":false,\"err\":\"reset failed\"}");
      });
      res->onAborted([](){});
    })
    .options("/*", [](auto* res, auto* req){
      res->writeStatus("204 No Content")
         ->writeHeader("Access-Control-Allow-Origin","*")
         ->writeHeader("Access-Control-Allow-Headers","Content-Type")
         ->writeHeader("Access-Control-Allow-Methods","POST, OPTIONS")
         ->end();
    })
    .get("/health", [](auto* res, auto* req){
      respond_json(res, "{\"ok\":true}");
    })
    .listen(PORT, [](auto* token){
      if(token) log_msg("listening");
      else log_msg("listen failed");
    })
    .run();

  return 0;
}




