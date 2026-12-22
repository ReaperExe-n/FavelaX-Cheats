#pragma once
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>
#include <map>
#include <array>
#include <unordered_map>
#include <fstream>
#include <sstream>
#include <ctime>
#include <random>
#include <algorithm>
#include <mutex>
#include <optional>

namespace auth {

inline uint32_t rotr(uint32_t x, uint32_t n){ return (x>>n)|(x<<(32-n)); }

struct Sha256 {
  uint32_t h[8];
  uint64_t bitlen = 0;
  uint8_t buf[64];
  size_t buflen = 0;
  Sha256(){ reset(); }
  void reset(){
    h[0]=0x6a09e667; h[1]=0xbb67ae85; h[2]=0x3c6ef372; h[3]=0xa54ff53a;
    h[4]=0x510e527f; h[5]=0x9b05688c; h[6]=0x1f83d9ab; h[7]=0x5be0cd19;
    bitlen=0; buflen=0;
  }
  void transform(const uint8_t* p){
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
    uint32_t w[64];
    for(int i=0;i<16;i++) w[i]=(uint32_t(p[i*4])<<24)|(uint32_t(p[i*4+1])<<16)|(uint32_t(p[i*4+2])<<8)|uint32_t(p[i*4+3]);
    for(int i=16;i<64;i++){
      uint32_t s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
      uint32_t s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
      w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
    for(int i=0;i<64;i++){
      uint32_t S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
      uint32_t ch=(e&f)^((~e)&g);
      uint32_t temp1=hh+S1+ch+K[i]+w[i];
      uint32_t S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
      uint32_t maj=(a&b)^(a&c)^(b&c);
      uint32_t temp2=S0+maj;
      hh=g; g=f; f=e; e=d+temp1; d=c; c=b; b=a; a=temp1+temp2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
  }
  void update(const uint8_t* data, size_t n){
    bitlen += (uint64_t)n * 8;
    size_t i=0;
    if(buflen){
      size_t need=64-buflen;
      size_t take=std::min(need,n);
      memcpy(buf+buflen,data,take);
      buflen+=take; i+=take;
      if(buflen==64){ transform(buf); buflen=0; }
    }
    while(i+64<=n){ transform(data+i); i+=64; }
    if(i<n){ memcpy(buf,data+i,n-i); buflen=n-i; }
  }
  std::array<uint8_t,32> final(){
    uint64_t bits=bitlen;
    uint8_t pad[128]; size_t padlen=0;
    pad[padlen++]=0x80;
    while((buflen+padlen)%64 != 56) pad[padlen++]=0;
    for(int i=7;i>=0;i--) pad[padlen++]=(uint8_t)(bits>>(i*8));
    update(pad,padlen);
    std::array<uint8_t,32> out;
    for(int i=0;i<8;i++){
      out[i*4]=(h[i]>>24)&0xff;
      out[i*4+1]=(h[i]>>16)&0xff;
      out[i*4+2]=(h[i]>>8)&0xff;
      out[i*4+3]=h[i]&0xff;
    }
    return out;
  }
};

inline std::string hex_encode(const uint8_t* p, size_t n){
  static const char* H="0123456789abcdef";
  std::string o; o.reserve(n*2);
  for(size_t i=0;i<n;i++){ o.push_back(H[p[i]>>4]); o.push_back(H[p[i]&15]); }
  return o;
}

inline std::string sha256_hex(const std::string& s){
  Sha256 h; h.update((const uint8_t*)s.data(), s.size());
  auto d=h.final(); return hex_encode(d.data(), d.size());
}

inline std::array<uint8_t,32> hmac_sha256(const uint8_t* key, size_t keylen, const uint8_t* data, size_t datalen){
  uint8_t k[64]={0};
  if(keylen>64){
    Sha256 s; s.update(key,keylen); auto d=s.final();
    memcpy(k,d.data(),32);
  } else {
    memcpy(k,key,keylen);
  }
  uint8_t ipad[64], opad[64];
  for(int i=0;i<64;i++){ ipad[i]=k[i]^0x36; opad[i]=k[i]^0x5c; }
  Sha256 inner; inner.update(ipad,64); inner.update(data,datalen); auto id=inner.final();
  Sha256 outer; outer.update(opad,64); outer.update(id.data(),32); return outer.final();
}

inline bool hex_to_bytes(const std::string& hex, uint8_t* out, size_t outlen){
  if(hex.size()!=outlen*2) return false;
  auto v=[](char c)->int{
    if(c>='0'&&c<='9') return c-'0';
    if(c>='a'&&c<='f') return c-'a'+10;
    if(c>='A'&&c<='F') return c-'A'+10;
    return -1;
  };
  for(size_t i=0;i<outlen;i++){
    int hi=v(hex[i*2]), lo=v(hex[i*2+1]);
    if(hi<0||lo<0) return false;
    out[i]=(uint8_t)((hi<<4)|lo);
  }
  return true;
}

inline std::string random_hex(size_t nbytes){
  std::random_device rd;
  std::mt19937_64 gen(((uint64_t)rd()<<32)^rd());
  std::uniform_int_distribution<int> dist(0,255);
  std::string o; o.reserve(nbytes*2);
  static const char* H="0123456789abcdef";
  for(size_t i=0;i<nbytes;i++){
    uint8_t b=(uint8_t)dist(gen);
    o.push_back(H[b>>4]); o.push_back(H[b&15]);
  }
  return o;
}

inline std::string to_lower(std::string s){
  for(auto& c:s) if(c>='A'&&c<='Z') c=c-'A'+'a';
  return s;
}

inline std::string json_escape(const std::string& s){
  std::string o;
  for(char c:s){
    if(c=='"'||c=='\\'){ o.push_back('\\'); o.push_back(c); }
    else if(c=='\n') o+="\\n";
    else if(c=='\r') o+="\\r";
    else if(c=='\t') o+="\\t";
    else o.push_back(c);
  }
  return o;
}

struct Json {
  enum Type { NUL, BOOL, NUM, STR, ARR, OBJ } type=NUL;
  bool b=false;
  double num=0;
  std::string str;
  std::vector<Json> arr;
  std::map<std::string,Json> obj;
  const Json* get(const std::string& k) const {
    if(type!=OBJ) return nullptr;
    auto it=obj.find(k);
    return it==obj.end()?nullptr:&it->second;
  }
  std::string get_str(const std::string& k, const std::string& def="") const {
    auto* p=get(k);
    return (p&&p->type==STR)?p->str:def;
  }
  bool get_bool(const std::string& k, bool def=false) const {
    auto* p=get(k);
    return (p&&p->type==BOOL)?p->b:def;
  }
};

class JsonParser {
  const std::string& s;
  size_t i=0;
public:
  JsonParser(const std::string& in):s(in){}
  void skip(){ while(i<s.size() && (s[i]==' '||s[i]=='\n'||s[i]=='\r'||s[i]=='\t')) i++; }
  bool parse(Json& out){ skip(); if(!parse_value(out)) return false; skip(); return i==s.size(); }
  bool parse_value(Json& out){
    skip();
    if(i>=s.size()) return false;
    char c=s[i];
    if(c=='{') return parse_obj(out);
    if(c=='[') return parse_arr(out);
    if(c=='"'){ out.type=Json::STR; return parse_str(out.str); }
    if(c=='t'){ if(s.compare(i,4,"true")==0){ i+=4; out.type=Json::BOOL; out.b=true; return true; } return false; }
    if(c=='f'){ if(s.compare(i,5,"false")==0){ i+=5; out.type=Json::BOOL; out.b=false; return true; } return false; }
    if(c=='n'){ if(s.compare(i,4,"null")==0){ i+=4; out.type=Json::NUL; return true; } return false; }
    if(c=='-'||(c>='0'&&c<='9')) return parse_num(out);
    return false;
  }
  bool parse_str(std::string& out){
    if(i>=s.size()||s[i]!='"') return false;
    i++; out.clear();
    while(i<s.size()){
      char c=s[i++];
      if(c=='"') return true;
      if(c=='\\'){
        if(i>=s.size()) return false;
        char e=s[i++];
        switch(e){
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': if(i+4<=s.size()) i+=4; break;
          default: out.push_back(e); break;
        }
      } else out.push_back(c);
    }
    return false;
  }
  bool parse_num(Json& out){
    size_t start=i;
    if(s[i]=='-') i++;
    while(i<s.size() && ((s[i]>='0'&&s[i]<='9')||s[i]=='.'||s[i]=='e'||s[i]=='E'||s[i]=='+'||s[i]=='-')) i++;
    try{ out.num=std::stod(s.substr(start,i-start)); out.type=Json::NUM; return true; } catch(...){ return false; }
  }
  bool parse_arr(Json& out){
    if(s[i]!='[') return false;
    i++; out.type=Json::ARR; out.arr.clear();
    skip();
    if(i<s.size()&&s[i]==']'){ i++; return true; }
    while(true){
      Json v;
      if(!parse_value(v)) return false;
      out.arr.push_back(std::move(v));
      skip();
      if(i>=s.size()) return false;
      if(s[i]==','){ i++; continue; }
      if(s[i]==']'){ i++; return true; }
      return false;
    }
  }
  bool parse_obj(Json& out){
    if(s[i]!='{') return false;
    i++; out.type=Json::OBJ; out.obj.clear();
    skip();
    if(i<s.size()&&s[i]=='}'){ i++; return true; }
    while(true){
      skip();
      std::string k;
      if(!parse_str(k)) return false;
      skip();
      if(i>=s.size()||s[i]!=':') return false;
      i++;
      Json v;
      if(!parse_value(v)) return false;
      out.obj[k]=std::move(v);
      skip();
      if(i>=s.size()) return false;
      if(s[i]==','){ i++; continue; }
      if(s[i]=='}'){ i++; return true; }
      return false;
    }
  }
};

inline bool parse_json(const std::string& s, Json& out){
  JsonParser p(s);
  return p.parse(out);
}

struct LicenseUser {
  std::string username, salt, hash, license_key, hwid, expires;
  bool active = true;
};

struct Session {
  std::string token, pc_id, role, username;
  std::array<uint8_t,32> channel_key{};
  std::time_t expires = 0;
};

struct LoginResult {
  bool ok = false;
  std::string err;
  std::string token, channel_key_hex, pc_id;
  std::vector<std::string> revoked;
};

inline bool is_expired(const std::string& expires){
  if(expires.empty() || expires=="never") return false;
  int y=0,m=0,d=0;
  if(sscanf(expires.c_str(), "%d-%d-%d", &y,&m,&d) != 3) return false;
  std::tm tm{};
  tm.tm_year=y-1900; tm.tm_mon=m-1; tm.tm_mday=d;
  tm.tm_hour=23; tm.tm_min=59; tm.tm_sec=59;
  std::time_t t = mktime(&tm);
  return std::time(nullptr) > t;
}

inline std::string short_id(const std::string& hwid){
  return sha256_hex(hwid).substr(0,8);
}

class AuthStore {
public:
  std::string admin_key, server_secret;
  std::vector<LicenseUser> users;
  std::unordered_map<std::string, Session> sessions;
  mutable std::mutex mtx;
  std::string path;

  bool load(const std::string& p){
    path=p;
    std::ifstream f(p);
    if(!f) return false;
    std::stringstream ss; ss<<f.rdbuf();
    Json root;
    if(!parse_json(ss.str(), root) || root.type!=Json::OBJ) return false;
    admin_key = root.get_str("admin_key");
    server_secret = root.get_str("server_secret");
    users.clear();
    auto* uarr = root.get("users");
    if(!uarr || uarr->type!=Json::ARR) return true;
    for(auto& uj : uarr->arr){
      if(uj.type!=Json::OBJ) continue;
      LicenseUser u;
      u.username = uj.get_str("username");
      u.salt = uj.get_str("salt");
      u.hash = uj.get_str("hash");
      u.license_key = uj.get_str("license_key");
      u.hwid = uj.get_str("hwid");
      u.expires = uj.get_str("expires");
      u.active = uj.get_bool("active", true);
      users.push_back(u);
    }
    return true;
  }

  bool save(){
    if(path.empty()) return false;
    std::ofstream f(path, std::ios::trunc);
    if(!f) return false;
    f << "{\n";
    f << "  \"admin_key\": \"" << json_escape(admin_key) << "\",\n";
    f << "  \"server_secret\": \"" << json_escape(server_secret) << "\",\n";
    f << "  \"users\": [\n";
    for(size_t i=0;i<users.size();i++){
      auto& u=users[i];
      f << "    {\"username\":\""<<json_escape(u.username)<<"\","
        << "\"salt\":\""<<json_escape(u.salt)<<"\","
        << "\"hash\":\""<<json_escape(u.hash)<<"\","
        << "\"license_key\":\""<<json_escape(u.license_key)<<"\","
        << "\"hwid\":\""<<json_escape(u.hwid)<<"\","
        << "\"expires\":\""<<json_escape(u.expires)<<"\","
        << "\"active\":"<<(u.active?"true":"false")<<"}";
      if(i+1<users.size()) f<<",";
      f<<"\n";
    }
    f << "  ]\n}\n";
    return true;
  }

  LoginResult login(const std::string& username, const std::string& password,
                    const std::string& license_key, const std::string& hwid,
                    const std::string& role){
    std::lock_guard<std::mutex> lk(mtx);
    LoginResult r;
    if(role!="pc" && role!="phone"){ r.err="bad role"; return r; }
    LicenseUser* user=nullptr;
    for(auto& u:users) if(u.username==username){ user=&u; break; }
    if(!user){ r.err="bad username"; return r; }
    if(!user->active){ r.err="inactive"; return r; }
    if(is_expired(user->expires)){ r.err="expired"; return r; }
    std::string ph = to_lower(sha256_hex(user->salt + password));
    if(ph != to_lower(user->hash)){ r.err="bad password"; return r; }
    if(user->license_key != license_key){ r.err="bad license"; return r; }
    if(role=="pc"){
      if(hwid.empty()){ r.err="missing hwid"; return r; }
      if(user->hwid.empty()){
        user->hwid = hwid;
        save();
      } else if(user->hwid != hwid){
        r.err="hwid mismatch"; return r;
      }
    } else {
      if(user->hwid.empty()){ r.err="pc not bound"; return r; }
    }
    std::string pcid = short_id(user->hwid);
    for(auto it=sessions.begin(); it!=sessions.end(); ){
      if(it->second.pc_id==pcid && it->second.role==role){
        r.revoked.push_back(it->first);
        it = sessions.erase(it);
      } else ++it;
    }
    std::string token = random_hex(32);
    std::string ckhex = random_hex(32);
    Session s;
    s.token=token; s.pc_id=pcid; s.role=role; s.username=username;
    if(!hex_to_bytes(ckhex, s.channel_key.data(), 32)){ r.err="key gen"; return r; }
    s.expires = std::time(nullptr) + 12*3600;
    sessions[token]=s;
    r.ok=true; r.token=token; r.channel_key_hex=ckhex; r.pc_id=pcid;
    return r;
  }

  std::optional<Session> get_session(const std::string& token){
    std::lock_guard<std::mutex> lk(mtx);
    auto it=sessions.find(token);
    if(it==sessions.end()) return std::nullopt;
    if(std::time(nullptr) > it->second.expires){ sessions.erase(it); return std::nullopt; }
    return it->second;
  }

  bool reset_hwid(const std::string& username, const std::string& admin_in){
    std::lock_guard<std::mutex> lk(mtx);
    if(admin_in != admin_key) return false;
    for(auto& u:users){
      if(u.username==username){ u.hwid.clear(); save(); return true; }
    }
    return false;
  }
};

} // namespace auth
