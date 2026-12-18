#include "transport.h"
#include "bytes.h"
#include "protocol.h"

namespace flux {

KV ParseKV(const std::string& s) {
    KV kv;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == ' ') i++;
        size_t j = s.find(' ', i);
        if (j == std::string::npos) j = s.size();
        std::string tok = s.substr(i, j - i);
        size_t eq = tok.find('=');
        if (eq != std::string::npos) kv[tok.substr(0, eq)] = tok.substr(eq + 1);
        i = j;
    }
    return kv;
}

std::string KVGet(const KV& kv, const char* key) {
    auto it = kv.find(key);
    return it == kv.end() ? std::string() : it->second;
}

bool Transport::Open(uint16_t port, bool broadcast) { return sock_.Open(port, broadcast); }

void Transport::SendPath(const Path& path, const void* p, size_t n) {
    if (!path.valid) return;
    if (!path.relay) {
        sock_.SendTo(path.addr, p, n);
        return;
    }
    if (!server_.Valid() || n + 5 > proto::kMaxDatagram + 8) return;
    uint8_t out[proto::kMaxDatagram + 16];
    out[0] = proto::PKT_RELAY;
    Put32(out + 1, path.session);
    memcpy(out + 5, p, n);
    sock_.SendTo(server_, out, n + 5);
}

void Transport::SendSignal(const std::string& text) {
    if (!server_.Valid()) return;
    std::string pkt(1, (char)proto::PKT_SIGNAL);
    pkt += text;
    sock_.SendTo(server_, pkt.data(), pkt.size());
}

bool Transport::Poll(int timeoutMs, const Handlers& h) {
    Addr from;
    int n = sock_.RecvFrom(buf_, sizeof buf_, &from, timeoutMs);
    if (n <= 0) return false;
    bool fromServer = server_.Valid() && from == server_;
    if (fromServer && buf_[0] == proto::PKT_SIGNAL) {
        if (h.onSignal) h.onSignal(ParseKV(std::string((const char*)buf_ + 1, n - 1)));
        return true;
    }
    if (fromServer && buf_[0] == proto::PKT_RELAY) {
        if (n > 5 && h.onPeer) h.onPeer(Path::Relay(Get32(buf_ + 1)), buf_ + 5, n - 5);
        return true;
    }
    if (h.onPeer) h.onPeer(Path::Direct(from), buf_, n);
    return true;
}

}  // namespace flux
