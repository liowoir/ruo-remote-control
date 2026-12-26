#include "trustsync.h"
#include "googleauth.h"
#include "google_config.h"
#include "winutil.h"
#include "../core/platform.h"
#include <windows.h>
#include <wincrypt.h>
#include <cstring>
#include <mutex>
#include <set>

namespace flux::trustsync {
namespace {

std::mutex g_mu;  // one at a time inside this process; the files are re-read every call
std::mutex g_refreshMu;  // one Drive sync at a time

std::wstring IniPath() { return win::AppDataDir() + L"\\trust.ini"; }
std::wstring CertsPath() { return win::AppDataDir() + L"\\trust-certs.txt"; }
std::wstring RootKeyPath() { return win::AppDataDir() + L"\\trust-root.bin"; }

std::string ReadAll(const std::wstring& p) {
    std::string s;
    FILE* f = _wfopen(p.c_str(), L"rb");
    if (!f) return s;
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
    fclose(f);
    return s;
}

bool WriteAll(const std::wstring& p, const std::string& s) {
    std::wstring tmp = p + L".tmp";
    FILE* f = _wfopen(tmp.c_str(), L"wb");
    if (!f) return false;
    bool ok = fwrite(s.data(), 1, s.size(), f) == s.size();
    fclose(f);
    return ok && MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING);
}

// The cache as it is on disk right now (root pinned in trust.ini, certificates in trust-certs.txt).
trust::Store LoadStore(win::Ini* iniOut = nullptr) {
    trust::Store st;
    win::Ini ini = win::LoadIni(IniPath());
    uint8_t r[32];
    if (FromHex(ini["root"], r, 32)) st.SetRoot(r);
    st.Load(ReadAll(CertsPath()));
    if (iniOut) *iniOut = ini;
    return st;
}

// Merges `st` into the file (another process may have added certificates meanwhile).
void SaveStore(const trust::Store& st) {
    trust::Store disk;
    if (st.HasRoot()) disk.SetRoot(st.Root());
    std::string before = ReadAll(CertsPath());
    disk.Load(before);
    for (auto& c : st.All()) disk.Add(c);
    for (auto& r : st.Revokes()) disk.AddRevoke(r);
    disk.Prune();  // entries nobody the root certified has signed are just ballast
    std::string after = disk.Save();
    if (after != before || GetFileAttributesW(CertsPath().c_str()) == INVALID_FILE_ATTRIBUTES) WriteAll(CertsPath(), after);
}

std::string CertNote(const trust::Cert& c) { return "cert-" + std::to_string(c.role) + "-" + Hex(c.subject, 32) + "-" + Hex(c.issuer, 4); }
std::string ReqNote(uint8_t kind, const uint8_t subject[32]) { return "req-" + std::to_string(kind) + "-" + Hex(subject, 32); }

bool ProtectedSave(const std::wstring& path, const uint8_t* p, size_t n) {
    DATA_BLOB in{(DWORD)n, (BYTE*)p}, out{};
    if (!CryptProtectData(&in, L"RRC account root", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) return false;
    bool ok = WriteAll(path, std::string((char*)out.pbData, out.cbData));
    LocalFree(out.pbData);
    return ok;
}

uint8_t RoleOfKind(uint8_t kind) {
    return kind == KIND_FULL ? trust::ROLE_CONTROLLER : kind == KIND_OWS ? trust::ROLE_OWS_HOST : trust::ROLE_WEB;
}

bool Upload(const trust::Cert& c, std::wstring* err) { return gauth::PutNote(CertNote(c), c.Encode(), err); }

trust::Cert MakeCert(const Identity& issuer, const uint8_t subject[32], uint8_t role, const std::string& name) {
    trust::Cert c;
    memcpy(c.subject, subject, 32);
    c.role = role;
    memcpy(c.issuer, issuer.pk, 32);
    c.issued = (uint64_t)time(nullptr);
    c.name = name.substr(0, 255);
    auto m = c.Signed();
    issuer.Sign(m.data(), m.size(), c.sig);
    return c;
}

}  // namespace

bool Pinned() {
    std::lock_guard<std::mutex> lk(g_mu);
    uint8_t r[32];
    return FromHex(win::LoadIni(IniPath())["root"], r, 32);
}

bool Active() { return Pinned(); }

bool Valid(const uint8_t pk[32], uint8_t role) {
    std::lock_guard<std::mutex> lk(g_mu);
    return LoadStore().Valid(pk, role);
}

bool ValidHex(const std::string& pkHex, uint8_t role) {
    uint8_t pk[32];
    return pkHex.size() == 64 && FromHex(pkHex, pk, 32) && Valid(pk, role);
}

// The owner's root compiled into this build (win/google_config.h), if this PC is signed in to the owner's account.
static bool BakedRoot(uint8_t out[32]) {
    if (!*gauth::kTrustRoot || !FromHex(gauth::kTrustRoot, out, 32)) return false;
    auto acc = gauth::SignedIn();
    return acc.ok() && OwnerHash(acc.sub) == gauth::kTrustOwner;
}

std::string OwnerHash(const std::string& sub) {
    std::string m = "rrc-owner-v1" + sub;
    uint8_t h[32];
    Hash(m.data(), m.size(), h, 32);
    return Hex(h, 32);
}

bool Refresh(std::wstring* err) {
    std::lock_guard<std::mutex> lk0(g_refreshMu);
    {
        // Pin the root first (no network): only ever the one compiled in, never one read from Drive.
        std::lock_guard<std::mutex> lk(g_mu);
        win::Ini ini = win::LoadIni(IniPath());
        uint8_t baked[32];
        if (ini["root"].empty() && BakedRoot(baked)) {
            ini["root"] = Hex(baked, 32);
            win::SaveIni(IniPath(), ini);
            FLOG("trust: signed control on (the owner's account root is built in)");
        }
    }
    std::vector<gauth::Note> notes;
    if (!gauth::ListNotes("cert-", &notes, err)) return false;
    std::vector<gauth::Note> more;
    if (gauth::ListNotes("revoke-", &more, err)) notes.insert(notes.end(), more.begin(), more.end());

    std::lock_guard<std::mutex> lk(g_mu);
    win::Ini ini;
    trust::Store st = LoadStore(&ini);
    st.Prune();
    size_t had = st.All().size() + st.Revokes().size();
    for (auto& n : notes) {
        if (n.name.compare(0, 5, "cert-") == 0) {
            trust::Cert c;
            if (trust::Cert::Decode(n.text, &c)) st.Add(c);
        } else {
            trust::Revoke r;
            if (trust::Revoke::Decode(n.text, &r)) st.AddRevoke(r);
        }
    }
    st.Prune();
    size_t have = st.All().size() + st.Revokes().size();
    if (have > had) {
        SaveStore(st);
        FLOG("trust: %zu new certificate(s) / revocation(s)", have - had);
    }
    // Our own request got its certificate: stop showing the code, tidy the request away.
    uint8_t subj[32];
    int kind = atoi(ini["req_kind"].c_str());
    if (kind && FromHex(ini["req_subject"], subj, 32) && st.Valid(subj, RoleOfKind((uint8_t)kind))) {
        ini.erase("req_code");
        ini.erase("req_kind");
        ini.erase("req_subject");
        win::SaveIni(IniPath(), ini);
        FLOG("trust: this device was approved");
        std::wstring e2;
        gauth::DeleteNote(ReqNote((uint8_t)kind, subj), &e2);
    }
    return true;
}

std::string Request(uint8_t kind, const uint8_t subject[32], const uint8_t host[32], const std::string& name, std::wstring* err) {
    uint8_t root[32];
    {
        std::lock_guard<std::mutex> lk(g_mu);
        if (!FromHex(win::LoadIni(IniPath())["root"], root, 32)) return "";  // signed control not on here
    }
    std::string code = trust::ApprovalCode(kind, subject, host, root);
    std::string text = "h=" + Hex(host, 32) + ";n=" + name;
    if (!gauth::PutNote(ReqNote(kind, subject), text, err)) return "";
    if (kind != KIND_WEB) {  // (a web request is made by a host on a browser's behalf; the browser shows its code)
        std::lock_guard<std::mutex> lk(g_mu);
        win::Ini ini = win::LoadIni(IniPath());
        ini["req_kind"] = std::to_string(kind);
        ini["req_subject"] = Hex(subject, 32);
        ini["req_code"] = code;
        win::SaveIni(IniPath(), ini);
    }
    return code;
}

std::string PendingCode() {
    std::lock_guard<std::mutex> lk(g_mu);
    return win::LoadIni(IniPath())["req_code"];
}

bool ListRequests(std::vector<Pending>* out, std::wstring* err) {
    out->clear();
    trust::Store st;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        st = LoadStore();
    }
    if (!st.HasRoot()) return true;
    std::vector<gauth::Note> notes;
    if (!gauth::ListNotes("req-", &notes, err)) return false;
    for (auto& n : notes) {
        Pending p;
        p.note = n.name;
        if (n.name.size() != 4 + 1 + 1 + 64) continue;
        p.kind = (uint8_t)(n.name[4] - '0');
        if (p.kind < KIND_FULL || p.kind > KIND_WEB || !FromHex(n.name.substr(6), p.subject, 32)) continue;
        size_t h = n.text.find("h="), nm = n.text.find(";n=");
        if (h != 0 || nm == std::string::npos || !FromHex(n.text.substr(2, nm - 2), p.host, 32)) continue;
        p.name = n.text.substr(nm + 3);
        if (st.Valid(p.subject, RoleOfKind(p.kind))) {  // already approved: just tidy up
            std::wstring e2;
            gauth::DeleteNote(n.name, &e2);
            continue;
        }
        p.code = trust::ApprovalCode(p.kind, p.subject, p.host, st.Root());
        if (p.kind == KIND_WEB) {
            std::string full = st.Name(p.host, trust::ROLE_FULL_HOST), ows = st.Name(p.host, trust::ROLE_OWS_HOST);
            if (!full.empty()) p.hostLabel = full;
            else if (!ows.empty()) p.hostLabel = ows + "（單純執行端）";
            else continue;  // a browser for a computer the account never approved: nothing to show
        }
        out->push_back(p);
    }
    return true;
}

bool Approve(const Pending& p, const Identity& approver, std::wstring* err) {
    trust::Store st;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        st = LoadStore();
    }
    if (!st.Valid(approver.pk, trust::ROLE_CONTROLLER)) {
        *err = L"這台電腦還不是已核准的控制端，不能核准別人";
        return false;
    }
    std::vector<trust::Cert> certs;
    certs.push_back(MakeCert(approver, p.subject, RoleOfKind(p.kind), p.name));
    static const uint8_t zero[32]{};
    if (p.kind == KIND_FULL && memcmp(p.host, zero, 32)) certs.push_back(MakeCert(approver, p.host, trust::ROLE_FULL_HOST, p.name));
    for (auto& c : certs) {
        if (!Upload(c, err)) return false;
        st.Add(c);
    }
    {
        std::lock_guard<std::mutex> lk(g_mu);
        SaveStore(st);
    }
    gauth::DeleteNote(p.note, err);
    FLOG("trust: approved '%s' (kind %d)", p.name.c_str(), p.kind);
    return true;
}

bool Reject(const Pending& p, std::wstring* err) {
    FLOG("trust: rejected '%s' (kind %d)", p.name.c_str(), p.kind);
    return gauth::DeleteNote(p.note, err);
}

bool InitRoot(const Identity& device, std::string* report) {
    std::wstring err;
    std::vector<gauth::Note> existing;
    if (!gauth::ListNotes("trust-root", &existing, &err)) { *report = "Drive: " + win::Utf8(err); return false; }
    for (auto& n : existing)
        if (n.name == "trust-root") { *report = "the account already has a root"; return false; }
    std::vector<gauth::DeviceEntry> devs;
    std::vector<gauth::HostEntry> hosts;
    if (!gauth::ListDevices(&devs, &err) || !gauth::ListHosts(&hosts, &err)) { *report = "Drive: " + win::Utf8(err); return false; }

    Identity root = Identity::Generate();
    if (!ProtectedSave(RootKeyPath(), root.seed, 32)) { *report = "cannot store the root key"; return false; }
    trust::RootNote note;
    memcpy(note.root, root.pk, 32);
    memcpy(note.signer, device.pk, 32);
    auto m = note.Signed();
    device.Sign(m.data(), m.size(), note.sig);

    trust::Store st;
    st.SetRoot(root.pk);
    std::string lines;
    for (auto& d : devs) {
        uint8_t pk[32];
        if (!FromHex(d.pkHex, pk, 32)) continue;
        auto c = MakeCert(root, pk, trust::ROLE_CONTROLLER, d.name);
        if (!Upload(c, &err)) { *report = "upload: " + win::Utf8(err); return false; }
        st.Add(c);
        lines += "  controller: " + d.name + " " + d.pkHex.substr(0, 8) + "\n";
    }
    for (auto& h : hosts) {
        uint8_t pk[32];
        if (!FromHex(h.identityHex, pk, 32)) continue;
        auto c = MakeCert(root, pk, trust::ROLE_FULL_HOST, h.name);
        if (!Upload(c, &err)) { *report = "upload: " + win::Utf8(err); return false; }
        st.Add(c);
        lines += "  computer:   " + h.name + " " + h.identityHex.substr(0, 8) + "\n";
    }
    if (!gauth::PutNote("trust-root", note.Encode(), &err)) { *report = "root note: " + win::Utf8(err); return false; }
    {
        std::lock_guard<std::mutex> lk(g_mu);
        win::Ini ini = win::LoadIni(IniPath());
        ini["root"] = Hex(root.pk, 32);
        win::SaveIni(IniPath(), ini);
        SaveStore(st);
    }
    Wipe(&root, sizeof root);
    auto acc = gauth::SignedIn();
    // The two lines to put into win/google_config.local.h (then rebuild) -- builds pin ONLY this root.
    *report = "\n#define RRC_TRUST_ROOT  \"" + Hex(note.root, 32) + "\"\n#define RRC_TRUST_OWNER \"" + OwnerHash(acc.sub) +
              "\"\ncertified:\n" + lines;
    return true;
}

std::string MyBundle(const uint8_t devicePk[32]) {
    std::lock_guard<std::mutex> lk(g_mu);
    return trust::MakeBundle(LoadStore(), devicePk);
}

bool AcceptBundle(const uint8_t pk[32], const std::string& bundle, bool pairing) {
    trust::Store theirs;
    if (!trust::ReadBundle(bundle, &theirs) || !theirs.Valid(pk, trust::ROLE_CONTROLLER)) return false;
    std::lock_guard<std::mutex> lk(g_mu);
    win::Ini ini;
    trust::Store st = LoadStore(&ini);
    if (!st.HasRoot()) {
        if (!pairing) return false;
        // The owner's builds carry their account root: pair only to that one (a leaked code is then harmless).
        uint8_t baked[32];
        if (*gauth::kTrustRoot && FromHex(gauth::kTrustRoot, baked, 32) && memcmp(baked, theirs.Root(), 32)) {
            FWARN("trust: pairing refused -- not the account this build belongs to");
            return false;
        }
        // First pairing of a one-way PC (the connection code was proven): this account's root from now on.
        ini["root"] = Hex(theirs.Root(), 32);
        ini["paired_by"] = theirs.Name(pk, trust::ROLE_CONTROLLER);
        win::SaveIni(IniPath(), ini);
        st.SetRoot(theirs.Root());
        FLOG("trust: paired -- the account root %s... is pinned", Hex(theirs.Root(), 4).c_str());
    } else if (memcmp(st.Root(), theirs.Root(), 32)) {
        return false;  // another account
    }
    size_t added = 0;
    for (auto& c : theirs.All()) added += st.Add(c) ? 1 : 0;
    for (auto& r : theirs.Revokes()) added += st.AddRevoke(r) ? 1 : 0;
    if (added) SaveStore(st);
    return st.Valid(pk, trust::ROLE_CONTROLLER);
}

std::string PairedBy() {
    std::lock_guard<std::mutex> lk(g_mu);
    return win::LoadIni(IniPath())["paired_by"];
}

void ResetPairing() {
    std::lock_guard<std::mutex> lk(g_mu);
    win::Ini ini = win::LoadIni(IniPath());
    ini.erase("root");
    ini.erase("paired_by");
    win::SaveIni(IniPath(), ini);
    DeleteFileW(CertsPath().c_str());
    FLOG("trust: pairing reset (no account root any more)");
}

void WebSubject(const std::string& token, const uint8_t hostPk[32], uint8_t out[32]) {
    std::string m = "rrc-web-v1" + std::string((const char*)hostPk, 32) + token;
    Hash(m.data(), m.size(), out, 32);
}

}  // namespace flux::trustsync
