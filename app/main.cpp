// RRC.exe (Ruo Remote Control) entry point.
//   Flux.exe                 launcher / remote sessions (default)
//   Flux.exe --background    share this PC without a window (auto-start task)
//   Flux.exe --host          share this PC with a console window (debugging)
//   Flux.exe --install       (elevated) install for this user: auto-share at logon, firewall, shortcuts
//   Flux.exe --uninstall     (elevated) remove all of that
#include "app.h"
#include "../win/winutil.h"
#include "../win/ghupdate.h"
#include "../win/googleauth.h"
#include "../win/trustsync.h"
#include "../host/secureinput.h"
#include "../core/crypto.h"
#include "../core/platform.h"
#include <shellapi.h>
#include <cwchar>

const char* kFluxVersion = "0.9.55";

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int role = 0;  // 0 client, 1 host, 2 install, 3 uninstall
    for (int i = 1; i < argc; i++) {
        if (!wcscmp(argv[i], L"--background") || !wcscmp(argv[i], L"--host")) role = 1;
        if (!wcscmp(argv[i], L"--install")) role = 2;
        if (!wcscmp(argv[i], L"--uninstall")) role = 3;
        if (!wcscmp(argv[i], L"--probe") && i + 1 < argc) role = 4;
        if (!wcscmp(argv[i], L"--sysmon-test")) role = 5;
        if (!wcscmp(argv[i], L"--probe-input") && i + 1 < argc) role = 7;
        if (!wcscmp(argv[i], L"--resmon-shot") && i + 1 < argc) role = 6;
        if (!wcscmp(argv[i], L"--gh-test") && i + 1 < argc) role = 8;
        if (!wcscmp(argv[i], L"--google-test")) role = 9;
        if (!wcscmp(argv[i], L"--secure-input-svc")) role = 10;
        if (!wcscmp(argv[i], L"--secure-input-helper")) role = 11;
        if (!wcscmp(argv[i], L"--trust-init")) role = 12;
        if (!wcscmp(argv[i], L"--forge-test") && i + 1 < argc) role = 13;
    }
#ifdef RRC_OWS
    if (role != 1 && role != 2 && role != 3 && role != 10 && role != 11) role = 0;  // a one-way PC has no tools
    if (role == 0 || role == 1 || role == 2) OwsFreshIdentity();  // (not for the SYSTEM service roles)
#endif
    int rc;
    switch (role) {
    case 1: rc = HostMain(argc, argv); break;
    case 2: rc = InstallMain(false); break;
    case 3: rc = InstallMain(true); break;
#ifndef RRC_OWS
    case 4: {
        int at = 1;
        while (wcscmp(argv[at], L"--probe")) at++;
        rc = ProbeMain(argv[at + 1], at + 2 < argc ? _wtoi(argv[at + 2]) : 20);
        break;
    }
    case 5: rc = SysmonTestMain(); break;
    case 7: rc = ProbeInputMain(argv[argc - 1]); break;
#endif
    case 10: rc = flux::RunSecureInputServiceMain(); break;
    case 11: rc = flux::RunSecureInputHelperMain(); break;
#ifndef RRC_OWS
    case 6: rc = ResmonShotMain(argv[argc - 1]); break;
    case 13: {  // --forge-test <ip>: what a tampered one-way PC could do -- put a fresh key into the account's Drive
                //   device list (no certificate) and try to connect. A host with signed control must refuse it.
        flux::win::InitLogging("forge-test", false);
        flux::NetInit();
        uint8_t seed[32];
        flux::RandomBytes(seed, 32);
        auto id = flux::Identity::FromSeed(seed);
        std::string pk = flux::Hex(id.pk, 32);
        std::wstring err;
        if (!flux::gauth::RegisterDevice(pk, "forge-test", &err)) {
            FLOG("forge-test: could not register the fake key: %s", flux::win::Utf8(err).c_str());
            rc = 1;
            break;
        }
        FLOG("forge-test: fake key %s... registered in Drive; connecting", pk.substr(0, 8).c_str());
        SetEnvironmentVariableA("RRC_PROBE_SEED", flux::Hex(seed, 32).c_str());
        int prc = ProbeMain(argv[argc - 1], 6);
        SetEnvironmentVariableA("RRC_PROBE_SEED", nullptr);
        bool removed = flux::gauth::RemoveDevice(pk, &err);
        FLOG("forge-test: probe %s; fake key removed from Drive: %s", prc == 0 ? "CONNECTED (BAD)" : "refused (good)", removed ? "yes" : "NO");
        rc = prc == 0 ? 1 : 0;
        break;
    }
    case 12: {  // --trust-init: one-time creation of the account root on the owner's main PC (core/trust.h)
        flux::win::InitLogging("trust-init", false);
        flux::NetInit();
        flux::win::Ini ini = flux::win::LoadIni(flux::win::AppDataDir() + L"\\client.ini");
        uint8_t seed[32];
        std::string report;
        if (!flux::gauth::SignedIn().ok() || !flux::FromHex(ini["identity"], seed, 32)) {
            FLOG("trust-init: this PC must be signed in to Google and have a device key");
            rc = 1;
            break;
        }
        auto dev = flux::Identity::FromSeed(seed);
        bool ok = flux::trustsync::InitRoot(dev, &report);
        FLOG("trust-init: %s\n%s", ok ? "OK" : "FAILED", report.c_str());
        rc = ok ? 0 : 1;
        break;
    }
    case 9: {  // --google-test [signin]: sign in (if needed), exercise the Drive device list, register this PC
        flux::NetInit();
        bool doSignin = false;
        for (int i = 1; i < argc; i++) if (!wcscmp(argv[i], L"signin")) doSignin = true;
        std::wstring err;
        auto acc = flux::gauth::SignedIn();
        if (doSignin || !acc.ok()) acc = flux::gauth::SignIn(&err);
        if (!acc.ok()) { FLOG("google-test: sign-in failed: %s", flux::win::Utf8(err).c_str()); rc = 1; break; }
        FLOG("google-test: account sub=%s email=%s", acc.sub.c_str(), acc.email.c_str());
        // round trip with a throw-away device entry: register, see it listed, remove it, see it gone
        const std::string fake(64, 'a');
        auto has = [&](bool* ok) {
            std::vector<flux::gauth::DeviceEntry> d;
            std::wstring e;
            *ok = flux::gauth::ListDevices(&d, &e);
            if (!*ok) FLOG("google-test: list failed: %s", flux::win::Utf8(e).c_str());
            for (auto& x : d) if (x.pkHex == fake) return true;
            return false;
        };
        bool ok = true;
        if (!flux::gauth::RegisterDevice(fake, "rrc-self-test", &err)) { FLOG("google-test: register failed: %s", flux::win::Utf8(err).c_str()); rc = 1; break; }
        bool listed = has(&ok);
        if (!flux::gauth::RemoveDevice(fake, &err)) { FLOG("google-test: remove failed: %s", flux::win::Utf8(err).c_str()); rc = 1; break; }
        bool gone = !has(&ok);
        FLOG("google-test: device list round trip: registered+listed=%s removed=%s", listed ? "yes" : "NO", gone ? "yes" : "NO");
        // this PC's real device key (the one in client.ini), so the account's hosts accept the CLI tools here too
        flux::win::Ini ini = flux::win::LoadIni(flux::win::AppDataDir() + L"\\client.ini");
        uint8_t seed[32];
        if (!flux::FromHex(ini["identity"], seed, 32)) {
            flux::RandomBytes(seed, 32);
            ini["identity"] = flux::Hex(seed, 32);
            flux::win::SaveIni(flux::win::AppDataDir() + L"\\client.ini", ini);
        }
        auto id = flux::Identity::FromSeed(seed);
        bool reg = flux::gauth::RegisterDevice(flux::Hex(id.pk, 32), ini["device_name"].empty() ? flux::win::ComputerName() : ini["device_name"], &err);
        FLOG("google-test: this PC's device key registered: %s %s", reg ? "yes" : "NO", flux::win::Utf8(err).c_str());
        rc = ok && listed && gone && reg ? 0 : 1;
        break;
    }
    case 8: {  // --gh-test <file>: GitHub update check + download (token: saved one, or env RRC_GH_TOKEN)
        std::string token = flux::win::gh::LoadToken();
        char env[512];
        if (GetEnvironmentVariableA("RRC_GH_TOKEN", env, sizeof env)) token = env;
        flux::win::gh::Release r;
        std::wstring err;
        bool ok = flux::win::gh::Latest(token, &r, &err) && flux::win::gh::Download(token, r, argv[argc - 1], &err);
        FLOG("gh-test: %s version %s asset %s %s", ok ? "ok" : "FAILED", r.version.c_str(), r.assetUrl.c_str(),
             flux::win::Utf8(err).c_str());
        rc = ok ? 0 : 1;
        break;
    }
#endif
#ifdef RRC_OWS
    default: rc = OwsMain(inst); break;
#else
    default: rc = ClientMain(inst); break;
#endif
    }
    flux::win::FlushLogs();
    LocalFree(argv);
    return rc;
}
