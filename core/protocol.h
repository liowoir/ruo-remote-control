// Flux wire protocol v1. Shared verbatim by the Windows host, Windows client and Android client.
// All integers little-endian. Every UDP datagram starts with a one-byte packet type.
#pragma once
#include <cstddef>
#include <cstdint>

namespace flux::proto {

constexpr uint8_t kVersion = 1;
constexpr uint16_t kHostPort = 47900;    // host UDP port (also LAN discovery)
constexpr uint16_t kServerPort = 47800;  // signaling / relay server
constexpr size_t kMaxDatagram = 1400;
constexpr size_t kMtuBudget = 1200;      // every datagram we build stays under this (relay adds 5)

// ---------------------------------------------------------------- outer packet types
enum : uint8_t {
    PKT_SIGNAL = 0x01,          // "k=v k=v" text, peer <-> signaling server
    PKT_PUNCH = 0x02,           // [u32 session][u8 0=ping 1=pong]
    PKT_RELAY = 0x03,           // [u32 session][inner datagram], forwarded by the server
    PKT_DISCOVER = 0x04,        // ["FLX1"]                                   LAN broadcast from clients
    PKT_DISCOVER_REPLY = 0x05,  // ["FLX1"][u16 port][str8 hostId][str8 name][32 identity pub][str8 version (0.6.6+)][u8 kind 0=PC 1=phone (0.9.31+)]
    PKT_HELLO = 0x10,           // [ver][32 eph pub][16 nonce][32 identity pub][str8 device name]
    PKT_HELLO_ACK = 0x11,       // [ver][u32 connId][32 eph pub][16 nonce][32 identity pub][u8 pairedAlready][16 pw salt][64 sig]
    PKT_REJECT = 0x12,          // [u8 RejectReason]
    PKT_SEALED = 0x20,          // [u32 connId][u64 ctr][ciphertext][16 mac]   AD = first 13 bytes
};
constexpr uint8_t kMagic[4] = {'F', 'L', 'X', '1'};

enum RejectReason : uint8_t { REJ_BUSY = 1, REJ_VERSION = 2, REJ_AUTH = 3, REJ_RATE = 4, REJ_DENIED = 5,
                                 REJ_ACCOUNT = 6 /* host is bound to a Google account; this device isn't one of its devices */,
                                 REJ_DEVICE_KIND = 7 /* host has connections from this kind of device (PC / phone-tablet) turned off */ };
// What the client is, sent as the last field of MSG_AUTH: hosts can allow PCs and phones/tablets separately.
enum DeviceKind : uint8_t { DEVICE_PC = 0, DEVICE_MOBILE = 1 };

// Handshake: shared = X25519(eph); T = BLAKE2b("flux-hs-v1" | HELLO body | HELLO_ACK body without sig).
// The host signs T with its long-term EdDSA identity (clients pin it per host).
// keys = BLAKE2b_keyed(shared, "flux-keys-v1" | T) -> 64 bytes: client->host key, host->client key.
// The client then proves itself on the CONTROL stream with MSG_AUTH (device signature, plus a
// password proof the first time); the host remembers paired device keys.

constexpr size_t kSealOverhead = 1 + 4 + 8 + 16;

// ---------------------------------------------------------------- channels inside PKT_SEALED
enum : uint8_t {
    CH_VIDEO = 1,     // VideoShardHeader + shard bytes
    CH_AUDIO = 2,     // [u32 seq][u64 captureUs][codec payload]           (reserved, audio on hold)
    CH_STREAM = 3,    // [u8 stream][u32 seq][u8 flags 1=first 2=last][payload]
    CH_ACK = 4,       // [u8 stream][u32 next expected][u64 sack bitmap: bit i = next+1+i]
    CH_PING = 5,      // [u64 senderUs]
    CH_PONG = 6,      // [u64 echoedUs][u64 responderUs]
    CH_FEEDBACK = 7,  // c->h, every 100 ms: Feedback
    CH_LOSS = 8,      // c->h [u32 first lost frame]  repeated until recovered
    CH_FAST = 9,      // unreliable latest-wins input/cursor: [u8 FastKind][...]
};

enum FastKind : uint8_t {
    FAST_GAMEPAD = 1,  // c->h [u8 pad][u32 seq][u16 buttons(XInput)][u8 lt][u8 rt][s16 lx][s16 ly][s16 rx][s16 ry]
    FAST_CURSOR = 2,   // h->c [u16 x][u16 y][u8 visible]  normalized 0..65535 over the streamed display
    FAST_AUDIO = 3,    // h->c [u32 seq][Opus packet: 10 ms, 48 kHz stereo]  what the host is playing
};

enum Stream : uint8_t { STREAM_CONTROL = 0, STREAM_BULK = 1, kStreamCount = 2 };

// Video shard header (28 bytes). A frame is cut into blocks of k data + m Reed-Solomon parity shards.
struct VideoShardHeader {
    uint32_t frameId;
    uint32_t frameLen;     // whole access unit
    uint8_t block, blocks; // which FEC block of the frame
    uint8_t shard;         // 0..k-1 data, k..k+m-1 parity
    uint8_t k, m;
    uint8_t flags;         // VideoFlags
    uint16_t shardSize;    // all shards of this block have this size (last data shard zero padded)
    uint32_t recoverFrom;  // with VF_RECOVERY: references nothing at or after this frame
    uint64_t captureUs;    // host clock, for latency measurement
};
constexpr size_t kVideoHdr = 28;
constexpr size_t kMaxShard = kMtuBudget - kSealOverhead - 1 - kVideoHdr - 5;  // 1137
enum VideoFlags : uint8_t { VF_KEY = 1, VF_RECOVERY = 2, VF_HEVC = 0x10 };

struct Feedback {
    uint32_t lastFrame;      // newest frame fully received
    uint32_t shardsExpected; // in the interval
    uint32_t shardsLost;
    uint16_t framesDropped;  // unrecoverable
    uint32_t bytesRecv;
    int32_t queueDelayUs;    // one-way delay above the recent minimum (bufferbloat signal)
    uint16_t decodeUs, intervalMs;
};
constexpr size_t kFeedbackSize = 4 + 4 + 4 + 2 + 4 + 4 + 2 + 2;

// ---------------------------------------------------------------- CONTROL stream messages [u16 type][...]
enum : uint16_t {
    MSG_AUTH = 1,           // c->h [u8 method 1=device 2=password][64 device sig over "flux-auth"|T]
                            //      [32 pw proof if method 2][u8 remember][Caps ... u32 minKbps][u8 DeviceKind]
    MSG_AUTH_RESULT = 2,    // h->c [u8 ok][u8 RejectReason][u8 paired]
    MSG_CONFIG = 3,         // h->c [u8 codec 0=h264 1=hevc][u16 w][u16 h][u16 fps][u8 display][u8 displayCount]
                            //      displayCount x ([u16 w][u16 h][str8 name])
    MSG_BYE = 4,
    MSG_KEY = 10,           // c->h [u16 scancode][u8 flags 1=down 2=extended]
    MSG_MOUSE_BTN = 11,     // c->h [u8 button 1=L 2=R 3=M 4=X1 5=X2][u8 down]
    MSG_MOUSE_ABS = 12,     // c->h [u16 x][u16 y]  normalized 0..65535
    MSG_MOUSE_REL = 13,     // c->h [s16 dx][s16 dy]
    MSG_WHEEL = 14,         // c->h [s16 vertical][s16 horizontal]  120 = one notch
    MSG_TEXT = 15,          // c->h utf8 text typed on a soft keyboard
    MSG_GAMEPAD_ATTACH = 16,// c->h [u8 pad][u8 attached]
    MSG_TOUCH = 17,         // c->h [u8 pointer][u8 action 0=down 1=move 2=up][u16 x][u16 y]  normalized 0..65535 (phone hosts)
    MSG_PHONE_KEY = 18,     // c->h [u8 PhoneKey] navigation / system action on a phone host
    MSG_PHONE_INFO = 19,    // h->c [u8 flags bit0=input service ready][str8 foreground app package]  (phone hosts)
    MSG_CURSOR_SHAPE = 20,  // h->c [u32 id][u8 kind 1=mono 2=color 3=masked][u16 w][u16 h][u16 pitch][u16 hotX][u16 hotY][bits]
    MSG_CURSOR_USE = 21,    // h->c [u32 id]   switch to an already-sent shape
    MSG_SET_DISPLAY = 30,   // c->h [u8 display]
    MSG_CTRL_ALT_DEL = 42,  // c->h  press Ctrl+Alt+Del on the host (SendSAS through the SYSTEM secure-input service)
    MSG_HOST_ACTION = 43,   // c->h [u8 HostAction]  rescue actions done by the host itself (work even if keys don't get through)
    MSG_ACTION_RESULT = 44, // h->c [str16 message]  what MSG_HOST_ACTION did (shown as a toast)
    MSG_SET_QUALITY = 31,   // c->h [u32 maxKbps][u16 fps][u16 maxW][u16 maxH][u8 mode][u8 flags][u8 codecPref][u32 minKbps]  (live change)
    MSG_HOST_STATS = 32,    // h->c [u32 kbps][u16 encodeUs][u8 fecPercent]
    MSG_HOST_INFO = 33,     // h->c [str8 version][u8 remoteUpdateAllowed]
    MSG_HOST_STALL = 41,    // h->c [u32 ms][u8 kind 0=the whole PC did not run RRC 1=stream loop stuck]  sent after the stall ends
    MSG_INPUT_MODE = 40,  // h->c [u8 slow]  1 = this PC slows injected input (mouse-hooking program): client sends moves <=250 Hz
    MSG_GET_LOGS = 39,      // c->h  "send me your recent logs / crash dumps" (BULK push back; remote diagnosis)
    MSG_REQUEST_UPDATE = 38,// c->h  "send me your RRC.exe" (BULK mode 2 back to the client: 檢查更新 pulls a newer version)
    MSG_STATS_SUB = 35,     // c->h [u8 level 0=off 1=summary 2=summary+processes]  resource monitor (sysstats.h)
    MSG_STATS = 36,         // h->c SysSummary, every second while subscribed
    MSG_STATS_DETAIL = 37,  // h->c SysDetail, every 2 s at level 2
    MSG_UPDATE_STATUS = 34, // h->c [u8 0=downloading 1=installing 2=failed][str16 message]
};

// Caps appended to MSG_AUTH: [u8 codecs bit0=h264 bit1=hevc][u16 maxW][u16 maxH][u16 fps][u32 maxKbps]
//                            optional: [u8 mode][u8 flags][u8 codecPref]
enum : uint8_t { CODEC_H264 = 1, CODEC_HEVC = 2 };
// Quality mode: what the encoder favours.
enum : uint8_t { MODE_LOW_LATENCY = 0, MODE_BALANCED = 1, MODE_QUALITY = 2 };
enum : uint8_t { QF_FIXED_BITRATE = 1,  // flags: don't adapt, always use maxKbps
                 QF_NO_VIDEO = 2,      // transfer-only connection (file send): no capture, no video
                 QF_NO_AUDIO = 4,      // don't send the host's sound
                 QF_KEEP_AWAKE = 8,    // keep the host's screen from locking/sleeping while this client is connected
                 QF_MUTE_HOST = 16 };  // silence the host's own speakers while this client listens (it still gets the sound)
// MSG_HOST_ACTION values
enum : uint8_t { HA_TASK_MANAGER = 1, HA_KILL_FOREGROUND = 2 };
// MSG_PHONE_KEY values
enum : uint8_t { PK_BACK = 1, PK_HOME = 2, PK_RECENTS = 3, PK_NOTIFICATIONS = 4, PK_QUICK_SETTINGS = 5, PK_POWER_MENU = 6,
                 PK_LOCK = 7, PK_VOL_UP = 8, PK_VOL_DOWN = 9, PK_MUTE = 10 };
enum : uint8_t { PREF_AUTO = 0, PREF_H264 = 1, PREF_HEVC = 2 };

// ---------------------------------------------------------------- BULK stream messages [u16 type][...]
enum : uint16_t {
    BULK_CLIP_TEXT = 1,   // [u32 clipId][utf8]
    BULK_CLIP_FILES = 2,  // [u32 clipId][u8 mode 0=clipboard(lazy) 1=push(auto-download) 2=app update][u16 count]
                          //   count x ([u64 size][u64 mtime unix s][u8 isDir][str16 relative path, '/' separated])
    BULK_FILE_GET = 3,    // [u32 clipId][u32 index][u64 offset][u32 length]   receiver pulls
    BULK_FILE_DATA = 4,   // [u32 clipId][u32 index][u64 offset][bytes]
    BULK_FILE_ERROR = 5,  // [u32 clipId][u32 index][u8 code]
    BULK_FILE_DONE = 6,   // [u32 clipId] receiver finished a push (sender can forget it)
    BULK_FILE_CANCEL = 7, // [u32 clipId][u32 index] drop queued GETs for this file (receiver seeked)
};
constexpr size_t kFileChunk = 60 * 1024;  // FILE_DATA payload size

}  // namespace flux::proto
