#import "RRCAudio.h"
#import <AVFoundation/AVFoundation.h>
#include "AudioBuffer.h"
#include <opus.h>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>

namespace {
struct AudioState {
    std::mutex mutex;
    rrc::AudioBuffer buffer;
    OpusDecoder* decoder = nullptr;
    bool haveSequence = false;
    uint32_t sequence = 0;
    std::atomic<bool> accepting{false};
    std::atomic<unsigned> pending{0};
    std::atomic<uint64_t> generation{0};
    ~AudioState() { if (decoder) opus_decoder_destroy(decoder); }
    void Reset() {
        std::lock_guard<std::mutex> lock(mutex);
        buffer.Reset(); haveSequence = false;
        if (decoder) opus_decoder_ctl(decoder, OPUS_RESET_STATE);
    }
    void Decode(NSData* packet, uint64_t expectedGeneration) {
        std::lock_guard<std::mutex> lock(mutex);
        if (!accepting || generation != expectedGeneration || packet.length < 5) return;
        if (!decoder) {
            int error = 0;
            decoder = opus_decoder_create(48000, 2, &error);
            if (!decoder || error != OPUS_OK) return;
        }
        const uint8_t* p = static_cast<const uint8_t*>(packet.bytes);
        uint32_t seq = uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
        float pcm[480 * 2 * 6];
        if (haveSequence) {
            int32_t gap = static_cast<int32_t>(seq - sequence - 1);
            if (gap < 0) return;
            if (gap <= 3) {
                for (int32_t i = 0; i < gap; ++i) {
                    int got = opus_decode_float(decoder, nullptr, 0, pcm, 480, 0);
                    if (got > 0) buffer.Append(pcm, got);
                }
            } else {
                // Long silence / a stalled session: don't replay stale audio or old predictor state.
                buffer.Reset(); opus_decoder_ctl(decoder, OPUS_RESET_STATE);
            }
        }
        sequence = seq; haveSequence = true;
        int got = opus_decode_float(decoder, p + 4, static_cast<opus_int32>(packet.length - 4), pcm, 480 * 6, 0);
        if (got > 0) buffer.Append(pcm, got);
    }
};
}

@implementation RRCAudio {
    std::shared_ptr<AudioState> _state;
    dispatch_queue_t _decodeQueue;
    AVAudioEngine* _engine;
    AVAudioSourceNode* _source;
    BOOL _enabled, _active, _interrupted, _sessionOwned;
    NSArray<id>* _observers;
}

+ (instancetype)shared {
    static RRCAudio* shared;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ shared = [[RRCAudio alloc] init]; });
    return shared;
}

- (instancetype)init {
    if ((self = [super init])) {
        _state = std::make_shared<AudioState>();
        _decodeQueue = dispatch_queue_create("rrc.audio.decode", DISPATCH_QUEUE_SERIAL);
        _enabled = YES;
        __weak RRCAudio* weakSelf = self;
        NSNotificationCenter* nc = NSNotificationCenter.defaultCenter;
        id interruption = [nc addObserverForName:AVAudioSessionInterruptionNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* note) {
            RRCAudio* owner = weakSelf;
            if (!owner) return;
            BOOL began = [note.userInfo[AVAudioSessionInterruptionTypeKey] unsignedIntegerValue] == AVAudioSessionInterruptionTypeBegan;
            owner->_interrupted = began;
            [owner reconcile];
        }];
        id route = [nc addObserverForName:AVAudioSessionRouteChangeNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* note) {
            RRCAudio* owner = weakSelf;
            if (!owner) return;
            [owner stopEngine]; [owner reconcile];
        }];
        id reset = [nc addObserverForName:AVAudioSessionMediaServicesWereResetNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* note) {
            RRCAudio* owner = weakSelf;
            if (!owner) return;
            [owner stopEngine]; owner->_sessionOwned = NO; [owner reconcile];
        }];
        _observers = @[interruption, route, reset];
    }
    return self;
}

- (void)dealloc { for (id observer in _observers) [NSNotificationCenter.defaultCenter removeObserver:observer]; }

- (void)reset {
    ++_state->generation; // already queued packets belong to the old session / route
    _state->Reset();
}

- (void)setEnabled:(BOOL)enabled {
    NSAssert(NSThread.isMainThread, @"Audio lifecycle must run on the main thread");
    if (_enabled == enabled) return;
    _enabled = enabled; [self reconcile];
}

- (void)setActive:(BOOL)active {
    NSAssert(NSThread.isMainThread, @"Audio lifecycle must run on the main thread");
    if (_active == active) return;
    _active = active; [self reconcile];
}

- (void)stopEngine {
    _state->accepting = false;
    [_engine stop];
    _engine = nil; _source = nil;
    [self reset];
}

- (void)reconcile {
    if (!_enabled || !_active || _interrupted) {
        [self stopEngine];
        if (_sessionOwned) {
            [AVAudioSession.sharedInstance setActive:NO withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation error:nil];
            _sessionOwned = NO;
        }
        return;
    }
    if (_engine.isRunning) return;
    AVAudioSession* session = AVAudioSession.sharedInstance;
    NSError* error = nil;
    if (![session setCategory:AVAudioSessionCategoryPlayback mode:AVAudioSessionModeDefault options:0 error:&error] ||
        ![session setPreferredSampleRate:48000 error:&error] ||
        ![session setPreferredIOBufferDuration:0.01 error:&error] ||
        ![session setActive:YES error:&error]) {
        NSLog(@"[rrc] audio session: %@", error.localizedDescription);
        return;
    }
    _sessionOwned = YES;
    [self reset];
    auto state = _state;
    AVAudioFormat* format = [[AVAudioFormat alloc] initStandardFormatWithSampleRate:48000 channels:2];
    _source = [[AVAudioSourceNode alloc] initWithFormat:format renderBlock:^OSStatus(BOOL* isSilence, const AudioTimeStamp* timestamp, AVAudioFrameCount frames, AudioBufferList* output) {
        // No allocation or blocking lock on the real-time audio thread. Output format is planar float stereo.
        for (UInt32 i = 0; i < output->mNumberBuffers; ++i) memset(output->mBuffers[i].mData, 0, output->mBuffers[i].mDataByteSize);
        std::unique_lock<std::mutex> lock(state->mutex, std::try_to_lock);
        size_t count = 0;
        if (lock.owns_lock() && state->accepting && output->mNumberBuffers == 2) {
            count = state->buffer.Render(static_cast<float*>(output->mBuffers[0].mData),
                                         static_cast<float*>(output->mBuffers[1].mData), frames);
        }
        *isSilence = count == 0;
        return noErr;
    }];
    _engine = [[AVAudioEngine alloc] init];
    [_engine attachNode:_source];
    [_engine connect:_source to:_engine.mainMixerNode format:format];
    _state->accepting = true;
    if (![_engine startAndReturnError:&error]) {
        [self stopEngine];
        NSLog(@"[rrc] audio engine: %@", error.localizedDescription);
    }
}

- (void)submit:(const uint8_t*)bytes length:(size_t)length {
    auto state = _state;
    if (!state->accepting || length < 5 || length > 4096) return;
    if (state->pending.fetch_add(1) >= 12) { --state->pending; return; }
    uint64_t generation = state->generation;
    NSData* packet = [NSData dataWithBytes:bytes length:length];
    dispatch_async(_decodeQueue, ^{ state->Decode(packet, generation); --state->pending; });
}
@end
