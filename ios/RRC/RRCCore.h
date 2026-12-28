// Objective-C surface of the shared C++ core (core/) + VideoToolbox decoding, for the Swift UI.
// Mirrors android/.../flux_jni.cpp. All delegate callbacks arrive on the main queue.
#import <AVFoundation/AVFoundation.h>
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// ClientState / FailReason values from core/client.h
typedef NS_ENUM(NSInteger, RRCState) {
    RRCStateIdle = 0, RRCStateContacting, RRCStatePunching, RRCStateHandshaking, RRCStateAuthenticating,
    RRCStateConnected, RRCStateFailed, RRCStateClosed
};
static const NSInteger RRCFailPasswordRequired = 4, RRCFailWrongPassword = 5, RRCFailHostKeyChanged = 6,
                       RRCFailAccountRejected = 12, RRCFailDeviceKindOff = 13;

@protocol RRCCoreDelegate <NSObject>
- (void)rrcState:(NSInteger)state reason:(NSInteger)reason text:(NSString *)text;
- (void)rrcDiscoveredHostId:(NSString *)hostId name:(NSString *)name address:(NSString *)address identity:(NSData *)identity;
- (void)rrcHostKey:(NSData *)key;
- (void)rrcConfigWidth:(NSInteger)width height:(NSInteger)height display:(NSInteger)display displayCount:(NSInteger)count;
- (void)rrcCursorX:(NSInteger)x y:(NSInteger)y visible:(BOOL)visible;  // normalized 0..65535
- (void)rrcCursorImage:(CGImageRef)image hotX:(NSInteger)hotX hotY:(NSInteger)hotY;
- (void)rrcClipText:(NSString *)text;
@end

@interface RRCCore : NSObject
+ (void)setDelegate:(nullable id<RRCCoreDelegate>)delegate;
+ (NSData *)publicKeyForSeed:(NSData *)seed;
+ (BOOL)hevcSupported;
+ (BOOL)startWithSeed:(NSData *)seed deviceName:(NSString *)name server:(NSString *)server
             maxWidth:(NSInteger)w maxHeight:(NSInteger)h fps:(NSInteger)fps maxKbps:(NSInteger)kbps;
+ (void)setQualityWidth:(NSInteger)width height:(NSInteger)height fps:(NSInteger)fps
                maxKbps:(NSInteger)maxKbps minKbps:(NSInteger)minKbps mode:(NSInteger)mode
                  codec:(NSInteger)codec flags:(NSInteger)flags
    NS_SWIFT_NAME(setQualityWidth(_:height:fps:maxKbps:minKbps:mode:codec:flags:));
+ (void)setPlaybackActive:(BOOL)active;
+ (void)refresh;
+ (void)discover;
+ (void)connectHostId:(NSString *)hostId direct:(NSString *)direct password:(NSString *)password
             remember:(BOOL)remember pinnedKey:(nullable NSData *)pinnedKey hints:(NSArray<NSString *> *)hints
    NS_SWIFT_NAME(connect(hostId:direct:password:remember:pinnedKey:hints:));  // hints: more addresses to try for an ID
+ (void)disconnect;
+ (void)setDisplayLayer:(nullable AVSampleBufferDisplayLayer *)layer;

+ (void)key:(NSInteger)scancode extended:(BOOL)extended down:(BOOL)down;
+ (void)text:(NSString *)text;
+ (void)mouseAbsX:(NSInteger)x y:(NSInteger)y;  // normalized 0..65535 over the streamed display
+ (void)mouseRelX:(NSInteger)dx y:(NSInteger)dy;
+ (void)mouseButton:(NSInteger)button down:(BOOL)down;  // 1 left 2 right 3 middle
+ (void)wheelVertical:(NSInteger)vertical horizontal:(NSInteger)horizontal;  // 120 = one notch
+ (void)setDisplay:(NSInteger)index;
+ (void)ctrlAltDel;

// Signed control (core/trust.h). root / subject: hex keys; cache: "c <certificate>" / "v <revocation>" lines.
+ (NSString *)mergeTrustWithRoot:(NSString *)root cache:(NSString *)cache NS_SWIFT_NAME(mergeTrust(root:cache:));
+ (BOOL)trustedWithRoot:(NSString *)root cache:(NSString *)cache subject:(NSString *)subject role:(NSInteger)role
    NS_SWIFT_NAME(isTrusted(root:cache:subject:role:));
+ (NSString *)approvalCodeWithSubject:(NSString *)subject root:(NSString *)root NS_SWIFT_NAME(approvalCode(subject:root:));
+ (NSString *)ownerHashOfAccount:(NSString *)sub NS_SWIFT_NAME(ownerHash(_:));
+ (void)useBundleWithRoot:(NSString *)root cache:(NSString *)cache subject:(NSString *)subject
    NS_SWIFT_NAME(useBundle(root:cache:subject:));  // main queue; used by the next connection
+ (NSArray<NSString *> *)localAddresses;  // this device's IPv4 networks, "ip/mask" as decimal host-order numbers
+ (void)gamepadAttach:(NSInteger)pad attached:(BOOL)attached;
+ (void)gamepad:(NSInteger)pad buttons:(NSInteger)buttons lt:(NSInteger)lt rt:(NSInteger)rt
             lx:(NSInteger)lx ly:(NSInteger)ly rx:(NSInteger)rx ry:(NSInteger)ry;
+ (void)offerText:(NSString *)text;
+ (NSArray<NSNumber *> *)stats;  // fps, Mbps, rtt ms, loss %, relayed (0/1)

// One-shot loopback HTTP listener for the Google sign-in redirect (like the PC app). ready(port) fires once listening;
// done(requestLine) gets the browser's "GET /?code=... HTTP/1.1" (or nil after the timeout). Both on the main queue.
+ (void)loopbackOnceWithTimeout:(NSTimeInterval)timeout
                          ready:(void (^)(NSInteger port))ready
                           done:(void (^)(NSString *_Nullable requestLine))done;
@end

NS_ASSUME_NONNULL_END
