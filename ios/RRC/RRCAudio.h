#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
/// Main-thread lifecycle; packet submission is safe from the core's network thread.
@interface RRCAudio : NSObject
+ (instancetype)shared;
- (void)setEnabled:(BOOL)enabled;
- (void)setActive:(BOOL)active;
- (void)reset;
- (void)submit:(const uint8_t *)bytes length:(size_t)length;
@end
NS_ASSUME_NONNULL_END
