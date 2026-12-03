#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
// A nil body checks notification settings without posting.
NSString * _Nullable SEPCheckSignatureNotification(NSString *bundleID, NSString * _Nullable body);
NS_ASSUME_NONNULL_END
