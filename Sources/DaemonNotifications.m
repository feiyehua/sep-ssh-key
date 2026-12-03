#import "DaemonNotifications.h"
#import <UserNotifications/UserNotifications.h>

@interface UNUserNotificationCenter (DaemonNotifications)
- (instancetype)initWithBundleIdentifier:(NSString *)bundleIdentifier;
@end

NSString *SEPCheckSignatureNotification(NSString *bundleID, NSString *body) {
    if (![UNUserNotificationCenter instancesRespondToSelector:@selector(initWithBundleIdentifier:)]) {
        return @"This iOS version does not support daemon notifications.";
    }
    UNUserNotificationCenter *center = [[UNUserNotificationCenter alloc] initWithBundleIdentifier:bundleID];
    if (!center) return @"Could not open the app's notification service.";

    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC);
    __block NSString *failure = nil;
    [center getNotificationSettingsWithCompletionHandler:^(UNNotificationSettings *settings) {
        if (dispatch_time(DISPATCH_TIME_NOW, 0) >= deadline) return;
        if (!settings) {
            failure = @"iOS returned no notification settings for SEP SSH Agent.";
        } else if (settings.authorizationStatus == UNAuthorizationStatusNotDetermined) {
            failure = @"iOS has no notification authorization for SEP SSH Agent. Request it from the app.";
        } else if (settings.authorizationStatus != UNAuthorizationStatusAuthorized) {
            failure = [NSString stringWithFormat:@"Notifications are not fully authorized (status %ld).", (long)settings.authorizationStatus];
        } else if (settings.alertSetting != UNNotificationSettingEnabled) {
            failure = @"Notifications are authorized, but alerts are not enabled.";
        } else if (settings.timeSensitiveSetting == UNNotificationSettingNotSupported) {
            failure = @"Notifications are authorized, but iOS does not expose Time Sensitive Alerts for this app registration.";
        } else if (settings.timeSensitiveSetting != UNNotificationSettingEnabled) {
            failure = @"Notifications are authorized, but Time Sensitive Alerts are off.";
        }
        if (failure || !body) {
            dispatch_semaphore_signal(done);
            return;
        }

        UNMutableNotificationContent *content = [UNMutableNotificationContent new];
        content.title = @"SSH signature without verification";
        content.body = body;
        content.interruptionLevel = UNNotificationInterruptionLevelTimeSensitive;
        content.sound = [UNNotificationSound defaultSound];
        UNNotificationRequest *request = [UNNotificationRequest requestWithIdentifier:NSUUID.UUID.UUIDString
                                                                               content:content trigger:nil];
        [center addNotificationRequest:request withCompletionHandler:^(NSError *error) {
            if (error) failure = [NSString stringWithFormat:@"Notification rejected: %@ (%@ %ld)",
                                  error.localizedDescription, error.domain, (long)error.code];
            dispatch_semaphore_signal(done);
        }];
    }];
    if (dispatch_semaphore_wait(done, deadline) != 0) return @"The notification service timed out.";
    return failure;
}
