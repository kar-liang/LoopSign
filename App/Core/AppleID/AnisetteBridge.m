#import "AnisetteBridge.h"
#import <objc/message.h>
#import <objc/runtime.h>
#import <dlfcn.h>

static NSString * const LSErrorDomain = @"LoopSignAnisette";

static NSError *LSMakeError(NSInteger code, NSString *message) {
    return [NSError errorWithDomain:LSErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: message}];
}

static NSString * _Nullable LSStringValue(id _Nullable value) {
    if (value == nil) { return nil; }
    if ([value isKindOfClass:[NSString class]]) { return (NSString *)value; }
    if ([value isKindOfClass:[NSData class]]) { return [(NSData *)value base64EncodedStringWithOptions:0]; }
    if ([value isKindOfClass:[NSNumber class]]) { return [(NSNumber *)value stringValue]; }
    if ([value isKindOfClass:[NSUUID class]]) { return [(NSUUID *)value UUIDString]; }
    return nil;
}

static id _Nullable LSSafeValue(id object, NSString *key) {
    @try {
        return [object valueForKey:key];
    } @catch (__unused NSException *exception) {
        return nil;
    }
}

NSDictionary<NSString *, NSString *> * _Nullable LSAnisetteFetchOnDevice(NSError **error) {
    static dispatch_once_t onceToken;
    static BOOL authKitLoaded = NO;
    dispatch_once(&onceToken, ^{
        authKitLoaded = dlopen("/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit", RTLD_NOW) != NULL;
    });

    if (!authKitLoaded) {
        if (error) { *error = LSMakeError(-1000, @"无法加载 AuthKit 私有框架。"); }
        return nil;
    }

    Class controllerClass = NSClassFromString(@"AKAnisetteProvisioningController");
    if (controllerClass == Nil) {
        if (error) { *error = LSMakeError(-1001, @"当前系统没有 AKAnisetteProvisioningController。"); }
        return nil;
    }

    id controller = ((id (*)(id, SEL))objc_msgSend)(((id (*)(id, SEL))objc_msgSend)((id)controllerClass, sel_registerName("alloc")),
                                                    sel_registerName("init"));
    if (controller == nil) {
        if (error) { *error = LSMakeError(-1002, @"无法创建 AKAnisetteProvisioningController。"); }
        return nil;
    }

    id anisetteData = nil;
    NSError *underlying = nil;

    SEL syncSelector = sel_registerName("anisetteDataWithError:");
    SEL asyncSelector = sel_registerName("anisetteDataWithCompletion:");

    if ([controller respondsToSelector:syncSelector]) {
        anisetteData = ((id (*)(id, SEL, NSError **))objc_msgSend)(controller, syncSelector, &underlying);
    } else if ([controller respondsToSelector:asyncSelector]) {
        __block id result = nil;
        __block NSError *asyncError = nil;
        dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
        void (^completion)(id, NSError *) = ^(id data, NSError *err) {
            result = data;
            asyncError = err;
            dispatch_semaphore_signal(semaphore);
        };
        ((void (*)(id, SEL, id))objc_msgSend)(controller, asyncSelector, completion);
        dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)));
        anisetteData = result;
        underlying = asyncError;
    } else {
        if (error) { *error = LSMakeError(-1003, @"AKAnisetteProvisioningController 没有可用的 anisette 方法。"); }
        return nil;
    }

    if (anisetteData == nil) {
        if (error) {
            *error = underlying ?: LSMakeError(-1004, @"本机 anisette 数据获取失败（可能需要登录 iCloud 或系统版本不支持）。");
        }
        return nil;
    }

    NSDictionary<NSString *, NSString *> *keyMap = @{
        @"machineID": @"machineID",
        @"oneTimePassword": @"oneTimePassword",
        @"routingInfo": @"routingInfo",
        @"localUserID": @"localUserID",
        @"deviceUniqueIdentifier": @"deviceUniqueIdentifier",
        @"deviceSerialNumber": @"serialNumber"
    };

    NSMutableDictionary<NSString *, NSString *> *result = [NSMutableDictionary dictionary];
    for (NSString *targetKey in keyMap) {
        NSString *sourceKey = keyMap[targetKey];
        NSString *stringValue = LSStringValue(LSSafeValue(anisetteData, sourceKey));
        if (stringValue.length > 0) { result[targetKey] = stringValue; }
    }

    if (result[@"machineID"].length == 0 || result[@"oneTimePassword"].length == 0) {
        if (error) { *error = LSMakeError(-1005, @"本机返回的 anisette 数据缺少 machineID 或 oneTimePassword。"); }
        return nil;
    }
    return [result copy];
}
