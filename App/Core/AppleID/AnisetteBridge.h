#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// 通过 AuthKit 私有框架在本机获取 anisette 数据（无需电脑 / 外部 anisette 服务）。
///
/// 成功返回字典，键：machineID / oneTimePassword / routingInfo / localUserID /
/// deviceUniqueIdentifier / serialNumber；失败返回 nil 并填充 error。
/// 注意：这是私有 API，仅用于自签分发场景；上架 App Store 不可用。
FOUNDATION_EXPORT NSDictionary<NSString *, NSString *> * _Nullable LSAnisetteFetchOnDevice(NSError * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
