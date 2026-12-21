/*
 * A14 — iOS Objective-C 签名辅助类伪代码参考（对照 6 讲 iOS 逆向课程 04–06 讲：VCSPUtil / CCHmac / iOS Frida RPC）
 *
 * 教学要点（对比 Android Java）：
 *   1. `+ (NSString *)signWithParams:...` 开头的 `+` 表示类方法（类似 Java static 方法），`-` 表示实例方法；
 *   2. iOS 原生签名最常见底层 API 为 `libcommonCrypto.dylib` 的 `CCHmac(kCCHmacAlgSHA256, ...)`；
 *   3. `[NSData base64EncodedStringWithOptions:0]` 传 `0` 等价 Android `Base64.NO_WRAP`（严格单行无换行符）。
 */

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>

static NSString *const kVCSPSecretKey = @"ios_vcsp_hmac_secret_2026";

@interface VCSPUtil : NSObject
+ (NSString *)signWithParams:(NSDictionary<NSString *, NSString *> *)params
                   timestamp:(NSString *)ts;
@end

@implementation VCSPUtil

+ (NSString *)signWithParams:(NSDictionary<NSString *, NSString *> *)params
                   timestamp:(NSString *)ts {
    // 1. 对 NSDictionary 键名按 ASCII 升序排序
    NSArray<NSString *> *sortedKeys = [[params allKeys] sortedArrayUsingSelector:@selector(compare:)];
    NSMutableArray<NSString *> *pairs = [NSMutableArray arrayWithCapacity:sortedKeys.count];
    for (NSString *key in sortedKeys) {
        [pairs addObject:[NSString stringWithFormat:@"%@=%@", key, params[key]]];
    }
    NSString *canonical = [NSString stringWithFormat:@"%@|ts=%@|ios_v2",
                           [pairs componentsJoinedByString:@"&"], ts];

    // 2. 调用 CommonCrypto CCHmac(kCCHmacAlgSHA256)
    const char *cKey = [kVCSPSecretKey UTF8String];
    const char *cData = [canonical UTF8String];
    unsigned char cHMAC[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, cKey, strlen(cKey), cData, strlen(cData), cHMAC);

    // 3. 输出 options=0 无换行 Base64，并拼接业务前缀
    NSData *hmacData = [NSData dataWithBytes:cHMAC length:sizeof(cHMAC)];
    NSString *b64 = [hmacData base64EncodedStringWithOptions:0];
    return [NSString stringWithFormat:@"iosv_%@", b64];
}

@end
