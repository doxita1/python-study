import 'dart:convert';
import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';

/// A21 教学模拟：Flutter Android/iOS 跨平台 App 常见 Dart Dio 签名拦截器。
///
/// 逆向关键知识点：
/// 1. Flutter 应用的业务逻辑编译在 lib/arm64-v8a/libapp.so（Dart AOT），网络底层在 libflutter.so，
///    因此 JADX 反编译 classes.dex 里几乎看不到业务签名代码！
/// 2. Dart 的 `jsonEncode(data)` 默认输出【紧凑无空格、直接保留 UTF-8 中文】的 JSON 字符串，
///    例如 {"page":1,"keyword":"手机"} —— 绝不会像 Python 默认 json.dumps 那样把中文转成 \u624b\u673a！
class FlutterSignInterceptor extends Interceptor {
  static const String _hmacSecret = 'A21#FlutterDioHmacSecret2026';

  @override
  void onRequest(RequestOptions options, RequestInterceptorHandler handler) {
    final String ts = (DateTime.now().millisecondsSinceEpoch ~/ 1000).toString();
    // 关键细节：Dart jsonEncode 输出紧凑 UTF-8，无多余空格、不转义中文！
    final String compactBody = options.data == null ? '' : jsonEncode(options.data);
    final String canonical = '${options.method.toUpperCase()}\n${options.path}\n$ts\n$compactBody';

    final Hmac hmac = Hmac(sha256, utf8.encode(_hmacSecret));
    final String sig = hmac.convert(utf8.encode(canonical)).toString();

    options.headers['X-Flutter-Ts'] = ts;
    options.headers['X-Flutter-Sig'] = sig;
    handler.next(options);
  }
}
