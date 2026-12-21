package com.demo.rnshop.bridge;

import com.facebook.react.bridge.Promise;
import com.facebook.react.bridge.ReactApplicationContext;
import com.facebook.react.bridge.ReactContextBaseJavaModule;
import com.facebook.react.bridge.ReactMethod;
import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A27 教学模拟：React Native Android NativeModule（JS 通过 NativeModules.RnSignModule 调用）。
 *
 * JADX 定位口诀：在 JS bundle 里看到 `NativeModules.RnSignModule.computeNativeSign(...)`，
 * 就去 JADX 全局搜索字符串 `"RnSignModule"` 或 `extends ReactContextBaseJavaModule`，一步定位 Java 层！
 */
public final class RnSignModule extends ReactContextBaseJavaModule {
    public static final String MODULE_NAME = "RnSignModule";
    private static final String RN_NATIVE_SECRET = "A27#RnNativeModuleSecret2026";

    public RnSignModule(ReactApplicationContext reactContext) {
        super(reactContext);
    }

    @Override
    public String getName() {
        return MODULE_NAME;
    }

    @ReactMethod
    public void computeNativeSign(String jsToken, String ts, Promise promise) {
        try {
            String signingStr = jsToken + ":" + ts + ":rn-native-v2";
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(RN_NATIVE_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] digest = mac.doFinal(signingStr.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b & 0xFF));
            }
            promise.resolve(sb.toString());
        } catch (Exception e) {
            promise.reject("RN_SIGN_ERR", e);
        }
    }
}
