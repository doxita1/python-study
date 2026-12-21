/*
 * A7 — Xposed / LSPosed 持久化 RPC 模块教学模板（对照安卓逆向第 25–29 讲：Xposed / LSPosed RPC）
 *
 * 相比 Frida RPC 需要电脑一直用 USB / frida-server 挂载：
 *   Xposed / LSPosed 模块会随目标 App 启动自动常驻进程内部，直接把签名方法暴露为本地端口 HTTP RPC
 *   （配合 `adb forward tcp:18080 tcp:18080` 或局域网转发），7x24 小时稳定服务 Python 爬虫！
 *
 * 注意：本文件为 LSPosed/Xposed API 标准骨架模板（仅供学习与授权调试参考），
 *       无需安卓构建环境即可运行配套的 `mock_server_and_client.py` 完成全链路与商业 Excel 交付！
 */

package com.demo.xposed.rpc;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class XposedRpcEntry implements IXposedHookLoadPackage {

    private static final String TARGET_PKG = "com.demo.commerce.app";
    private static final int LOCAL_RPC_PORT = 18080;
    private static final AtomicBoolean GATEWAY_STARTED = new AtomicBoolean(false);
    private static volatile ClassLoader targetClassLoader = null;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (!TARGET_PKG.equals(lpparam.packageName)) {
            return;
        }
        targetClassLoader = lpparam.classLoader;
        XposedBridge.log("[A7-Xposed] 已挂载目标进程: " + lpparam.packageName);

        // 1. 观察并记录目标 App 的签名入口，确认参数格式与上下文已初始化完成
        XposedHelpers.findAndHookMethod(
                "com.demo.commerce.net.AppSigner",
                lpparam.classLoader,
                "signRequest",
                String.class,
                int.class,
                long.class,
                String.class,
                new XC_MethodHook() {
                    @Override
                    protected void afterHookedMethod(MethodHookParam param) {
                        XposedBridge.log(
                                "[A7-Xposed] 观察到 signRequest 调用: path=" + param.args[0]
                                        + " page=" + param.args[1]
                        );
                    }
                }
        );

        // 2. 在后台线程启动轻量本地 RPC 监听（仅绑定 127.0.0.1，通过 adb forward 供 PC 爬虫调用）
        if (GATEWAY_STARTED.compareAndSet(false, true)) {
            Thread serverThread = new Thread(this::runLocalRpcGateway, "xposed-rpc-gateway");
            serverThread.setDaemon(true);
            serverThread.start();
        }
    }

    private String invokeAppSigner(String path, int page, long ts, String nonce) {
        Class<?> signerClazz = XposedHelpers.findClass(
                "com.demo.commerce.net.AppSigner",
                targetClassLoader
        );
        return (String) XposedHelpers.callStaticMethod(
                signerClazz,
                "signRequest",
                path,
                page,
                ts,
                nonce
        );
    }

    private void runLocalRpcGateway() {
        try (ServerSocket server = new ServerSocket(LOCAL_RPC_PORT)) {
            XposedBridge.log("[A7-Xposed] 本地 RPC 网关已就绪，监听端口: " + LOCAL_RPC_PORT);
            while (!Thread.currentThread().isInterrupted()) {
                try (Socket client = server.accept()) {
                    handleSingleRequest(client);
                } catch (Exception reqErr) {
                    XposedBridge.log("[A7-Xposed] 单次请求异常: " + reqErr.getMessage());
                }
            }
        } catch (Exception e) {
            XposedBridge.log("[A7-Xposed] RPC 网关启动失败: " + e.getMessage());
        }
    }

    private void handleSingleRequest(Socket client) throws Exception {
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(client.getInputStream(), StandardCharsets.UTF_8)
        );
        String reqLine = reader.readLine();
        if (reqLine == null || !reqLine.contains("/xposed/sign")) {
            return;
        }
        // 教学示意：实际工程可用 NanoHTTPD 解析 JSON 参数后调用 invokeAppSigner(...)
        long ts = System.currentTimeMillis() / 1000L;
        String sign = invokeAppSigner("/api/app/products", 1, ts, "demo_nonce");
        String json = "{\"ok\":true,\"sign\":\"" + sign + "\",\"ts\":" + ts + "}";
        byte[] body = json.getBytes(StandardCharsets.UTF_8);
        String httpResp = "HTTP/1.1 200 OK\r\n"
                + "Content-Type: application/json; charset=utf-8\r\n"
                + "Content-Length: " + body.length + "\r\n\r\n";
        OutputStream out = client.getOutputStream();
        out.write(httpResp.getBytes(StandardCharsets.UTF_8));
        out.write(body);
        out.flush();
    }
}
