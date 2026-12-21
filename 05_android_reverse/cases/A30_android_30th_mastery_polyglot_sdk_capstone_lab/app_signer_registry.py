"""
A30 — 多 App 插件化逆向签名 SDK（AppSignerRegistry）

将「写完一个单次脚本」升级为「长期维护 10+ 商业 App 协议的统一插件化架构」：
  - `@AppSignerRegistry.register("gov_guomi" | "kotlin_gcm" | "ios_rpc")` 统一注册不同移动端协议；
  - 统一对外暴露两行调用接口：
      `headers, body = sdk.sign_request(app_name, path, params, ts)`
      `items         = sdk.decrypt_response(app_name, resp_json, context)`
  - 通过 `with AppSignerRegistry.session() as sdk:` 自动管理底层资源（如 `ios_rpc` 依赖的 `LocalMockRpcBridge`），
    退出上下文保证 0 后台线程/进程泄漏！

内置 3 套异构移动端协议插件：
  1. `gov_guomi`  : 纯 Python 国密 SM3 签名 + SM4-CBC (`Base64.NO_WRAP`) 响应解密
  2. `kotlin_gcm` : 纯 Python Kotlin Gson 省略 null JSON + AES-256-GCM (`ct || tag16` + AAD)
  3. `ios_rpc`    : `toolkit.frida_rpc_bridge.LocalMockRpcBridge` 模拟 iOS `CCHmac` RPC + AES-128-CBC 响应解密

独立自测：
  .\\.venv\\Scripts\\python.exe 05_android_reverse/cases/A30_android_30th_mastery_polyglot_sdk_capstone_lab/app_signer_registry.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sys
from abc import ABC, abstractmethod
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from gmssl import func, sm3, sm4

CASE_DIR = Path(__file__).resolve().parent
MODULE_ROOT = CASE_DIR.parents[1]
if str(MODULE_ROOT) not in sys.path:
    sys.path.insert(0, str(MODULE_ROOT))

from toolkit.frida_rpc_bridge import LocalMockRpcBridge, invoke_http_rpc  # noqa: E402

# 教学演示专用虚拟密钥（非任何真实系统凭证）
GOV_SM3_SALT = "a30_gov_sm3_salt_2026"
GOV_SM4_KEY = b"A30GovSm4Key16By"
GOV_SM4_IV = b"A30GovSm4Iv016By"

KOTLIN_GCM_KEY = b"A30KotlinAes256GcmSecretKey32By!"

IOS_RPC_HMAC_KEY = b"a30_ios_rpc_cchmac_key_2026"
IOS_AES128_KEY = b"A30IosAes128Key!"
IOS_AES128_IV = b"A30IosAes128Iv!!"


class BaseAppSigner(ABC):
    app_name: str = ""

    def startup(self) -> None:
        return

    def shutdown(self) -> None:
        return

    @abstractmethod
    def sign_request(
        self, path: str, params: dict[str, Any], ts: int
    ) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
        """返回 (http_headers, json_body, decrypt_context)。"""

    @abstractmethod
    def decrypt_response(self, resp_json: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        """解密服务端响应并返回明文字典。"""


class AppSignerRegistry:
    _registry: dict[str, type[BaseAppSigner]] = {}

    @classmethod
    def register(cls, app_name: str):
        def _decorator(signer_cls: type[BaseAppSigner]) -> type[BaseAppSigner]:
            signer_cls.app_name = app_name
            cls._registry[app_name] = signer_cls
            return signer_cls

        return _decorator

    @classmethod
    def registered_apps(cls) -> list[str]:
        return sorted(cls._registry.keys())

    @classmethod
    @contextmanager
    def session(cls) -> Iterator["AppSignerSession"]:
        sess = AppSignerSession({name: s_cls() for name, s_cls in cls._registry.items()})
        sess.start_all()
        try:
            yield sess
        finally:
            sess.close_all()


class AppSignerSession:
    def __init__(self, instances: dict[str, BaseAppSigner]) -> None:
        self._instances = instances

    def start_all(self) -> None:
        for inst in self._instances.values():
            inst.startup()

    def close_all(self) -> None:
        for inst in self._instances.values():
            inst.shutdown()

    def get(self, app_name: str) -> BaseAppSigner:
        if app_name not in self._instances:
            raise KeyError(f"未注册的 App 签名插件: {app_name}")
        return self._instances[app_name]

    def sign_request(
        self, app_name: str, path: str, params: dict[str, Any], ts: int
    ) -> tuple[dict[str, str], dict[str, Any], dict[str, Any]]:
        return self.get(app_name).sign_request(path, params, ts)

    def decrypt_response(self, app_name: str, resp_json: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        return self.get(app_name).decrypt_response(resp_json, ctx)


# ---------------------------------------------------------------------------
# 插件 1：政务国密 App (SM3 排序签名 + SM4-CBC Base64.NO_WRAP)
# ---------------------------------------------------------------------------


def gov_sm3_sign(path: str, params: dict[str, Any], ts: int) -> str:
    canonical = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
    raw = f"gov|{path}|{canonical}|ts={ts}|{GOV_SM3_SALT}".encode("utf-8")
    return "sm3_" + sm3.sm3_hash(func.bytes_to_list(raw))


def gov_sm4_encrypt_b64(obj: dict[str, Any]) -> str:
    c = sm4.CryptSM4()
    c.set_key(GOV_SM4_KEY, sm4.SM4_ENCRYPT)
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(c.crypt_cbc(GOV_SM4_IV, raw)).decode("ascii")


def gov_sm4_decrypt_b64(b64_text: str) -> dict[str, Any]:
    c = sm4.CryptSM4()
    c.set_key(GOV_SM4_KEY, sm4.SM4_DECRYPT)
    plain = c.crypt_cbc(GOV_SM4_IV, base64.b64decode(b64_text.encode("ascii")))
    return json.loads(plain.decode("utf-8"))


@AppSignerRegistry.register("gov_guomi")
class GovGuomiSigner(BaseAppSigner):
    def sign_request(self, path: str, params: dict[str, Any], ts: int):
        sig = gov_sm3_sign(path, params, ts)
        headers = {"X-App-Tenant": "gov_guomi", "X-App-Ts": str(ts), "X-App-Sign": sig}
        return headers, {"params": params}, {}

    def decrypt_response(self, resp_json: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        _ = ctx
        return gov_sm4_decrypt_b64(resp_json["enc_data"])


# ---------------------------------------------------------------------------
# 插件 2：现代 Kotlin App (Gson 省略 null + AES-256-GCM ct||tag16 + AAD)
# ---------------------------------------------------------------------------


def kotlin_gcm_encrypt_b64(obj: dict[str, Any], aad: bytes) -> tuple[str, str]:
    filtered = {k: v for k, v in obj.items() if v is not None}
    raw = json.dumps(filtered, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    iv12 = secrets.token_bytes(12)
    c = AES.new(KOTLIN_GCM_KEY, AES.MODE_GCM, nonce=iv12)
    c.update(aad)
    ct, tag16 = c.encrypt_and_digest(raw)
    return base64.b64encode(ct + tag16).decode("ascii"), base64.b64encode(iv12).decode("ascii")


def kotlin_gcm_decrypt_b64(enc_b64: str, iv_b64: str, aad: bytes) -> dict[str, Any]:
    raw = base64.b64decode(enc_b64.encode("ascii"))
    ct, tag16 = raw[:-16], raw[-16:]
    iv12 = base64.b64decode(iv_b64.encode("ascii"))
    c = AES.new(KOTLIN_GCM_KEY, AES.MODE_GCM, nonce=iv12)
    c.update(aad)
    return json.loads(c.decrypt_and_verify(ct, tag16).decode("utf-8"))


@AppSignerRegistry.register("kotlin_gcm")
class KotlinGcmSigner(BaseAppSigner):
    def sign_request(self, path: str, params: dict[str, Any], ts: int):
        aad = f"kotlin_gcm|{path}|{ts}".encode("utf-8")
        enc_req, iv_b64 = kotlin_gcm_encrypt_b64(params, aad)
        headers = {"X-App-Tenant": "kotlin_gcm", "X-App-Ts": str(ts), "X-Gcm-Iv": iv_b64}
        return headers, {"enc_req": enc_req}, {"aad": aad}

    def decrypt_response(self, resp_json: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        return kotlin_gcm_decrypt_b64(resp_json["enc_data"], resp_json["iv"], ctx["aad"])


# ---------------------------------------------------------------------------
# 插件 3：iOS App (LocalMockRpcBridge 模拟 iOS CCHmac RPC + AES-128-CBC)
# ---------------------------------------------------------------------------


def ios_cchmac_sign(path: str, params: dict[str, Any], ts: int) -> str:
    canonical = "&".join(f"{k}={params[k]}" for k in sorted(params.keys()))
    raw = f"ios|{path}|{canonical}|ts={ts}".encode("utf-8")
    digest = hmac.new(IOS_RPC_HMAC_KEY, raw, hashlib.sha256).digest()
    return "iosrpc_" + base64.b64encode(digest).decode("ascii")


def ios_aes_encrypt_b64(obj: dict[str, Any]) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    c = AES.new(IOS_AES128_KEY, AES.MODE_CBC, iv=IOS_AES128_IV)
    return base64.b64encode(c.encrypt(pad(raw, 16))).decode("ascii")


def ios_aes_decrypt_b64(b64_text: str) -> dict[str, Any]:
    raw = base64.b64decode(b64_text.encode("ascii"))
    c = AES.new(IOS_AES128_KEY, AES.MODE_CBC, iv=IOS_AES128_IV)
    return json.loads(unpad(c.decrypt(raw), 16).decode("utf-8"))


@AppSignerRegistry.register("ios_rpc")
class IosRpcSigner(BaseAppSigner):
    def __init__(self) -> None:
        self._bridge: LocalMockRpcBridge | None = None
        self.rpc_calls = 0

    def startup(self) -> None:
        def _handler(payload: dict[str, Any]) -> dict[str, str]:
            self.rpc_calls += 1
            return {
                "sign": ios_cchmac_sign(
                    str(payload["path"]),
                    dict(payload["params"]),
                    int(payload["ts"]),
                )
            }

        self._bridge = LocalMockRpcBridge({"ios_cchmac": _handler}).start()

    def shutdown(self) -> None:
        if self._bridge is not None:
            self._bridge.close()
            self._bridge = None

    @property
    def is_bridge_running(self) -> bool:
        return self._bridge is not None

    def sign_request(self, path: str, params: dict[str, Any], ts: int):
        assert self._bridge is not None, "IosRpcSigner 尚未通过 AppSignerRegistry.session() 启动"
        res = invoke_http_rpc(self._bridge.base_url, "ios_cchmac", {"path": path, "params": params, "ts": ts})
        assert res["ok"] is True
        headers = {"X-App-Tenant": "ios_rpc", "X-App-Ts": str(ts), "X-App-Sign": res["result"]["sign"]}
        return headers, {"params": params}, {}

    def decrypt_response(self, resp_json: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        _ = ctx
        return ios_aes_decrypt_b64(resp_json["enc_data"])


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    apps = AppSignerRegistry.registered_apps()
    assert apps == ["gov_guomi", "ios_rpc", "kotlin_gcm"]

    ios_ref: IosRpcSigner | None = None
    with AppSignerRegistry.session() as sdk:
        ios_ref = sdk.get("ios_rpc")  # type: ignore[assignment]
        assert ios_ref.is_bridge_running is True
        for name in apps:
            hdrs, body, ctx = sdk.sign_request(name, f"/api/app/{name}/feed", {"page": 1, "remark": None}, 1760000000)
            assert hdrs["X-App-Tenant"] == name
            assert isinstance(body, dict) and isinstance(ctx, dict)

    assert ios_ref is not None and ios_ref.is_bridge_running is False
    print("[A30 app_signer_registry.py] AppSignerRegistry 三 App 插件注册与 RPC 生命周期自测 PASS")
    print(f"  已注册插件={apps} | ios_rpc 退出自动回收={not ios_ref.is_bridge_running}")
