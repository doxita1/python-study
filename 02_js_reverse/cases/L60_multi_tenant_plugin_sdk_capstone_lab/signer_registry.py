"""
L60 核心架构：多站点插件化逆向签名 SDK（SignerRegistry）

核心设计原则（如何优雅地 1 个人稳定维护 10+ 客户逆向爬虫而不写面条代码）：
    1. 统一协议 `BaseTenantSigner`：所有站点插件只暴露 2 个标准方法 `sign_request(params, ts)` 与 `decrypt_response(resp)`；
    2. 装饰器注册 `@SignerRegistry.register("alpha" | "beta" | "gamma")`：新增客户站只需加 1 个插件类，业务调度层零改动；
    3. 统一资源托管 `with SignerRegistry.session() as reg:`：自动按需懒启动 `PersistentNodeWorker`，退栈保证 100% 回收子进程！

直接运行自测：
    .venv/Scripts/python.exe 02_js_reverse/cases/L60_multi_tenant_plugin_sdk_capstone_lab/signer_registry.py
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys
from abc import ABC, abstractmethod
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

CASE_DIR = Path(__file__).resolve().parent
JS_REVERSE_ROOT = CASE_DIR.parents[1]
if str(JS_REVERSE_ROOT) not in sys.path:
    sys.path.insert(0, str(JS_REVERSE_ROOT))

from toolkit.node_sign_server import PersistentNodeWorker

GAMMA_WORKER_JS = CASE_DIR / "tenant_gamma_signer.js"

# 各租户隔离密钥（教学演示）
ALPHA_HMAC_SECRET = b"L60_TENANT_ALPHA_HMAC_2026"
ALPHA_AES_KEY = b"L60_ALPHA_AES128"
ALPHA_AES_IV = b"L60_ALPHA_IV_026"

BETA_GCM_KEY = hashlib.sha256(b"L60_TENANT_BETA_GCM_KEY_2026").digest()
BETA_REQ_AAD = "L60|beta|req"
BETA_RESP_AAD = "L60|beta|resp"


class BaseTenantSigner(ABC):
    """所有站点逆向插件必须遵循的统一接口协议。"""

    tenant_id: str = ""

    @abstractmethod
    def sign_request(self, params: dict[str, Any], ts: int) -> dict[str, Any]:
        """返回标准请求包: {"headers": {...}, "body": {...}}"""

    @abstractmethod
    def decrypt_response(self, resp_json: dict[str, Any]) -> list[dict[str, Any]]:
        """将各租户异构密文响应统一还原为标准 list[dict] 业务记录。"""

    def close(self) -> None:
        """释放插件持有的持久资源（如常驻 Node Worker / 会话连接）。"""
        return


class SignerRegistry:
    """多站点插件注册表 + 统一生命周期管理器。"""

    _plugins: dict[str, type[BaseTenantSigner]] = {}

    @classmethod
    def register(cls, tenant_id: str) -> Callable[[type[BaseTenantSigner]], type[BaseTenantSigner]]:
        def _decorator(signer_cls: type[BaseTenantSigner]) -> type[BaseTenantSigner]:
            signer_cls.tenant_id = tenant_id
            cls._plugins[tenant_id] = signer_cls
            return signer_cls

        return _decorator

    @classmethod
    def list_tenants(cls) -> list[str]:
        return sorted(cls._plugins.keys())

    @classmethod
    @contextmanager
    def session(cls) -> Iterator["_RegistrySession"]:
        sess = _RegistrySession(cls._plugins)
        try:
            yield sess
        finally:
            sess.close_all()


class _RegistrySession:
    def __init__(self, plugins: dict[str, type[BaseTenantSigner]]) -> None:
        self._plugins = plugins
        self._instances: dict[str, BaseTenantSigner] = {}

    def get(self, tenant_id: str) -> BaseTenantSigner:
        if tenant_id not in self._plugins:
            raise KeyError(f"Unregistered tenant signer: {tenant_id}")
        if tenant_id not in self._instances:
            self._instances[tenant_id] = self._plugins[tenant_id]()
        return self._instances[tenant_id]

    def close_all(self) -> None:
        for inst in self._instances.values():
            inst.close()


# ============================================================================
# 租户 Alpha 插件：纯 Python 规范串 HMAC-SHA256 + AES-128-CBC 响应解密
# ============================================================================
@SignerRegistry.register("alpha")
class AlphaTenantSigner(BaseTenantSigner):
    def sign_request(self, params: dict[str, Any], ts: int) -> dict[str, Any]:
        sorted_items = sorted(params.items())
        canon = "&".join(f"{k}={v}" for k, v in sorted_items)
        sig = hmac.new(ALPHA_HMAC_SECRET, f"alpha|{canon}|{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
        return {
            "headers": {"X-Tenant": "alpha", "X-Ts": str(ts), "X-Alpha-Sign": sig},
            "body": dict(params, ts=ts),
        }

    def decrypt_response(self, resp_json: dict[str, Any]) -> list[dict[str, Any]]:
        raw = base64.b64decode(resp_json["data"])
        plain = unpad(AES.new(ALPHA_AES_KEY, AES.MODE_CBC, ALPHA_AES_IV).decrypt(raw), 16)
        return json.loads(plain.decode("utf-8"))["items"]


# ============================================================================
# 租户 Beta 插件：纯 Python AES-256-GCM 双向认证加解密（带 AAD + 16B AuthTag）
# ============================================================================
@SignerRegistry.register("beta")
class BetaTenantSigner(BaseTenantSigner):
    def sign_request(self, params: dict[str, Any], ts: int) -> dict[str, Any]:
        iv = os.urandom(12)
        plain = json.dumps(dict(params, ts=ts), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        cipher = AES.new(BETA_GCM_KEY, AES.MODE_GCM, nonce=iv)
        cipher.update(BETA_REQ_AAD.encode("utf-8"))
        ct, tag = cipher.encrypt_and_digest(plain)
        return {
            "headers": {"X-Tenant": "beta", "X-Ts": str(ts), "X-Beta-KeyId": "k2026"},
            "body": {
                "iv": base64.b64encode(iv).decode("ascii"),
                "aad": BETA_REQ_AAD,
                "cipher": base64.b64encode(ct + tag).decode("ascii"),
            },
        }

    def decrypt_response(self, resp_json: dict[str, Any]) -> list[dict[str, Any]]:
        iv = base64.b64decode(resp_json["iv"])
        raw = base64.b64decode(resp_json["cipher"])
        ct, tag = raw[:-16], raw[-16:]
        dec = AES.new(BETA_GCM_KEY, AES.MODE_GCM, nonce=iv)
        dec.update(str(resp_json.get("aad", BETA_RESP_AAD)).encode("utf-8"))
        return json.loads(dec.decrypt_and_verify(ct, tag).decode("utf-8"))["items"]


# ============================================================================
# 租户 Gamma 插件：常驻 PersistentNodeWorker 驱动魔改多轮签名 + RC4 解密
# ============================================================================
@SignerRegistry.register("gamma")
class GammaTenantSigner(BaseTenantSigner):
    def __init__(self) -> None:
        self._worker: PersistentNodeWorker | None = None

    def _ensure_worker(self) -> PersistentNodeWorker:
        if self._worker is None:
            self._worker = PersistentNodeWorker(GAMMA_WORKER_JS)
            self._worker.start()
        return self._worker

    def is_worker_alive(self) -> bool:
        return self._worker is not None and self._worker.is_alive()

    def sign_request(self, params: dict[str, Any], ts: int) -> dict[str, Any]:
        return self._ensure_worker().call("signGammaRequest", params, ts)

    def decrypt_response(self, resp_json: dict[str, Any]) -> list[dict[str, Any]]:
        res = self._ensure_worker().call("decryptGammaRc4", resp_json["cipherHex"])
        return res["items"]

    def close(self) -> None:
        if self._worker is not None:
            self._worker.close()


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    with SignerRegistry.session() as reg:
        tenants = SignerRegistry.list_tenants()
        gamma = reg.get("gamma")
        s_a = reg.get("alpha").sign_request({"page": 1}, 1700000000)
        s_b = reg.get("beta").sign_request({"page": 1}, 1700000000)
        s_g = gamma.sign_request({"page": 1}, 1700000000)
        assert tenants == ["alpha", "beta", "gamma"]
        assert "X-Alpha-Sign" in s_a["headers"] and "cipher" in s_b["body"] and "X-Gamma-Token" in s_g["headers"]
    assert isinstance(gamma, GammaTenantSigner) and not gamma.is_worker_alive()
    print("[L60 signer_registry.py] SignerRegistry 三租户插件注册与资源回收自测 PASS")
    print(f"  已注册租户 : {tenants} | Gamma 常驻 Node Worker 退出后已回收=True")
