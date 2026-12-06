"""针对运行中 Web 服务的 HTTP 端到端演练（仅标准库）。

用法：python tests/e2e_http.py [BASE_URL]
默认 http://127.0.0.1:8000

脚本把值班员在页面上的关键操作走一遍：
设置地址池 → 丢回执创建 → 重试确认接入 → 撤除受阻 → 关故障重试释放 → 地址复用。
"""

import json
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
PASS, FAIL = 0, 0


def call(method: str, path: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())


def check(name: str, cond: bool, detail: str = ""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}")
    else:
        FAIL += 1
        print(f"  FAIL  {name} {detail}")


def main() -> int:
    print(f"== 对 {BASE} 做端到端演练 ==")

    print("[准备] 重置并设置 /29 地址池")
    call("POST", "/api/reset")
    status, data = call("POST", "/api/pool", {"cidr": "10.244.8.0/29"})
    check("地址池设置成功", status == 200 and data["pool_stats"]["total"] == 6)

    print("[故障一] 开启丢回执，创建 sb-web-1")
    call("POST", "/api/faults", {"drop_add_receipt": True})
    status, data = call("POST", "/api/sandboxes", {"sandbox_id": "sb-web-1"})
    check("首次 ADD 返回 add_receipt_lost",
          status == 502 and data["error"] == "add_receipt_lost", str(data))
    state = call("GET", "/api/state")[1]
    lease = next(l for l in state["leases"] if l["sandbox_id"] == "sb-web-1")
    nic = next(n for n in state["nics"] if n["sandbox_id"] == "sb-web-1")
    check("租约停留 reserved", lease["state"] == "reserved")
    check("网卡实际已配置且地址一致",
          nic["state"] == "configured" and nic["ipv4"] == lease["ipv4"] == "10.244.8.1")
    check("地址仍计入已占用", "10.244.8.1" in state["pool_stats"]["used_addresses"])

    print("[重试] 单次关闭故障后重试 ADD")
    status, data = call("POST", "/api/sandboxes/sb-web-1/retry", {"drop_add_receipt": False})
    check("重试成功且沿用原地址",
          status == 200 and data["lease"]["ipv4"] == "10.244.8.1"
          and data["lease"]["state"] == "configured", str(data))
    check("ADD 尝试次数为 2", data["lease"]["add_attempts"] == 2)

    print("[故障二] 开启撤除状态未知，执行 DEL")
    call("POST", "/api/faults", {"remove_status_unknown": True})
    status, data = call("DELETE", "/api/sandboxes/sb-web-1")
    check("DEL 返回 remove_status_unknown",
          status == 500 and data["error"] == "remove_status_unknown", str(data))
    state = call("GET", "/api/state")[1]
    lease = next(l for l in state["leases"] if l["sandbox_id"] == "sb-web-1")
    nic = next((n for n in state["nics"] if n["sandbox_id"] == "sb-web-1"), None)
    check("租约进入 removing 且地址保留",
          lease["state"] == "removing" and lease["ipv4"] == "10.244.8.1")
    check("网卡仍在节点上、状态 removing", nic is not None and nic["state"] == "removing")

    print("[重试] 单次关闭故障后重试 DEL")
    status, data = call("DELETE", "/api/sandboxes/sb-web-1", {"remove_status_unknown": False})
    check("DEL 重试成功并回收地址",
          status == 200 and data.get("released_ipv4") == "10.244.8.1", str(data))
    state = call("GET", "/api/state")[1]
    check("地址回到可用池", "10.244.8.1" in state["pool_stats"]["available_addresses"])
    check("网卡已从节点撤除", not any(n["sandbox_id"] == "sb-web-1" for n in state["nics"]))

    print("[复用] 新沙箱应拿到回收的地址；重复 DEL 幂等")
    status, data = call("POST", "/api/sandboxes",
                        {"sandbox_id": "sb-web-2", "drop_add_receipt": False})
    check("新沙箱复用 10.244.8.1", data["lease"]["ipv4"] == "10.244.8.1", str(data))
    status, data = call("DELETE", "/api/sandboxes/ghost")
    check("删除不存在的沙箱幂等成功", status == 200 and data["idempotent"] is True)

    call("POST", "/api/faults", {"drop_add_receipt": False, "remove_status_unknown": False})
    print(f"\n结果：{PASS} 通过 / {FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
