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

    print("[复盘] 故障占满 / 被拒创建 / 重试 / 重置后复用 → 查池满时段")
    call("POST", "/api/reset")
    call("POST", "/api/pool", {"cidr": "10.244.8.0/30"})  # 2 个地址
    call("POST", "/api/sandboxes", {"sandbox_id": "rp-a"})
    call("POST", "/api/sandboxes", {"sandbox_id": "rp-b"})

    # 丢回执造成第三/第四个占用被保留？/30 只有 2 个，先验证池满被拒
    status, data = call("POST", "/api/sandboxes", {"sandbox_id": "rp-rej"})
    check("池满时创建被拒", status == 507 and data["error"] == "pool_exhausted", str(data))

    # 池满状态下重试（占用不变）不应另起一段
    call("POST", "/api/sandboxes/rp-b/retry", {"drop_add_receipt": False})

    review = call("GET", "/api/replay")[1]
    segs = [iv for ep in review["epochs"] for iv in ep["intervals"]]
    check("复盘有池满时段", len(segs) >= 1)
    seg = segs[0]
    check("列出已接入的两个沙箱",
          {i["sandbox_id"] for i in seg["sandboxes"]["configured"]} == {"rp-a", "rp-b"})
    check("段内列出被拒创建",
          [r["sandbox_id"] for r in seg["rejected_creates"]] == ["rp-rej"])
    check("占用未变的重试被标注不另起一段（占用不变事件数为准）",
          not any(c["sandbox_id"] == "rp-b" and c["to"] != "configured"
                  for c in seg["occupancy_changes"]))

    print("[复盘] 撤除受阻的沙箱与失败 DEL 的占用变化")
    call("POST", "/api/faults", {"remove_status_unknown": True})
    status, data = call("DELETE", "/api/sandboxes/rp-a")
    check("DEL 失败返回 remove_status_unknown", status == 500, str(data))
    call("POST", "/api/faults", {"remove_status_unknown": False})
    review = call("GET", "/api/replay")[1]
    seg = [iv for ep in review["epochs"] for iv in ep["intervals"]][-1]
    check("段内列撤除受阻沙箱",
          "rp-a" in [i["sandbox_id"] for i in seg["sandboxes"]["removing"]])
    check("失败 DEL 的占用变化已入账",
          any(c["cause"] == "remove_status_unknown" for c in seg["occupancy_changes"]))

    print("[复盘] 确认撤除并复用地址后，旧时段闭合、新时段另起")
    call("DELETE", "/api/sandboxes/rp-a", {"remove_status_unknown": False})
    call("POST", "/api/sandboxes", {"sandbox_id": "rp-new", "drop_add_receipt": False})
    review = call("GET", "/api/replay")[1]
    all_segs = [iv for ep in review["epochs"] for iv in ep["intervals"]]
    check("出现两段池满（腾出后又占满）", len(all_segs) >= 2, str([s["start"] for s in all_segs]))
    check("新沙箱复用 10.244.8.1",
          any(i["sandbox_id"] == "rp-new" and i["ipv4"] == "10.244.8.1"
              for s in all_segs for i in s["sandboxes"]["configured"]),
          str(all_segs))

    print("[复盘] 重置后用同一 CIDR：旧时段结束，新世代分开记录")
    status, data = call("POST", "/api/pool", {"cidr": "10.244.8.0/30", "force": True})
    call("POST", "/api/sandboxes", {"sandbox_id": "rp-epoch2"})
    review = call("GET", "/api/replay")[1]
    check("同一 CIDR 在重设后各成一段、旧世代已闭合",
          len(review["epochs"]) >= 2
          and [e["cidr"] for e in review["epochs"][-2:]] == ["10.244.8.0/30", "10.244.8.0/30"]
          and review["epochs"][-2]["end"] is not None,
          str([(e["epoch"], e["cidr"], e["end"]) for e in review["epochs"]]))
    check("旧世代池满段不再 ongoing",
          all(not iv["ongoing"]
              for e in review["epochs"] if e["end"] is not None
              for iv in e["intervals"]),
          str([(e["epoch"], e["end"], [iv["ongoing"] for iv in e["intervals"]])
               for e in review["epochs"]]))

    print("[复盘] 历史不足时标明可查范围")
    now = call("GET", "/api/state")[1]["now_ts"]
    review = call("GET", f"/api/replay?start={now - 86400}&end={now}")[1]
    check("标记历史不足", review["coverage"]["insufficient_history"] is True, str(review["coverage"]))
    check("给出最早可查时刻", review["coverage"]["history_started"] is not None)

    status, data = call("GET", "/api/replay?start=100&end=50")
    check("起止倒置返回 400", status == 400 and data["error"] == "invalid_window", str(data))

    call("POST", "/api/reset")
    call("POST", "/api/faults", {"drop_add_receipt": False, "remove_status_unknown": False})
    print(f"\n结果：{PASS} 通过 / {FAIL} 失败")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
