"""单节点 CNI 演练的核心状态机（不依赖 Flask，便于直接测试）。

建模两个存储：
  * 租约存储 leases：CNI 视角的 IP 分配记录，IP 的归属以租约为准；
  * 模拟网卡存储 nics：节点上实际插在沙箱里的网卡及其实际地址。

关键语义：
  * ADD 先分配/沿用 IP（租约 reserved），再配置网卡；网卡确认配置成功后
    租约才进入 configured，沙箱才算真正接入。
  * 可模拟"网卡配好但回执丢失"：网卡已存在且地址正确，但租约停留在 reserved。
    重试 ADD 必须沿用原地址，幂等确认网卡后转为 configured。
  * DEL 可模拟"撤除网卡时查不到状态"：不释放租约、不回收地址，
    在确认网卡已撤除前，地址一直保留给原沙箱（removing）。
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime
from ipaddress import IPv4Network, ip_address

# 租约状态
LEASE_RESERVED = "reserved"      # 地址已分配，网卡尚未确认配置完成
LEASE_CONFIGURED = "configured"  # 网卡确认配置完成，沙箱已接入
LEASE_REMOVING = "removing"      # 撤除受阻，地址仍保留给原沙箱
LEASE_RELEASED = "released"      # 已确认撤除，地址回收

# 模拟网卡状态
NIC_CONFIGURED = "configured"    # 网卡在沙箱内、地址可用
NIC_REMOVING = "removing"        # 收到撤除指令但状态查询失败，结果未知


class CniError(Exception):
    """业务错误，携带 HTTP 状态码与稳定错误码。"""

    def __init__(self, http_status: int, code: str, message: str):
        super().__init__(message)
        self.http_status = http_status
        self.code = code
        self.message = message

    def to_dict(self) -> dict:
        return {"error": self.code, "message": self.message}


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class CniLab:
    """线程安全的内存态 CNI 演练环境。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.pool: dict | None = None          # {"cidr": str, "hosts": [str, ...]}
        self.leases: dict[str, dict] = {}      # sandbox_id -> lease
        self.nics: dict[str, dict] = {}        # sandbox_id -> nic
        self.faults = {
            # 网卡已配好，但 ADD 回执在回程路上丢失
            "drop_add_receipt": False,
            # 撤除网卡时查询状态失败（结果未知）
            "remove_status_unknown": False,
        }
        self.events: list[dict] = []

    # ------------------------------------------------------------------ #
    # 事件与快照
    # ------------------------------------------------------------------ #
    def _log(self, level: str, message: str) -> None:
        self.events.insert(0, {"time": _now(), "level": level, "message": message})
        del self.events[200:]

    def snapshot(self) -> dict:
        with self._lock:
            leases = list(self.leases.values())
            active = [
                l for l in leases
                if l["state"] in (LEASE_RESERVED, LEASE_CONFIGURED, LEASE_REMOVING)
            ]
            used = sorted(l["ipv4"] for l in active)
            available = [h for h in (self.pool["hosts"] if self.pool else []) if h not in used]
            return {
                "pool": self.pool,
                "pool_stats": {
                    "total": len(self.pool["hosts"]) if self.pool else 0,
                    "used": len(used),
                    "available": len(available),
                    "used_addresses": used,
                    "available_addresses": available,
                },
                "leases": sorted(leases, key=lambda l: l["created_at"], reverse=True),
                "nics": sorted(self.nics.values(), key=lambda n: n["sandbox_id"]),
                "faults": dict(self.faults),
                "events": list(self.events),
            }

    # ------------------------------------------------------------------ #
    # 地址池
    # ------------------------------------------------------------------ #
    def set_pool(self, cidr: str, force: bool = False) -> dict:
        try:
            net = IPv4Network(cidr, strict=False)
        except (ValueError, TypeError):
            raise CniError(400, "invalid_cidr", f"{cidr!r} 不是合法的 IPv4 CIDR")
        if net.version != 4:
            raise CniError(400, "invalid_cidr", "演练仅支持 IPv4 地址池")
        if net.prefixlen < 24 or net.prefixlen > 30:
            raise CniError(
                400, "pool_too_large",
                "演练地址池请使用 /24 ~ /30（4 ~ 254 个可用地址）的小段",
            )
        hosts = [str(h) for h in net.hosts()]
        with self._lock:
            busy = [
                l for l in self.leases.values()
                if l["state"] in (LEASE_RESERVED, LEASE_CONFIGURED, LEASE_REMOVING)
            ]
            if busy and not force:
                raise CniError(
                    409, "pool_in_use",
                    f"仍有 {len(busy)} 个未释放的租约，不能重置地址池；"
                    "确认撤除后再试，或显式强制重置。",
                )
            self.pool = {"cidr": str(net), "hosts": hosts}
            if force:
                self.leases.clear()
                self.nics.clear()
            self._log("info", f"地址池设置为 {net}，可用地址 {len(hosts)} 个")
            return self.snapshot()

    def reset(self) -> dict:
        with self._lock:
            self.pool = None
            self.leases.clear()
            self.nics.clear()
            self.faults = {"drop_add_receipt": False, "remove_status_unknown": False}
            self.events.clear()
            self._log("info", "演练环境已重置")
            return self.snapshot()

    def set_faults(self, drop_add_receipt: bool | None = None,
                   remove_status_unknown: bool | None = None) -> dict:
        with self._lock:
            if drop_add_receipt is not None:
                old = self.faults["drop_add_receipt"]
                self.faults["drop_add_receipt"] = bool(drop_add_receipt)
                if old != bool(drop_add_receipt):
                    self._log("warn",
                              "开启【丢回执】故障：网卡配好后 ADD 回执将丢失"
                              if drop_add_receipt
                              else "关闭【丢回执】故障")
            if remove_status_unknown is not None:
                old = self.faults["remove_status_unknown"]
                self.faults["remove_status_unknown"] = bool(remove_status_unknown)
                if old != bool(remove_status_unknown):
                    self._log("warn",
                              "开启【撤除状态未知】故障：DEL 将查不到网卡状态"
                              if remove_status_unknown
                              else "关闭【撤除状态未知】故障")
            return {"faults": dict(self.faults)}

    # ------------------------------------------------------------------ #
    # 地址分配
    # ------------------------------------------------------------------ #
    def _allocate(self) -> str:
        assert self.pool is not None
        held = {
            l["ipv4"] for l in self.leases.values()
            if l["state"] in (LEASE_RESERVED, LEASE_CONFIGURED, LEASE_REMOVING)
        }
        for host in self.pool["hosts"]:
            if host not in held:
                return host
        raise CniError(507, "pool_exhausted", "地址池已耗尽，没有可分配的 IPv4 地址")

    # ------------------------------------------------------------------ #
    # CNI ADD：创建 / 重试
    # ------------------------------------------------------------------ #
    def add(self, sandbox_id: str | None = None, ifname: str = "eth0",
            fault_override: bool | None = None) -> dict:
        """执行一次 CNI ADD。sandbox_id 为空则新建沙箱；非空则为重试。

        fault_override 用于单次请求覆盖全局"丢回执"开关，
        模拟调用方在故障消除后立刻重试。
        """
        with self._lock:
            if self.pool is None:
                raise CniError(400, "pool_not_set", "请先设置 IPv4 地址池")
            if not ifname or len(ifname) > 15:
                raise CniError(400, "invalid_ifname", "网卡名不能为空且长度不超过 15")

            drop_receipt = (
                self.faults["drop_add_receipt"] if fault_override is None else fault_override
            )
            existing = self.leases.get(sandbox_id) if sandbox_id else None

            # 情况一：全新沙箱，先租地址
            if existing is None:
                sandbox_id = sandbox_id or f"sbx-{uuid.uuid4().hex[:8]}"
                if sandbox_id in self.leases:
                    raise CniError(409, "sandbox_exists", f"{sandbox_id} 已存在")
                ip = self._allocate()
                lease = {
                    "sandbox_id": sandbox_id,
                    "ipv4": ip,
                    "state": LEASE_RESERVED,
                    "ifname": ifname,
                    "created_at": _now(),
                    "updated_at": _now(),
                    "released_at": None,
                    "add_attempts": 0,
                }
                self.leases[sandbox_id] = lease
                self._log("info", f"ADD {sandbox_id}：租约保留地址 {ip}（reserved）")
            else:
                lease = existing
                sandbox_id = lease["sandbox_id"]
                if lease["state"] == LEASE_REMOVING:
                    raise CniError(
                        409, "sandbox_removing",
                        f"{sandbox_id} 正在撤除且状态未知，不能重新 ADD；"
                        "请先确认网卡撤除并完成 DEL。",
                    )
                if lease["state"] == LEASE_RELEASED:
                    raise CniError(409, "sandbox_released",
                                   f"{sandbox_id} 已释放，请使用新的沙箱 ID")
                self._log("info",
                          f"ADD 重试 {sandbox_id}：沿用原地址 {lease['ipv4']}，"
                          "不重新分配")

            lease["add_attempts"] += 1

            # 情况二：网卡已配置（上次回执丢失），重试时做幂等确认
            nic = self.nics.get(sandbox_id)
            if nic is not None:
                if nic["ipv4"] != lease["ipv4"]:
                    # 理论上不该发生：地址归属以租约为准
                    raise CniError(
                        500, "address_mismatch",
                        f"网卡实际地址 {nic['ipv4']} 与租约地址 {lease['ipv4']} 不一致",
                    )
                if nic["state"] != NIC_CONFIGURED:
                    raise CniError(409, "nic_not_ready",
                                   f"网卡处于 {nic['state']} 状态，暂不能确认接入")
                self._log("info",
                          f"ADD 重试 {sandbox_id}：确认网卡 {ifname} 已配置 "
                          f"{lease['ipv4']}（幂等）")
            else:
                # 模拟在沙箱内插网卡并配地址，节点侧操作本身成功
                self.nics[sandbox_id] = {
                    "sandbox_id": sandbox_id,
                    "ifname": ifname,
                    "ipv4": lease["ipv4"],
                    "state": NIC_CONFIGURED,
                    "configured_at": _now(),
                }
                self._log("info",
                          f"ADD {sandbox_id}：节点已配置网卡 {ifname} = {lease['ipv4']}")

            # 网卡配好了，但回执可能在回程丢失
            if drop_receipt:
                # 已确认过的租约不降级：丢的只是本次冗余调用的回执，
                # 既有的接入事实仍然成立
                if lease["state"] != LEASE_CONFIGURED:
                    lease["state"] = LEASE_RESERVED
                lease["updated_at"] = _now()
                self._log(
                    "error",
                    f"ADD {sandbox_id}：网卡已配好 {lease['ipv4']}，"
                    "但回执丢失！租约停留在 reserved，地址已被占用",
                )
                raise CniError(
                    502, "add_receipt_lost",
                    f"沙箱 {sandbox_id} 的网卡已配置 {lease['ipv4']}，"
                    "但 ADD 回执丢失；请重试 ADD（将沿用同一地址）。",
                )

            lease["state"] = LEASE_CONFIGURED
            lease["updated_at"] = _now()
            self._log("info",
                      f"ADD {sandbox_id} 成功：确认网卡配置完成，沙箱接入 {lease['ipv4']}")
            return {"sandbox_id": sandbox_id, "lease": lease, "nic": self.nics[sandbox_id]}

    # ------------------------------------------------------------------ #
    # CNI DEL：删除 / 重试
    # ------------------------------------------------------------------ #
    def delete(self, sandbox_id: str, fault_override: bool | None = None) -> dict:
        """执行一次 CNI DEL，幂等。"""
        with self._lock:
            lease = self.leases.get(sandbox_id)
            if lease is None or lease["state"] == LEASE_RELEASED:
                # CNI 约定：对不存在/已释放的网络资源执行 DEL 应返回成功
                self._log("info", f"DEL {sandbox_id}：资源不存在，按幂等成功处理")
                return {"sandbox_id": sandbox_id, "released": True, "idempotent": True}

            status_unknown = (
                self.faults["remove_status_unknown"]
                if fault_override is None else fault_override
            )

            lease["state"] = LEASE_REMOVING
            lease["updated_at"] = _now()
            nic = self.nics.get(sandbox_id)
            if nic is not None:
                nic["state"] = NIC_REMOVING
            self._log("info", f"DEL {sandbox_id}：请求撤除网卡，地址 {lease['ipv4']} 暂保留")

            if status_unknown:
                self._log(
                    "error",
                    f"DEL {sandbox_id}：撤除时查询网卡状态失败（结果未知），"
                    f"保留网卡与地址 {lease['ipv4']}，等待重试确认",
                )
                raise CniError(
                    500, "remove_status_unknown",
                    f"沙箱 {sandbox_id} 撤除结果未知：未确认网卡已撤除，"
                    f"地址 {lease['ipv4']} 继续保留给该沙箱，请重试 DEL。",
                )

            # 故障关闭：确认网卡撤除（网卡本来就不存在也算确认成功）
            self.nics.pop(sandbox_id, None)
            lease["state"] = LEASE_RELEASED
            lease["updated_at"] = _now()
            lease["released_at"] = _now()
            self._log(
                "info",
                f"DEL {sandbox_id}：确认网卡已撤除，回收地址 {lease['ipv4']}",
            )
            return {"sandbox_id": sandbox_id, "released": True, "idempotent": False,
                    "released_ipv4": lease["ipv4"]}

    # ------------------------------------------------------------------ #
    # 辅助：校验演示用地址字面量
    # ------------------------------------------------------------------ #
    @staticmethod
    def validate_ipv4(literal: str) -> bool:
        try:
            return ip_address(literal).version == 4
        except ValueError:
            return False
