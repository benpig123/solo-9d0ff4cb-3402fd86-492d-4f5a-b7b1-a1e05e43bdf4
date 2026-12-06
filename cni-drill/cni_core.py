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
import time
import uuid
from datetime import datetime
from ipaddress import IPv4Network, ip_address

# 租约状态
LEASE_RESERVED = "reserved"      # 地址已分配，网卡尚未确认配置完成
LEASE_CONFIGURED = "configured"  # 网卡确认配置完成，沙箱已接入
LEASE_REMOVING = "removing"      # 撤除受阻，地址仍保留给原沙箱
LEASE_RELEASED = "released"      # 已确认撤除，地址回收

# 仍在占用地址的租约状态（released 不再占用）
HOLD_STATES = frozenset({LEASE_RESERVED, LEASE_CONFIGURED, LEASE_REMOVING})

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

        # ---- 耗尽复盘台账（为"最近 10 分钟"的事后查询保留） ----
        # 地址池"世代"：重新设池 / 强制重设 / 清空 都会结束旧世代并开新世代，
        # 即使 CIDR 相同也分开记录。每个世代固定容量，池满区间据此计算。
        self.epochs: list[dict] = []
        self._epoch_seq = 0
        # 租约占用状态变化（含失败操作里已经发生的部分），按时间顺序追加
        self.hold_events: list[dict] = []
        # 每次 ADD / DEL 尝试（用于标记"重试未改变占用"而不另起一段）
        self.attempts: list[dict] = []
        # 因池满被拒的创建
        self.rejects: list[dict] = []
        # 台账最早可查时刻（首次成功设池时确定；清空不会抹掉历史）
        self.history_started_ts: float | None = None
        # 当前世代内各沙箱最后一条已入账的租约状态
        self._ledger_last: dict[str, str] = {}

    # ------------------------------------------------------------------ #
    # 事件与快照
    # ------------------------------------------------------------------ #
    def _log(self, level: str, message: str) -> None:
        self.events.insert(0, {"time": _now(), "level": level, "message": message})
        del self.events[200:]

    def snapshot(self) -> dict:
        with self._lock:
            leases = list(self.leases.values())
            active = [l for l in leases if l["state"] in HOLD_STATES]
            used = sorted(l["ipv4"] for l in active)
            available = [h for h in (self.pool["hosts"] if self.pool else []) if h not in used]
            return {
                "pool": self.pool,
                "now_ts": time.time(),
                "history_started_ts": self.history_started_ts,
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
    # 耗尽复盘台账
    # ------------------------------------------------------------------ #
    def _start_epoch(self, cidr: str | None) -> None:
        """结束旧世代（若有）并开新世代。cidr=None 表示清空且未设池。"""
        now = time.time()
        if self.epochs:
            self.epochs[-1]["end_ts"] = now
        self._epoch_seq += 1
        self.epochs.append({
            "id": self._epoch_seq,
            "cidr": cidr,
            "total": len(self.pool["hosts"]) if self.pool else 0,
            "start_ts": now,
            "end_ts": None,
        })
        self._ledger_last.clear()
        if self.history_started_ts is None:
            self.history_started_ts = now

    def _log_hold(self, sandbox_id: str, ipv4: str, from_state: str | None,
                  to_state: str, cause: str, detail: str) -> None:
        """记录一次已发生的占用状态变化（成功或失败操作中的部分变化都算）。"""
        self.hold_events.append({
            "ts": time.time(),
            "epoch": self._epoch_seq,
            "sandbox_id": sandbox_id,
            "ipv4": ipv4,
            "from": from_state,
            "to": to_state,
            "cause": cause,
            "detail": detail,
        })
        self._ledger_last[sandbox_id] = to_state

    def _sync_lease_ledger(self, sandbox_id: str, cause: str, detail: str) -> None:
        """把当前世代内该沙箱租约状态的最新变化写入台账。

        只在状态确实变化时入账；重试 ADD/DEL 但占用状态未变（如
        configured→configured、removing→removing）不会产生新记录，
        因此不会把连续占用的时段切开。
        """
        lease = self.leases.get(sandbox_id)
        if lease is None:
            return
        prev = self._ledger_last.get(sandbox_id)
        state = lease["state"]
        if prev == state:
            return
        self._log_hold(sandbox_id, lease["ipv4"], prev, state, cause, detail)

    def _record_attempt(self, operation: str, sandbox_id: str | None,
                        outcome: str, from_state: str | None,
                        to_state: str | None, ipv4: str | None = None,
                        error: str | None = None) -> None:
        self.attempts.append({
            "ts": time.time(),
            "epoch": self._epoch_seq,
            "operation": operation,
            "sandbox_id": sandbox_id,
            "outcome": outcome,          # ok / error
            "from": from_state,
            "to": to_state,
            "ipv4": ipv4,
            "error": error,
        })

    def _record_reject(self, sandbox_id: str | None, ifname: str,
                       code: str, message: str) -> None:
        self.rejects.append({
            "ts": time.time(),
            "epoch": self._epoch_seq,
            "sandbox_id": sandbox_id,
            "ifname": ifname,
            "code": code,
            "message": message,
        })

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
                l for l in self.leases.values() if l["state"] in HOLD_STATES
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
            # 重新设池即结束旧世代；即使 CIDR 相同也开新世代、分开记录
            self._start_epoch(str(net))
            self._log("info", f"地址池设置为 {net}，可用地址 {len(hosts)} 个")
            return self.snapshot()

    def reset(self) -> dict:
        with self._lock:
            self.pool = None
            self.leases.clear()
            self.nics.clear()
            self.faults = {"drop_add_receipt": False, "remove_status_unknown": False}
            self.events.clear()
            # 清空同样结束旧世代；台账历史保留，供耗尽复盘继续追溯
            self._start_epoch(None)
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
            l["ipv4"] for l in self.leases.values() if l["state"] in HOLD_STATES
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
            # 本次尝试前的占用状态（全新沙箱为 None），供复盘判断是否改变占用
            attempt_from = existing["state"] if existing is not None else None

            # 情况一：全新沙箱，先租地址
            if existing is None:
                sandbox_id = sandbox_id or f"sbx-{uuid.uuid4().hex[:8]}"
                if sandbox_id in self.leases:
                    raise CniError(409, "sandbox_exists", f"{sandbox_id} 已存在")
                try:
                    ip = self._allocate()
                except CniError as exc:
                    if exc.code == "pool_exhausted":
                        # 这次创建因池满被拒，单独入账供复盘
                        self._record_reject(sandbox_id, ifname, exc.code, exc.message)
                        self._record_attempt(
                            "add", sandbox_id, "error", None, None, None, exc.code,
                        )
                    raise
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
                    self._record_attempt(
                        "add", sandbox_id, "error", lease["state"], lease["state"],
                        lease["ipv4"], "sandbox_removing",
                    )
                    raise CniError(
                        409, "sandbox_removing",
                        f"{sandbox_id} 正在撤除且状态未知，不能重新 ADD；"
                        "请先确认网卡撤除并完成 DEL。",
                    )
                if lease["state"] == LEASE_RELEASED:
                    self._record_attempt(
                        "add", sandbox_id, "error", lease["state"], lease["state"],
                        lease["ipv4"], "sandbox_released",
                    )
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
                    self._record_attempt(
                        "add", sandbox_id, "error", attempt_from, attempt_from,
                        lease["ipv4"], "address_mismatch",
                    )
                    raise CniError(
                        500, "address_mismatch",
                        f"网卡实际地址 {nic['ipv4']} 与租约地址 {lease['ipv4']} 不一致",
                    )
                if nic["state"] != NIC_CONFIGURED:
                    self._record_attempt(
                        "add", sandbox_id, "error", attempt_from, attempt_from,
                        lease["ipv4"], "nic_not_ready",
                    )
                    raise CniError(409, "nic_not_ready",
                                   f"网卡处于 {nic['state']} 状态，暂不能确认接入")
                self._log("info",
                          f"ADD 重试 {sandbox_id}：确认网卡 {ifname} 已配置 "
                          f"{lease['ipv4']}（幂等）")
                confirmed_existing_nic = True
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
                confirmed_existing_nic = False

            # 网卡配好了，但回执可能在回程丢失
            if drop_receipt:
                # 已确认过的租约不降级：丢的只是本次冗余调用的回执，
                # 既有的接入事实仍然成立
                if lease["state"] != LEASE_CONFIGURED:
                    lease["state"] = LEASE_RESERVED
                lease["updated_at"] = _now()
                # 失败操作中已经发生的占用变化（新建租约的 reserved 占用）照样入账
                self._sync_lease_ledger(sandbox_id, "add_receipt_lost",
                                        "网卡已配好但 ADD 回执丢失，地址仍被占用")
                self._record_attempt(
                    "add", sandbox_id, "error", attempt_from, lease["state"],
                    lease["ipv4"], "add_receipt_lost",
                )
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
            self._sync_lease_ledger(
                sandbox_id,
                "add_confirmed" if confirmed_existing_nic else "add_configured",
                "网卡确认配置完成，沙箱接入",
            )
            self._record_attempt(
                "add", sandbox_id, "ok", attempt_from, lease["state"],
                lease["ipv4"], None,
            )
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
                self._record_attempt(
                    "del", sandbox_id, "ok",
                    lease["state"] if lease else None,
                    lease["state"] if lease else None, None, None,
                )
                return {"sandbox_id": sandbox_id, "released": True, "idempotent": True}

            status_unknown = (
                self.faults["remove_status_unknown"]
                if fault_override is None else fault_override
            )

            prior_state = lease["state"]
            lease["state"] = LEASE_REMOVING
            lease["updated_at"] = _now()
            nic = self.nics.get(sandbox_id)
            if nic is not None:
                nic["state"] = NIC_REMOVING
            self._log("info", f"DEL {sandbox_id}：请求撤除网卡，地址 {lease['ipv4']} 暂保留")

            if status_unknown:
                # 撤除失败但租约已进入 removing：已发生的占用变化照样入账
                self._sync_lease_ledger(
                    sandbox_id, "remove_status_unknown",
                    "撤除时查询网卡状态失败，地址继续保留给原沙箱",
                )
                self._record_attempt(
                    "del", sandbox_id, "error", prior_state, lease["state"],
                    lease["ipv4"], "remove_status_unknown",
                )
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
            self._sync_lease_ledger(sandbox_id, "del_confirmed", "确认网卡已撤除，地址回收")
            self._record_attempt(
                "del", sandbox_id, "ok", prior_state, lease["state"], lease["ipv4"], None,
            )
            self._log(
                "info",
                f"DEL {sandbox_id}：确认网卡已撤除，回收地址 {lease['ipv4']}",
            )
            return {"sandbox_id": sandbox_id, "released": True, "idempotent": False,
                    "released_ipv4": lease["ipv4"]}

    # ------------------------------------------------------------------ #
    # 耗尽复盘：最近 N 分钟内池满的各段
    # ------------------------------------------------------------------ #
    @staticmethod
    def _fmt_ts(ts: float | None) -> str | None:
        if ts is None:
            return None
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")

    def _build_intervals(self, epoch: dict) -> tuple[list[dict], float | None]:
        """把单一世代内已入账的占用状态变化折叠成"池满区间"。

        返回 (区间列表, 仍未闭合的池满起点)。仅 已占用数 == 总容量 的时段
        为池满。从该世代全部事件重放（而不只是窗口内），所以窗口开始前
        已占用的地址也计入占用数。

        同一时刻的事件成批处理：先释放后占用。若同一时刻"释放 + 重新占用"
        使池仍保持满，则不切开，视为一段连续的池满。
        """
        sid_states: dict[str, str] = {}
        intervals: list[dict] = []
        open_start: float | None = None
        total = epoch["total"]
        epoch_events = [e for e in self.hold_events if e["epoch"] == epoch["id"]]

        def occupied() -> int:
            return sum(1 for s in sid_states.values() if s in HOLD_STATES)

        grouped: dict[float, list[dict]] = {}
        for ev in epoch_events:
            grouped.setdefault(ev["ts"], []).append(ev)

        for ts in sorted(grouped):
            batch = grouped[ts]
            was_full = total > 0 and occupied() == total
            # 先释放后占用，仅用于同刻结算后的占用数，不影响"连续满"的判定
            for ev in sorted(batch, key=lambda e: e["to"] in HOLD_STATES):
                sid_states[ev["sandbox_id"]] = ev["to"]
            now_full = total > 0 and occupied() == total
            if was_full and not now_full:
                if open_start is not None and ts > open_start:
                    intervals.append({"start_ts": open_start, "end_ts": ts})
                open_start = None
            elif not was_full and now_full:
                open_start = ts

        # 合并首尾相接、同一时刻结束又开始的区间（跨"释放+重占"也应连续）
        merged: list[dict] = []
        for iv in intervals:
            if merged and merged[-1]["end_ts"] == iv["start_ts"]:
                merged[-1]["end_ts"] = iv["end_ts"]
            else:
                merged.append(dict(iv))
        return merged, open_start

    def _holders_before(self, epoch: dict, ts: float) -> dict[str, dict]:
        """回放该世代内 ts 之前的事件，得到按沙箱的占用状态。"""
        states: dict[str, dict] = {}
        for ev in self.hold_events:
            if ev["epoch"] != epoch["id"] or ev["ts"] >= ts:
                continue
            states[ev["sandbox_id"]] = ev
        return states

    def _render_interval(self, epoch: dict, start: float, end: float,
                         ongoing: bool = False) -> dict:
        """列出某段池满时段内的持有沙箱分类、被拒创建与占用变化。"""
        evs = [
            e for e in self.hold_events
            if e["epoch"] == epoch["id"] and start <= e["ts"] < end
        ]
        # 段内实际占着地址的沙箱：以段末"最后一刻之前"的状态为准，
        # 这样窗口开始前就已占用、段内未变化的沙箱也会出现。
        holders = self._holders_before(epoch, end)
        pending, configured, removing = [], [], []
        for sid, ev in holders.items():
            if ev["to"] not in HOLD_STATES:
                continue
            item = {"sandbox_id": sid, "ipv4": ev["ipv4"], "state": ev["to"]}
            if ev["to"] == LEASE_RESERVED:
                pending.append(item)
            elif ev["to"] == LEASE_CONFIGURED:
                configured.append(item)
            else:
                removing.append(item)

        rejects = [
            {
                "sandbox_id": r["sandbox_id"],
                "ifname": r["ifname"],
                "time": self._fmt_ts(r["ts"]),
            }
            for r in self.rejects
            if r["epoch"] == epoch["id"] and start <= r["ts"] < end
        ]

        changes = [
            {
                "time": self._fmt_ts(ev["ts"]),
                "sandbox_id": ev["sandbox_id"],
                "ipv4": ev["ipv4"],
                "from": ev["from"],
                "to": ev["to"],
                "cause": ev["cause"],
                "detail": ev["detail"],
            }
            for ev in evs
        ]

        # 段内的每次 ADD/DEL 尝试；未改变占用状态的重试标为未另起一段
        retries = [
            {
                "time": self._fmt_ts(a["ts"]),
                "operation": a["operation"],
                "sandbox_id": a["sandbox_id"],
                "outcome": a["outcome"],
                "from": a["from"],
                "to": a["to"],
                "error": a["error"],
                "occupancy_changed": a["from"] != a["to"],
            }
            for a in self.attempts
            if a["epoch"] == epoch["id"] and start <= a["ts"] < end
        ]

        return {
            "start_ts": start,
            "end_ts": end,
            "start": self._fmt_ts(start),
            "end": self._fmt_ts(end),
            "ongoing": ongoing,
            "duration_seconds": round(end - start, 1),
            "sandboxes": {
                "pending": sorted(pending, key=lambda i: i["sandbox_id"]),
                "configured": sorted(configured, key=lambda i: i["sandbox_id"]),
                "removing": sorted(removing, key=lambda i: i["sandbox_id"]),
            },
            "rejected_creates": sorted(rejects, key=lambda r: r["time"] or ""),
            "occupancy_changes": changes,
            "retries": retries,
        }

    def exhaustion_review(self, start_ts: float | None = None,
                          end_ts: float | None = None,
                          window_seconds: float = 600) -> dict:
        """返回窗口内各世代的池满时段复盘。

        * start_ts/end_ts 为 epoch 秒（网页选定的起止时刻）；
        * 未给定时取最近 window_seconds 秒；
        * 历史不足时在 coverage 中标明最早可查时刻；
        * 窗口开始前已占用的地址照算（_build_intervals 重放整代事件）。
        """
        with self._lock:
            now = time.time()
            if end_ts is None:
                end_ts = now
            if start_ts is None:
                start_ts = end_ts - window_seconds
            if start_ts > end_ts:
                start_ts, end_ts = end_ts, start_ts

            earliest = self.history_started_ts
            insufficient = earliest is None or start_ts < earliest
            if earliest is None:
                effective_start = start_ts
            else:
                effective_start = max(start_ts, earliest)

            epochs_out = []
            for epoch in self.epochs:
                epoch_start = epoch["start_ts"]
                epoch_end = epoch["end_ts"] if epoch["end_ts"] is not None else now
                lo = max(epoch_start, effective_start)
                hi = min(epoch_end, end_ts)
                if hi <= lo:
                    continue
                intervals, open_start = self._build_intervals(epoch)

                clipped = []
                for iv in intervals:
                    a = max(iv["start_ts"], lo)
                    b = min(iv["end_ts"], hi)
                    if b > a:
                        clipped.append((a, b, False))
                # 尚未闭合的尾部：世代已结束则在世代终点闭合，否则延续到查询终点
                if open_start is not None:
                    a = max(open_start, lo)
                    if epoch["end_ts"] is not None:
                        # 重设 / 清空结束了旧池，池满段到此为止
                        b = min(epoch["end_ts"], hi)
                        if b > a:
                            clipped.append((a, b, False))
                    elif hi > a:
                        clipped.append((a, hi, True))

                rendered = [
                    self._render_interval(epoch, a, b, ongoing) for a, b, ongoing in clipped
                ]
                epochs_out.append({
                    "epoch": epoch["id"],
                    "cidr": epoch["cidr"],
                    "total": epoch["total"],
                    "start": self._fmt_ts(epoch["start_ts"]),
                    "end": self._fmt_ts(epoch["end_ts"]) if epoch["end_ts"] else None,
                    "intervals": rendered,
                })

            return {
                "window": {
                    "start": self._fmt_ts(start_ts),
                    "end": self._fmt_ts(end_ts),
                    "start_ts": start_ts,
                    "end_ts": end_ts,
                },
                "coverage": {
                    "history_started_ts": earliest,
                    "history_started": self._fmt_ts(earliest),
                    "requested_start_ts": start_ts,
                    "effective_start_ts": effective_start,
                    "effective_start": self._fmt_ts(effective_start),
                    "insufficient_history": insufficient,
                    "note": (
                        ("暂无可查历史（尚未成功设置地址池）" if earliest is None
                         else f"历史不足：可查最早为 {self._fmt_ts(earliest)}")
                        if insufficient else "覆盖所选窗口"
                    ),
                },
                "epochs": epochs_out,
            }

    # ------------------------------------------------------------------ #
    # 辅助：校验演示用地址字面量
    # ------------------------------------------------------------------ #
    @staticmethod
    def validate_ipv4(literal: str) -> bool:
        try:
            return ip_address(literal).version == 4
        except ValueError:
            return False
