"""CniLab 状态机单元测试（仅标准库）：
覆盖丢回执重试、撤除受阻保留地址、幂等与地址回收等关键语义。
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cni_core import (  # noqa: E402
    CniError,
    CniLab,
    LEASE_CONFIGURED,
    LEASE_RELEASED,
    LEASE_REMOVING,
    LEASE_RESERVED,
    NIC_CONFIGURED,
    NIC_REMOVING,
)

CIDR = "10.244.8.0/29"  # 6 个可用地址 .1 ~ .6


class CniLabTests(unittest.TestCase):
    def setUp(self):
        self.lab = CniLab()
        self.lab.set_pool(CIDR)

    # 正常接入 + 地址顺序分配
    def test_happy_path_allocates_sequentially(self):
        a = self.lab.add(sandbox_id="sbx-a")
        b = self.lab.add(sandbox_id="sbx-b")
        self.assertEqual(a["lease"]["ipv4"], "10.244.8.1")
        self.assertEqual(b["lease"]["ipv4"], "10.244.8.2")
        self.assertEqual(a["lease"]["state"], LEASE_CONFIGURED)
        self.assertEqual(self.lab.nics["sbx-a"]["state"], NIC_CONFIGURED)

    # 故障一：网卡配好但回执丢失 → 重试沿用原地址并确认接入
    def test_dropped_receipt_then_retry_reuses_same_ip(self):
        self.lab.set_faults(drop_add_receipt=True)

        with self.assertRaises(CniError) as ctx:
            self.lab.add(sandbox_id="sbx-1")
        self.assertEqual(ctx.exception.code, "add_receipt_lost")

        snap = self.lab.snapshot()
        lease = self.lab.leases["sbx-1"]
        nic = self.lab.nics["sbx-1"]
        # 网卡实际已配好，地址与租约一致
        self.assertEqual(nic["ipv4"], "10.244.8.1")
        self.assertEqual(nic["state"], NIC_CONFIGURED)
        # 但租约停在 reserved，地址仍被占用
        self.assertEqual(lease["state"], LEASE_RESERVED)
        self.assertEqual(lease["ipv4"], nic["ipv4"])
        self.assertIn("10.244.8.1", snap["pool_stats"]["used_addresses"])
        self.assertNotIn("10.244.8.1", snap["pool_stats"]["available_addresses"])

        # 另一个沙箱不能拿到被保留的地址（对它单次关闭丢回执，走正常 ADD）
        other = self.lab.add(sandbox_id="sbx-2", fault_override=False)
        self.assertEqual(other["lease"]["ipv4"], "10.244.8.2")

        # 故障消除后重试：必须沿用原地址，不重新分配
        result = self.lab.add(sandbox_id="sbx-1", fault_override=False)
        self.assertEqual(result["lease"]["ipv4"], "10.244.8.1")
        self.assertEqual(result["lease"]["state"], LEASE_CONFIGURED)
        self.assertEqual(result["lease"]["add_attempts"], 2)
        self.assertEqual(self.lab.nics["sbx-1"]["ipv4"], "10.244.8.1")

        # 故障仍开着时重试依然报错，但已确认的状态不降级、地址不变
        with self.assertRaises(CniError):
            self.lab.add(sandbox_id="sbx-1")
        self.assertEqual(self.lab.leases["sbx-1"]["ipv4"], "10.244.8.1")
        self.assertEqual(self.lab.leases["sbx-1"]["state"], LEASE_CONFIGURED)

    # 故障二：撤除状态未知 → 地址保留；重试确认后才回收
    def test_remove_unknown_holds_ip_until_confirmed(self):
        self.lab.add(sandbox_id="sbx-r")
        self.assertEqual(self.lab.leases["sbx-r"]["ipv4"], "10.244.8.1")

        self.lab.set_faults(remove_status_unknown=True)
        with self.assertRaises(CniError) as ctx:
            self.lab.delete("sbx-r")
        self.assertEqual(ctx.exception.code, "remove_status_unknown")

        lease = self.lab.leases["sbx-r"]
        nic = self.lab.nics["sbx-r"]
        self.assertEqual(lease["state"], LEASE_REMOVING)
        self.assertEqual(nic["state"], NIC_REMOVING)
        # 确认撤除前地址一直保留给原沙箱
        snap = self.lab.snapshot()
        self.assertIn("10.244.8.1", snap["pool_stats"]["used_addresses"])

        # removing 状态拒绝重新 ADD
        with self.assertRaises(CniError) as ctx:
            self.lab.add(sandbox_id="sbx-r")
        self.assertEqual(ctx.exception.code, "sandbox_removing")

        # 故障消除后重试 DEL：确认撤除、回收地址
        result = self.lab.delete("sbx-r", fault_override=False)
        self.assertTrue(result["released"])
        self.assertEqual(result["released_ipv4"], "10.244.8.1")
        self.assertEqual(self.lab.leases["sbx-r"]["state"], LEASE_RELEASED)
        self.assertNotIn("sbx-r", self.lab.nics)
        snap = self.lab.snapshot()
        self.assertIn("10.244.8.1", snap["pool_stats"]["available_addresses"])

        # 回收的地址可被新沙箱重新拿到
        reused = self.lab.add(sandbox_id="sbx-new")
        self.assertEqual(reused["lease"]["ipv4"], "10.244.8.1")

    # DEL 幂等：不存在 / 已释放的沙箱再删也成功
    def test_delete_is_idempotent(self):
        r1 = self.lab.delete("never-existed")
        self.assertTrue(r1["idempotent"])
        self.lab.add(sandbox_id="sbx-d")
        self.lab.delete("sbx-d")
        r2 = self.lab.delete("sbx-d")
        self.assertTrue(r2["idempotent"])

    # 地址池耗尽
    def test_pool_exhaustion(self):
        for i in range(6):
            self.lab.add(sandbox_id=f"sbx-{i}")
        with self.assertRaises(CniError) as ctx:
            self.lab.add(sandbox_id="sbx-extra")
        self.assertEqual(ctx.exception.code, "pool_exhausted")

    # 占用中不允许换池，强制重置可以
    def test_pool_locked_while_busy(self):
        self.lab.add(sandbox_id="sbx-x")
        with self.assertRaises(CniError) as ctx:
            self.lab.set_pool("10.9.9.0/30")
        self.assertEqual(ctx.exception.code, "pool_in_use")
        self.lab.set_pool("10.9.9.0/30", force=True)
        self.assertEqual(self.lab.snapshot()["pool"]["cidr"], "10.9.9.0/30")
        self.assertEqual(self.lab.leases, {})

    # 非法输入
    def test_validation(self):
        with self.assertRaises(CniError):
            self.lab.set_pool("not-a-cidr")
        with self.assertRaises(CniError):
            self.lab.set_pool("10.0.0.0/8")  # 演练限制小段
        lab2 = CniLab()
        with self.assertRaises(CniError) as ctx:
            lab2.add(sandbox_id="sbx-nopool")
        self.assertEqual(ctx.exception.code, "pool_not_set")

    # 已释放的沙箱 ID 不能再 ADD（需新建）
    def test_released_sandbox_cannot_readd(self):
        self.lab.add(sandbox_id="sbx-z")
        self.lab.delete("sbx-z")
        with self.assertRaises(CniError) as ctx:
            self.lab.add(sandbox_id="sbx-z")
        self.assertEqual(ctx.exception.code, "sandbox_released")


if __name__ == "__main__":
    unittest.main(verbosity=2)
