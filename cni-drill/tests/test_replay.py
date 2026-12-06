"""耗尽复盘（最近 10 分钟池满时段）单元测试。

用可控时钟替换 time.time，使各事件的时间间隔确定，断言不依赖真实等待。
"""

import sys
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cni_core import CniError, CniLab  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1_800_000_000.0):
        self.now = start

    def time(self) -> float:
        return self.now

    def tick(self, seconds: float = 1.0) -> None:
        self.now += seconds


class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self._patch = patch("cni_core.time.time", side_effect=self.clock.time)
        self._patch.start()
        self.lab = CniLab()

    def tearDown(self):
        self._patch.stop()

    def _add(self, sid, **kw):
        result = self.lab.add(sandbox_id=sid, **kw)
        self.clock.tick()
        return result

    def _reject(self, sid):
        with self.assertRaises(CniError):
            self.lab.add(sandbox_id=sid)
        self.clock.tick()

    def _delete(self, sid, **kw):
        result = self.lab.delete(sid, **kw)
        self.clock.tick()
        return result

    def _segments(self, review):
        return [
            iv for ep in review["epochs"] for iv in ep["intervals"]
        ]

    # 池满形成一个区间；腾出地址后区间闭合；再占满另起一段
    def test_full_segment_closes_and_reopens(self):
        self.lab.set_pool("10.244.8.0/30")  # 2 个地址
        self.clock.tick()
        self._add("sbx-a")
        t_full = self.clock.now
        self._add("sbx-b")                 # 此刻池满

        self._reject("sbx-rejected")
        t_free = self.clock.now
        self._delete("sbx-a")              # 腾出地址，区间应在此闭合
        self._add("sbx-c")                 # 再次占满，另起一段

        review = self.lab.exhaustion_review()
        segs = self._segments(review)
        self.assertEqual(len(segs), 2)
        self.assertEqual(segs[0]["start_ts"], t_full)
        self.assertEqual(segs[0]["end_ts"], t_free)
        self.assertTrue(segs[1]["ongoing"])
        # 被拒创建落在第一段内
        self.assertEqual(
            [r["sandbox_id"] for r in segs[0]["rejected_creates"]], ["sbx-rejected"]
        )

    # 段内按占用状态分列待确认 / 已接入 / 撤除受阻
    def test_segment_categories_include_failed_ops(self):
        self.lab.set_pool("10.244.8.0/30")
        self._add("sbx-ok")

        # 丢回执：新建租约停在 reserved，属于"待确认"
        self.lab.set_faults(drop_add_receipt=True)
        with self.assertRaises(CniError):
            self.lab.add(sandbox_id="sbx-lost")
        self.clock.tick()
        self.lab.set_faults(drop_add_receipt=False)

        # 撤除状态未知：租约 configured→removing，属于"撤除受阻"
        self.lab.set_faults(remove_status_unknown=True)
        with self.assertRaises(CniError):
            self.lab.delete("sbx-ok")
        self.clock.tick()
        self.lab.set_faults(remove_status_unknown=False)

        review = self.lab.exhaustion_review()
        seg = self._segments(review)[0]
        self.assertEqual(
            [i["sandbox_id"] for i in seg["sandboxes"]["pending"]], ["sbx-lost"]
        )
        self.assertEqual(
            [i["sandbox_id"] for i in seg["sandboxes"]["removing"]], ["sbx-ok"]
        )
        self.assertEqual(seg["sandboxes"]["configured"], [])
        # 失败操作中已发生的占用变化都有记录
        causes = {c["cause"] for c in seg["occupancy_changes"]}
        self.assertIn("add_receipt_lost", causes)
        self.assertIn("remove_status_unknown", causes)

    # 窗口开始前已占用的地址照算：起始截断后仍能列出持有者
    def test_holders_held_before_window_window_start(self):
        self.lab.set_pool("10.244.8.0/30")
        self._add("sbx-a")
        self._add("sbx-b")
        self.clock.tick(2)
        # 窗口从池满之后开始：段被截断，但两个占用者仍应列出
        start = self.clock.now
        self.clock.tick(1)
        review = self.lab.exhaustion_review(start_ts=start, end_ts=self.clock.now)
        seg = self._segments(review)[0]
        self.assertEqual(seg["start_ts"], start)
        self.assertEqual(
            [i["sandbox_id"] for i in seg["sandboxes"]["configured"]],
            ["sbx-a", "sbx-b"],
        )

    # 重试未改变占用状态时，不切开、不另起一段
    def test_retry_without_state_change_does_not_split(self):
        self.lab.set_pool("10.244.8.0/30")
        self._add("sbx-a")
        self._add("sbx-b")           # 满
        self._add("sbx-a")           # 重试 configured→configured，占用不变
        self._reject("sbx-x")        # 池满被拒（占用不变）
        self._add("sbx-b")           # 再次重试，占用不变

        review = self.lab.exhaustion_review()
        segs = self._segments(review)
        self.assertEqual(len(segs), 1)
        retries = segs[0]["retries"]
        no_change = [r for r in retries if not r["occupancy_changed"]]
        self.assertTrue(no_change)
        # 所有"未改变占用"的重试均被标注，且都没有产生占用变化事件
        self.assertEqual(
            len(segs[0]["occupancy_changes"]), 1  # 只有 sbx-b 的接入那次
        )

    # 重新设池 / 强制重置 / 清空都结束旧世代，同一 CIDR 也分开
    def test_epochs_split_on_pool_reset_and_clear(self):
        self.lab.set_pool("10.244.9.0/30")
        self._add("sbx-1")
        self._add("sbx-2")
        self.lab.set_pool("10.244.9.0/30", force=True)   # 相同 CIDR 强制重设
        self.clock.tick()
        self._add("sbx-3")

        review = self.lab.exhaustion_review()
        self.assertEqual(len(review["epochs"]), 2)
        self.assertEqual([e["cidr"] for e in review["epochs"]],
                         ["10.244.9.0/30", "10.244.9.0/30"])
        # 第一代的池满区间在重设时闭合，第二代独立记录
        self.assertEqual(len(review["epochs"][0]["intervals"]), 1)
        self.assertEqual(review["epochs"][0]["intervals"][0]["ongoing"], False)

        self.lab.reset()  # 清空同样结束世代并开新世代
        # 新世代刚开、时长为零，通常不与窗口相交；检查内部世代与旧世代闭合
        self.assertEqual(len(self.lab.epochs), 3)
        self.assertIsNone(self.lab.epochs[2]["cidr"])
        self.assertIsNotNone(self.lab.epochs[1]["end_ts"])
        review2 = self.lab.exhaustion_review()
        self.assertEqual(len(review2["epochs"]), 2)
        self.assertIsNotNone(review2["epochs"][1]["end"])

    # 历史不足时标明可查范围
    def test_insufficient_history_reports_coverage(self):
        self.lab.set_pool("10.244.8.0/30")
        self._add("sbx-a")
        self._add("sbx-b")
        earliest = self.lab.history_started_ts
        review = self.lab.exhaustion_review(
            start_ts=earliest - 120, end_ts=self.clock.now
        )
        self.assertTrue(review["coverage"]["insufficient_history"])
        self.assertEqual(review["coverage"]["effective_start_ts"], earliest)
        self.assertIn("历史不足", review["coverage"]["note"])

        review2 = self.lab.exhaustion_review(
            start_ts=earliest + 1, end_ts=self.clock.now
        )
        self.assertFalse(review2["coverage"]["insufficient_history"])

    # 地址复用（同一地址先后给不同沙箱）分别出现在各自区间
    def test_reused_address_appears_in_both_segments(self):
        self.lab.set_pool("10.244.8.0/30")
        self._add("sbx-old")
        self._add("sbx-other")
        self._delete("sbx-old")          # 释放 .1
        self._add("sbx-new")             # 复用 .1，重新占满

        segs = self._segments(self.lab.exhaustion_review())
        self.assertEqual(len(segs), 2)
        first = segs[0]["sandboxes"]["configured"]
        second = segs[1]["sandboxes"]["configured"]
        self.assertEqual({i["sandbox_id"] for i in first}, {"sbx-old", "sbx-other"})
        self.assertEqual({i["sandbox_id"] for i in second}, {"sbx-other", "sbx-new"})
        reused = [i for i in second if i["sandbox_id"] == "sbx-new"][0]
        self.assertEqual(reused["ipv4"], "10.244.8.1")

    # 未设池时查询不报错，历史为空
    def test_review_before_any_pool(self):
        review = self.lab.exhaustion_review()
        self.assertEqual(review["epochs"], [])
        self.assertIsNone(review["coverage"]["history_started_ts"])
        self.assertTrue(review["coverage"]["insufficient_history"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
