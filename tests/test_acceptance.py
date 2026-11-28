"""验收测试：三个规定反例 + 撤销/缺页/篡改/历史水位重现。

运行：python -m unittest tests.test_acceptance -v
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from retention.engine import RetentionEngine, verdict_at
from retention.model import (
    APPROVAL,
    CLEAR,
    GAP,
    HOLD,
    RETAIN,
    REASON_CROSS_TENANT,
    REASON_DOUBLE_REVOKE,
    REVOKE,
    canonical_json,
)
from retention.pagedlog import PagedLog, ReadCountingBlockStore
from retention import scenarios
from retention.verifier import verify_quarantine, verify_report


class EngineHarness:
    """为每个用例搭建独立临时存储与引擎。"""

    def __init__(self, page_size=50):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.page_size = page_size
        self.store = ReadCountingBlockStore(self.root)
        self.logs: dict[str, PagedLog] = {}
        self.registry: dict[str, list[str]] = {}

    def cleanup(self):
        self._tmp.cleanup()

    def log_for(self, tenant: str) -> PagedLog:
        if tenant not in self.logs:
            self.logs[tenant] = PagedLog(self.store, tenant, self.page_size)
        return self.logs[tenant]

    def register_event(self, tenant: str, event: str):
        self.registry.setdefault(tenant, [])
        if event not in self.registry[tenant]:
            self.registry[tenant].append(event)

    def engine(self) -> RetentionEngine:
        return RetentionEngine(
            self.logs, event_registry=self.registry,
            store=self.store, page_size=self.page_size,
        )


class TestCounterexample1ZeroWidth(unittest.TestCase):
    """反例 1：有效期前后相等 —— 零宽签批在任何时刻都不生效。"""

    def setUp(self):
        self.h = EngineHarness()
        self.case = scenarios.build_zero_width_case()
        for rec in self.case["records"]:
            self.h.log_for(rec.tenant)
            self.h.register_event(rec.tenant, self.case["event"])
        eng = self.h.engine()
        for rec in self.case["records"]:
            self.assertTrue(eng.ingest(rec))
        self.report = eng.evaluate(self.case["tenant"], self.case["event"])

    def tearDown(self):
        self.h.cleanup()

    def test_zero_width_never_clear(self):
        for t in self.case["probes"]:
            self.assertEqual(
                verdict_at(self.report, t), RETAIN,
                f"零宽签批在 t={t} 不应生效",
            )

    def test_minimal_segments_collapse(self):
        # 零宽令不贡献端点：整条轴退化为一个片段（最少切分）
        self.assertEqual(len(self.report.verdict_segments), 1)

    def test_control_one_unit_window_is_clear(self):
        # 对照组：仅把 valid_to 后移 1 个刻度，窗口内即可 CLEAR
        h2 = EngineHarness()
        try:
            c = self.case
            h2.register_event(c["tenant"], c["event"])
            eng = h2.engine()
            for rec in c["control_records"]:
                eng.ingest(rec)
            rep = eng.evaluate(c["tenant"], c["event"])
            self.assertEqual(verdict_at(rep, c["edge"]), CLEAR)
            self.assertEqual(verdict_at(rep, c["edge"] - 1), RETAIN)
        finally:
            h2.cleanup()

    def test_report_independently_verifies(self):
        result = verify_report(self.h.store, self.report)
        self.assertTrue(result.ok, result.errors)


class TestCounterexample2LateArrival(unittest.TestCase):
    """反例 2：晚到令 —— 以原接收水位重现时晚到令不可见。"""

    def setUp(self):
        self.h = EngineHarness()
        self.case = scenarios.build_late_arrival_case()
        self.h.register_event(self.case["tenant"], self.case["event"])
        eng = self.h.engine()
        for rec in self.case["records"]:
            eng.ingest(rec)
        self.eng = eng

    def tearDown(self):
        self.h.cleanup()

    def test_watermark_progression(self):
        c = self.case
        wm = c["watermarks"]
        probe = c["probe"]
        r0 = self.eng.replay_at_watermark(c["tenant"], c["event"], wm["W0_delivered"])
        r1 = self.eng.evaluate(c["tenant"], c["event"], wm["W1_approval"])
        r2 = self.eng.evaluate(c["tenant"], c["event"], wm["W2_hold"])
        self.assertEqual(verdict_at(r0, probe), RETAIN)   # 交付水位：签批未到
        self.assertEqual(verdict_at(r1, probe), CLEAR)    # 签批到达
        self.assertEqual(verdict_at(r2, probe), RETAIN)   # 禁删令到达且优先

    def test_historical_replay_is_byte_stable(self):
        # 历史报告以原水位重现：即使后续令已全部入链，报告哈希保持原值
        c = self.case
        historical = self.eng.replay_at_watermark(
            c["tenant"], c["event"], c["watermarks"]["W0_delivered"])
        replayed = self.eng.replay_at_watermark(
            c["tenant"], c["event"], c["watermarks"]["W0_delivered"])
        self.assertEqual(historical.report_hash, replayed.report_hash)
        self.assertEqual(historical.verdict_segments, replayed.verdict_segments)
        # 重现视图中两条晚到令都不可见
        self.assertEqual(historical.visible_frame_seqs, ())

    def test_all_three_reports_verify(self):
        c = self.case
        for w in c["watermarks"].values():
            rep = self.eng.evaluate(c["tenant"], c["event"], w)
            result = verify_report(self.h.store, rep)
            self.assertTrue(result.ok, result.errors)


class TestCounterexample3CrossTenant(unittest.TestCase):
    """反例 3：跨租户冲突 —— 外来令被隔离，目标分区判定不被污染。"""

    def setUp(self):
        self.h = EngineHarness()
        self.case = scenarios.build_cross_tenant_case()
        self.h.register_event(self.case["tenant_b"], self.case["event_b"])
        self.eng = self.h.engine()
        # T-B 自身签批正常入链
        for rec in self.case["records_b"]:
            self.assertTrue(self.eng.ingest(rec))
        # 外来禁删令被误投到 T-B 分区
        foreign, wrong_partition = self.case["misdelivered"][0]
        self.accepted = self.eng.ingest(foreign, partition_tenant=wrong_partition)

    def tearDown(self):
        self.h.cleanup()

    def test_foreign_record_quarantined(self):
        self.assertFalse(self.accepted)
        q = self.h.logs[self.case["tenant_b"]].read_quarantine()
        self.assertEqual(len(q), 1)
        self.assertEqual(q[0]["reason"], REASON_CROSS_TENANT)

    def test_target_partition_unaffected(self):
        rep = self.eng.evaluate(self.case["tenant_b"], self.case["event_b"])
        self.assertEqual(verdict_at(rep, self.case["probe"]), CLEAR)
        # 隔离记录不得出现在任何证明的可见帧中
        self.assertEqual(rep.visible_frame_seqs, (0,))

    def test_quarantine_reproduces_and_report_verifies(self):
        qr = verify_quarantine(self.h.store, self.case["tenant_b"])
        self.assertTrue(qr.ok, qr.errors)
        rep = self.eng.evaluate(self.case["tenant_b"], self.case["event_b"])
        self.assertTrue(verify_report(self.h.store, rep).ok)


class TestRevocation(unittest.TestCase):
    """一对一撤销：窗口内外结论翻转；完整链下的悬空撤销只作观察项。"""

    def setUp(self):
        self.h = EngineHarness()
        self.case = scenarios.build_revoke_case()
        self.h.register_event(self.case["tenant"], self.case["event"])
        eng = self.h.engine()
        for rec in self.case["records"]:
            eng.ingest(rec)
        self.eng = eng

    def tearDown(self):
        self.h.cleanup()

    def test_revoke_window_flips_verdict(self):
        c = self.case
        rep = self.eng.evaluate(c["tenant"], c["event"])
        # 链完整：悬空撤销目标确定不在链上，不影响可见签批
        self.assertEqual(verdict_at(rep, c["probe_before_revoke"]), CLEAR)
        self.assertEqual(verdict_at(rep, c["probe_after_revoke"]), RETAIN)

    def test_unresolved_revoke_recorded_as_note(self):
        c = self.case
        rep = self.eng.evaluate(c["tenant"], c["event"])
        notes = {n for s in rep.verdict_segments for n in s.notes}
        self.assertTrue(any("unresolved_revoke" in n for n in notes))
        # 无缺页：任何片段都不得带 gap
        self.assertFalse(any(s.gaps for s in rep.verdict_segments))

    def test_clean_revoke_without_dangling(self):
        # 去掉悬空撤销后：撤销窗口外 CLEAR、窗口内 RETAIN
        h2 = EngineHarness()
        try:
            c = self.case
            h2.register_event(c["tenant"], c["event"])
            eng = h2.engine()
            eng.ingest(c["records"][0])   # approval
            eng.ingest(c["records"][1])   # 成对撤销
            rep = eng.evaluate(c["tenant"], c["event"])
            self.assertEqual(verdict_at(rep, c["probe_before_revoke"]), CLEAR)
            self.assertEqual(verdict_at(rep, c["probe_after_revoke"]), RETAIN)
            self.assertTrue(verify_report(h2.store, rep).ok)
        finally:
            h2.cleanup()


class TestMissingPage(unittest.TestCase):
    """缺页：注入页丢失后出具未证缺页证明，且验证器独立确认缺口。"""

    def setUp(self):
        self.h = EngineHarness(page_size=4)
        self.case = scenarios.build_missing_page_case(page_size=4)
        self.h.register_event(self.case["tenant"], self.case["event"])
        eng = self.h.engine()
        for rec in self.case["records"]:
            eng.ingest(rec)
        self.before = eng.evaluate(self.case["tenant"], self.case["event"])
        self.h.logs[self.case["tenant"]].mark_page_missing(self.case["missing_page"])
        eng.invalidate(self.case["tenant"])
        self.after = eng.evaluate(self.case["tenant"], self.case["event"])

    def tearDown(self):
        self.h.cleanup()

    def test_gap_proof_after_page_loss(self):
        self.assertTrue(
            all(s.verdict == GAP for s in self.after.verdict_segments),
            "缺页后所有片段必须为 GAP",
        )
        self.assertIn(self.case["missing_page"], self.after.missing_page_nos)

    def test_verifier_confirms_missing_page(self):
        result = verify_report(self.h.store, self.after)
        self.assertTrue(result.ok, result.errors)
        self.assertIn(self.case["missing_page"], result.missing_pages_confirmed)
        self.assertGreaterEqual(result.checked_frames, self.case["page_size"])

    def test_tamper_is_detected(self):
        # 篡改尚存页的一个字节：内容哈希与帧链必须同时报错
        tenant = self.case["tenant"]
        path = self.h.store.block_path(tenant, 0)
        with open(path, "r", encoding="utf-8") as fh:
            envelope = json.loads(fh.readline())
        envelope["record"]["valid_to"] += 1
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(canonical_json(envelope) + "\n")
        result = verify_report(self.h.store, self.after)
        self.assertFalse(result.ok)
        self.assertTrue(any("phash" in e or "链" in e for e in result.errors))


class TestPersistenceAndDoubleRevoke(unittest.TestCase):
    """进程重启后从块存储重建：报告字节稳定、双重撤销检测仍然生效。"""

    def setUp(self):
        self.h = EngineHarness()
        self.case = scenarios.build_revoke_case()
        self.h.register_event(self.case["tenant"], self.case["event"])
        eng = self.h.engine()
        eng.ingest(self.case["records"][0])   # approval
        eng.ingest(self.case["records"][1])   # 成对撤销
        self.first_report = eng.evaluate(
            self.case["tenant"], self.case["event"])

    def tearDown(self):
        self.h.cleanup()

    def test_rebuild_after_process_restart(self):
        # 模拟全新进程：只凭磁盘上的块与清单重建日志和引擎
        rebuilt_store = ReadCountingBlockStore(self.h.root)
        rebuilt_logs = {
            t: PagedLog(rebuilt_store, t, self.h.page_size)
            for t in rebuilt_store.list_tenants()
        }
        rebuilt = RetentionEngine(
            rebuilt_logs,
            event_registry={t: list(v) for t, v in self.h.registry.items()},
            store=rebuilt_store, page_size=self.h.page_size,
        )
        report2 = rebuilt.evaluate(
            self.case["tenant"], self.case["event"])
        self.assertEqual(
            self.first_report.report_hash, report2.report_hash,
            "重启后重算的报告哈希必须与首次交付完全一致",
        )
        self.assertTrue(verify_report(rebuilt_store, report2).ok)

    def test_double_revoke_quarantined_even_after_restart(self):
        rebuilt_store = ReadCountingBlockStore(self.h.root)
        rebuilt_logs = {
            t: PagedLog(rebuilt_store, t, self.h.page_size)
            for t in rebuilt_store.list_tenants()
        }
        rebuilt = RetentionEngine(
            rebuilt_logs,
            event_registry={t: list(v) for t, v in self.h.registry.items()},
            store=rebuilt_store, page_size=self.h.page_size,
        )
        # 对同一目标的第二次一对一撤销必须被拒绝（状态从链上重建）
        dup = scenarios.make_record(
            REVOKE, self.case["tenant"], 77, self.case["event"],
            valid_from=scenarios.T0, valid_to=scenarios.T0 + scenarios.DAY,
            received_at=scenarios.T0 + 3 * scenarios.HOUR,
            resolve=self.case["records"][0].id,
            record_id=f"{self.case['tenant']}#REVOKE#00000077",
        )
        self.assertFalse(rebuilt.ingest(dup))
        q = rebuilt_logs[self.case["tenant"]].read_quarantine()
        self.assertTrue(any(e["reason"] == REASON_DOUBLE_REVOKE for e in q))


if __name__ == "__main__":
    unittest.main(verbosity=2)
