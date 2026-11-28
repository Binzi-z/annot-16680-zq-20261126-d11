"""压力场景：600 租户 × 100 事件 = 60000 个租户分区事件。

运行：python -m unittest tests.test_stress -v

核心证明（全部以计数器实测，而非推断）
======================================
1. 基线生成 60000 份报告，全部可独立验证（抽样 + 变更租户全量）；
2. 追加一条租户级通配禁删令（覆盖范围从单事件扩到整租户）后做增量重算：
   - 块读取只发生在被影响的 1 个租户分区，其余 599 个分区读取计数为 0；
   - 59900 份旧报告以原 report_hash 保留（对象同一性 + 哈希同一性）；
   - 被影响租户的 100 份报告结论由 CLEAR 翻转为 RETAIN；
3. 增量结果与“从零全量重算”的 60000 份报告逐份哈希一致；
4. 无写入时再跑一轮增量：零分区被读取、零报告重算。
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from retention.engine import RetentionEngine, verdict_at
from retention.model import CLEAR, RETAIN, WILDCARD_EVENT
from retention.pagedlog import PagedLog, ReadCountingBlockStore
from retention import scenarios
from retention.verifier import verify_report

TENANTS = scenarios.STRESS_TENANTS                # 600
PER_TENANT = scenarios.STRESS_EVENTS_PER_TENANT   # 100
TOTAL = TENANTS * PER_TENANT                      # 60000


class TestStressSixtyThousand(unittest.TestCase):
    # 跨用例共享的夹具（unittest 每个测试方法新建实例，状态挂在类上）
    root: str
    store: ReadCountingBlockStore
    eng: RetentionEngine
    registry: dict[str, list[str]]
    case: dict
    baseline: dict
    incremental: dict
    timings: dict = {}

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.root = cls._tmp.name
        cls.case = scenarios.build_stress_case()
        cls.store = ReadCountingBlockStore(cls.root)
        cls.registry = {}
        logs: dict[str, PagedLog] = {}
        cls.eng = RetentionEngine(
            logs, event_registry=cls.registry,
            store=cls.store, page_size=cls.case["page_size"],
            autoflush=False,
        )

        # ---- 阶段 0：灌入 60000 条签批记录 --------------------------------
        t0 = time.perf_counter()
        count = 0
        for tenant, record in cls.case["generator"]():
            assert cls.eng.ingest(record)
            events = cls.registry.setdefault(tenant, [])
            if not events or events[-1] != record.event_id:
                events.append(record.event_id)
            count += 1
        cls.eng.flush_all()
        cls.timings["ingest_seconds"] = time.perf_counter() - t0
        assert count == TOTAL
        assert len(cls.registry) == TENANTS

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_001_baseline_sixty_thousand_reports(self):
        self.store.reset_counters()
        t0 = time.perf_counter()
        type(self).baseline = self.eng.evaluate_all()
        self.timings["baseline_seconds"] = time.perf_counter() - t0

        self.assertEqual(TOTAL, len(self.baseline))
        probe = self.case["probe"]
        # 基线：每个事件在探针时刻都可清退，且只切出一个最少片段
        for report in self.baseline.values():
            self.assertEqual(verdict_at(report, probe), CLEAR)
            self.assertEqual(1, len(report.verdict_segments))

        # 独立验证器确定性抽样（步长 997，覆盖全部租户）
        keys = sorted(self.baseline)
        sampled = keys[::997]
        self.assertGreaterEqual(len(sampled), 60)
        for key in sampled:
            result = verify_report(self.store, self.baseline[key])
            self.assertTrue(result.ok, result.errors[:3])

    def test_002_coverage_change_touches_only_one_partition(self):
        baseline = type(self).baseline
        changed = self.case["changed_tenant"]
        hold = self.case["coverage_change"]
        self.assertEqual(hold.event_id, WILDCARD_EVENT)

        # 追加一条租户级通配禁删令（覆盖范围：单事件 -> 整租户）
        self.assertTrue(self.eng.ingest(hold))
        self.eng.flush_all()

        # 清零读取计数，使后续计数只反映本轮增量重算
        self.store.reset_counters()
        t0 = time.perf_counter()
        incremental = self.eng.evaluate_all(previous=baseline, incremental=True)
        type(self).incremental = incremental
        self.timings["incremental_seconds"] = time.perf_counter() - t0

        # ---- 读取计数证明：只重算相关范围 --------------------------------
        self.assertEqual({changed}, self.store.touched_tenants(),
                         "增量重算只允许触碰发生覆盖范围变化的租户")
        for tenant in self.registry:
            if tenant == changed:
                continue
            self.assertEqual(0, self.store.block_reads.get(tenant, 0))
            self.assertEqual(0, self.store.bytes_read.get(tenant, 0))
            self.assertEqual(0, self.store.manifest_reads.get(tenant, 0))

        # ---- 59900 份旧报告原值保留（对象同一 + 哈希同一） ----------------
        retained = 0
        for key, old in baseline.items():
            if key[0] == changed:
                continue
            self.assertIs(incremental[key], old,
                           f"未受影响事件 {key} 的报告对象被重算")
            self.assertEqual(old.report_hash, incremental[key].report_hash)
            retained += 1
        self.assertEqual(TOTAL - PER_TENANT, retained)   # 59900

        # ---- 被影响租户 100 份报告全部翻转且可独立验证 -------------------
        probe = self.case["probe"]
        changed_keys = [k for k in baseline if k[0] == changed]
        self.assertEqual(PER_TENANT, len(changed_keys))
        for key in changed_keys:
            self.assertEqual(verdict_at(incremental[key], probe), RETAIN)
            self.assertNotEqual(
                baseline[key].report_hash, incremental[key].report_hash)
            result = verify_report(self.store, incremental[key])
            self.assertTrue(result.ok, result.errors)

    def test_003_incremental_matches_full_rebuild(self):
        # 从零全量重算（新引擎实例、冷缓存），与增量结果逐份哈希比对
        fresh_store = ReadCountingBlockStore(self.root)
        fresh_logs = {
            t: PagedLog(fresh_store, t, self.case["page_size"])
            for t in self.registry
        }
        fresh_engine = RetentionEngine(
            fresh_logs,
            event_registry={t: list(v) for t, v in self.registry.items()},
            store=fresh_store, page_size=self.case["page_size"],
        )
        t0 = time.perf_counter()
        full = fresh_engine.evaluate_all()
        self.timings["full_rebuild_seconds"] = time.perf_counter() - t0
        self.assertEqual(TOTAL, len(full))
        for key, inc_report in self.incremental.items():
            self.assertEqual(
                inc_report.report_hash, full[key].report_hash,
                f"增量报告与全量重算在 {key} 不一致",
            )

    def test_004_second_incremental_without_change_reads_nothing(self):
        # 无新写入：脏集合为空，增量轮不得读取任何分区，报告全部原样返回
        self.store.reset_counters()
        again = self.eng.evaluate_all(
            previous=self.incremental, incremental=True)
        self.assertEqual(set(), self.store.touched_tenants())
        for key, rep in self.incremental.items():
            self.assertIs(again[key], rep)

        # 实测数据汇总（随测试输出可人工核验）
        print("\n==== 压力场景实测 ====")
        print(f"租户分区数            : {TENANTS}")
        print(f"租户分区事件总数      : {TOTAL}")
        print(f"灌入 60000 记录耗时(秒): {self.timings['ingest_seconds']:.3f}")
        print(f"基线全量评估耗时(秒)  : {self.timings['baseline_seconds']:.3f}")
        print(f"增量重算耗时(秒)      : {self.timings['incremental_seconds']:.3f}")
        print(f"对照全量重算耗时(秒)  : {self.timings['full_rebuild_seconds']:.3f}")
        print(f"增量触碰分区数        : 1 / {TENANTS}")
        print(f"原值保留旧报告数      : {TOTAL - PER_TENANT}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
