"""端到端演示：三个验收反例、撤销/缺页证明、小规模增量重算读取计数。

运行：python demo.py
"""

from __future__ import annotations

import tempfile

from retention.engine import RetentionEngine, verdict_at
from retention.model import CLEAR, GAP, RETAIN, WILDCARD_EVENT
from retention.pagedlog import PagedLog, ReadCountingBlockStore
from retention import scenarios
from retention.verifier import verify_quarantine, verify_report


def line(title: str) -> None:
    print("\n" + "=" * 68)
    print(title)
    print("=" * 68)


def main() -> None:
    tmp = tempfile.TemporaryDirectory()
    store = ReadCountingBlockStore(tmp.name)
    logs: dict[str, PagedLog] = {}
    registry: dict[str, list[str]] = {}

    def engine() -> RetentionEngine:
        return RetentionEngine(logs, event_registry=registry,
                               store=store, page_size=4)

    def ensure(tenant: str, event: str) -> None:
        logs.setdefault(tenant, PagedLog(store, tenant, 4))
        registry.setdefault(tenant, [])
        if event not in registry[tenant]:
            registry[tenant].append(event)

    # ---- 反例 1：有效期前后相等 ------------------------------------------- #
    line("反例 1：有效期前后相等（零宽半开区间 [t, t) 不覆盖任何点）")
    c1 = scenarios.build_zero_width_case()
    ensure(c1["tenant"], c1["event"])
    eng = engine()
    for rec in c1["records"]:
        eng.ingest(rec)
    rep = eng.evaluate(c1["tenant"], c1["event"])
    for t in c1["probes"]:
        print(f"  探针 t={t} -> {verdict_at(rep, t)}（片段数={len(rep.verdict_segments)}）")
    print(f"  独立验证器：{'通过' if verify_report(store, rep).ok else '失败'}")

    # ---- 反例 2：晚到令与原水位重现 --------------------------------------- #
    line("反例 2：晚到令——以原接收水位重现，晚到令不可见")
    c2 = scenarios.build_late_arrival_case()
    ensure(c2["tenant"], c2["event"])
    eng = engine()
    for rec in c2["records"]:
        eng.ingest(rec)
    for name, w in c2["watermarks"].items():
        r = eng.evaluate(c2["tenant"], c2["event"], w)
        print(f"  水位 {name:>13}: {verdict_at(r, c2['probe'])}"
              f"（可见帧 {len(r.visible_frame_hashes)} 条）")
    historical = eng.replay_at_watermark(
        c2["tenant"], c2["event"], c2["watermarks"]["W0_delivered"])
    print(f"  历史水位重现报告哈希稳定：{historical.report_hash[:16]}...")

    # ---- 反例 3：跨租户冲突 ----------------------------------------------- #
    line("反例 3：跨租户冲突——外来禁删令入隔离账本，目标分区判定不被污染")
    c3 = scenarios.build_cross_tenant_case()
    ensure(c3["tenant_b"], c3["event_b"])
    eng = engine()
    for rec in c3["records_b"]:
        eng.ingest(rec)
    foreign, wrong_partition = c3["misdelivered"][0]
    accepted = eng.ingest(foreign, partition_tenant=wrong_partition)
    rep_b = eng.evaluate(c3["tenant_b"], c3["event_b"])
    q = logs[c3["tenant_b"]].read_quarantine()
    print(f"  外来令被入口接受？ {accepted}（应为 False）")
    print(f"  隔离账本：{len(q)} 条，原因={q[0]['reason']}")
    print(f"  T-B 事件结论：{verdict_at(rep_b, c3['probe'])}（应为 CLEAR）")
    qr = verify_quarantine(store, c3["tenant_b"])
    print(f"  隔离原因独立复现：{'通过' if qr.ok else '失败'}")

    # ---- 一对一撤销 -------------------------------------------------------- #
    line("一对一撤销：撤销窗口外 CLEAR，窗口内 RETAIN")
    cr = scenarios.build_revoke_case()
    ensure(cr["tenant"], cr["event"])
    h2 = ReadCountingBlockStore(tempfile.mkdtemp())
    logs2 = {cr["tenant"]: PagedLog(h2, cr["tenant"], 4)}
    eng2 = RetentionEngine(logs2, event_registry={cr["tenant"]: [cr["event"]]},
                           store=h2, page_size=4)
    eng2.ingest(cr["records"][0])   # 签批
    eng2.ingest(cr["records"][1])   # 成对撤销
    rr = eng2.evaluate(cr["tenant"], cr["event"])
    print(f"  撤销窗口外：{verdict_at(rr, cr['probe_before_revoke'])}")
    print(f"  撤销窗口内：{verdict_at(rr, cr['probe_after_revoke'])}")

    # ---- 缺页证明 ---------------------------------------------------------- #
    line("缺页：注入页丢失后出具未证缺页证明（GAP），验证器独立确认缺口")
    cg = scenarios.build_missing_page_case(page_size=4)
    ensure(cg["tenant"], cg["event"])
    eng = engine()
    for rec in cg["records"]:
        eng.ingest(rec)
    logs[cg["tenant"]].mark_page_missing(cg["missing_page"])
    eng.invalidate(cg["tenant"])
    gap_report = eng.evaluate(cg["tenant"], cg["event"])
    result = verify_report(store, gap_report)
    print(f"  缺页号：{gap_report.missing_page_nos}")
    print(f"  全部片段结论：{ {s.verdict for s in gap_report.verdict_segments} }")
    print(f"  验证器确认缺页：{result.missing_pages_confirmed}，"
          f"尚存帧核验数：{result.checked_frames}")

    # ---- 小规模增量重算读取计数演示 --------------------------------------- #
    line("增量重算读取计数演示（20 租户 × 10 事件 = 200 分区事件）")
    small = scenarios.build_stress_case(tenant_count=20, events_per_tenant=10,
                                        page_size=20)
    s_store = ReadCountingBlockStore(tempfile.mkdtemp())
    s_logs: dict[str, PagedLog] = {}
    s_reg: dict[str, list[str]] = {}
    s_eng = RetentionEngine(s_logs, event_registry=s_reg, store=s_store,
                            page_size=20, autoflush=False)
    for tenant, rec in small["generator"]():
        s_eng.ingest(rec)
        s_reg.setdefault(tenant, []).append(rec.event_id)
    s_eng.flush_all()
    before = s_eng.evaluate_all()
    s_eng.ingest(small["coverage_change"])
    s_eng.flush_all()
    s_store.reset_counters()
    after = s_eng.evaluate_all(previous=before, incremental=True)
    changed = small["changed_tenant"]
    untouched = [t for t in s_reg if t != changed]
    print(f"  实际触碰分区：{sorted(s_store.touched_tenants())}")
    print(f"  零读取分区数：{sum(1 for t in untouched if s_store.block_reads.get(t, 0) == 0)}"
          f" / {len(untouched)}")
    kept = sum(1 for k, old in before.items()
               if k[0] != changed and after[k].report_hash == old.report_hash)
    print(f"  原值保留旧报告：{kept} / 200，变更租户 10 份报告翻转为 RETAIN")
    print(f"  变更租户探针结论：{verdict_at(after[(changed, 'E0000')], small['probe'])}")

    tmp.cleanup()
    print("\n演示完成。")


if __name__ == "__main__":
    main()
