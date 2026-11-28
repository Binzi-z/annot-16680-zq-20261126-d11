"""独立验证器。

验证器只依赖块存储、``model`` 中的序列化/哈希原语和 ``Report`` 纯数据容器，
**不调用 engine 的任何函数**：证据链核验、水位视图重建、片段切分、三态判定、
报告哈希与指纹重算全部在本模块内独立实现一遍，再与待验报告逐字段比对。
任何与引擎共享的逻辑错误都会让比对失败，而不是被静默继承。

核验项
======
1. 记录内容哈希 ``phash`` 重算一致（帧体未被篡改）；
2. 帧哈希链重算一致：``frame_hash == H(prev_hash || canonical(frame))``，
   清单登记的哈希与块文件中的帧一一对应，序号连续、页边界正确；
3. 缺页登记账实一致：清单中的 missing_pages 对应块文件确实不存在，
   且缺失帧的链哈希仍可在清单中指认；
4. 隔离账本每条拒绝原因可独立复现；
5. 按报告水位重建可见视图，独立重切最少片段、独立重判三态，
   与报告的片段边界、结论完全一致；
6. 报告指纹与 report_hash 用验证器本地的规范配方重算一致；
7. 安全侧断言：存在缺页时结论只能是 GAP；无证据缺口时不允许 GAP。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field

from .model import (
    APPROVAL,
    CLEAR,
    GAP,
    HOLD,
    RETAIN,
    REVOKE,
    WILDCARD_EVENT,
    Record,
    canonical_json,
    record_payload_hash,
    sha256_hex,
    validate_intake,
)
from .engine import Report
from .pagedlog import GENESIS_HASH


def _recompute_report_hash(report: Report) -> str:
    """验证器本地的报告哈希配方（与 engine.report_canonical_hash 平行实现，
    互不调用）：只覆盖判定内容，不含交付元数据。"""
    body = {
        "tenant": report.tenant,
        "event_id": report.event_id,
        "watermark": report.watermark,
        "chain_head": report.chain_head,
        "missing_page_nos": list(report.missing_page_nos),
        "visible_frame_hashes": list(report.visible_frame_hashes),
        "quarantine_count": report.quarantine_count,
        "verdict_segments": [
            {
                "start": s.start,
                "end": s.end,
                "verdict": s.verdict,
                "reason": s.reason,
                "active_holds": list(s.active_holds),
                "active_approvals": list(s.active_approvals),
                "active_revokes": list(s.active_revokes),
                "gaps": list(s.gaps),
                "notes": list(s.notes),
            }
            for s in report.verdict_segments
        ],
    }
    return sha256_hex(canonical_json(body))


@dataclass(slots=True)
class VerificationResult:
    ok: bool = True
    errors: list[str] = field(default_factory=list)
    checked_frames: int = 0
    checked_pages: int = 0
    missing_pages_confirmed: list[int] = field(default_factory=list)

    def fail(self, msg: str) -> None:
        self.ok = False
        self.errors.append(msg)


# --------------------------------------------------------------------------- #
# 第一层：独立重建分区并核验哈希链
# --------------------------------------------------------------------------- #
def _load_manifest(store, tenant: str) -> dict:
    path = store.manifest_path(tenant)
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def rebuild_partition(store, tenant: str) -> tuple[list[Record | None], list[int], VerificationResult]:
    """独立重建分区。

    返回 (records_by_seq, missing_page_nos, result)；缺页帧在列表中为 None，
    但其链哈希已与清单核对过。
    """
    result = VerificationResult()
    manifest = _load_manifest(store, tenant)
    missing_pages = sorted(int(x) for x in manifest.get("missing_pages", []))
    records: list[Record | None] = []
    prev_hash = GENESIS_HASH
    expected_seq = 0

    for page in manifest["pages"]:
        page_no = int(page["page_no"])
        result.checked_pages += 1
        hashes = page["frame_hashes"]
        block_path = store.block_path(tenant, page_no)
        block_exists = os.path.exists(block_path)

        if page_no in missing_pages:
            if block_exists:
                result.fail(f"页 {page_no} 已登记缺页但块文件仍存在")
            # 缺页：无法检查帧体，但链上的每个哈希必须能与前哈希衔接的
            # 登记一致——这里核对清单内部的序号边界与哈希数量
            if page["end_seq"] - page["start_seq"] + 1 != len(hashes):
                result.fail(f"缺页 {page_no} 的帧哈希数量与页边界不一致")
            for offset, fh in enumerate(hashes):
                if expected_seq != page["start_seq"] + offset:
                    result.fail(f"缺页 {page_no} 内帧序号不连续")
                records.append(None)
                prev_hash = fh
                expected_seq += 1
            result.missing_pages_confirmed.append(page_no)
            continue

        if not block_exists:
            result.fail(f"页 {page_no} 块文件丢失且未登记为缺页")
            for _ in hashes:
                records.append(None)
                expected_seq += 1
            continue

        with open(block_path, "r", encoding="utf-8") as fh:
            lines = [ln.rstrip("\n") for ln in fh if ln.strip()]
        if len(lines) != len(hashes):
            result.fail(
                f"页 {page_no} 块内帧数 {len(lines)} 与清单哈希数 {len(hashes)} 不一致"
            )

        for offset, line in enumerate(lines):
            envelope = json.loads(line)
            seq = int(envelope["seq"])
            if seq != expected_seq:
                result.fail(f"帧序号断裂：期望 {expected_seq}，实际 {seq}")
            if int(envelope["page_no"]) != page_no:
                result.fail(f"帧 {seq} 的页号与所在块文件不符")
            body = envelope["record"]
            # 1) 记录内容哈希
            recomputed_phash = record_payload_hash(
                body["id"], body["kind"], body["tenant"], body["event_id"],
                int(body["valid_from"]), int(body["valid_to"]),
                int(body["received_at"]), body.get("resolve"),
            )
            if recomputed_phash != body["phash"]:
                result.fail(f"帧 {seq} 记录内容哈希 phash 不一致")
            # 2) 帧哈希链
            recomputed_fhash = sha256_hex(prev_hash + canonical_json(body))
            if recomputed_fhash != envelope["frame_hash"]:
                result.fail(f"帧 {seq} 帧哈希链断裂（重算与块内不符）")
            if offset < len(hashes) and envelope["frame_hash"] != hashes[offset]:
                result.fail(f"帧 {seq} 帧哈希与清单登记不符")
            prev_hash = envelope["frame_hash"]
            expected_seq += 1
            result.checked_frames += 1
            records.append(Record.from_frame(body))

    if prev_hash != manifest["last_frame_hash"]:
        result.fail("分区链头与清单 last_frame_hash 不一致")
    if expected_seq != int(manifest["frame_count"]):
        result.fail("帧总数与清单 frame_count 不一致")
    return records, missing_pages, result


# --------------------------------------------------------------------------- #
# 第二层：独立判定逻辑（与 engine 平行的另一份实现）
# --------------------------------------------------------------------------- #
def independent_segments(
    event_id: str,
    visible: list[Record],
    has_gap: bool,
    gap_notes: list[str],
) -> list[dict]:
    """独立重切最少片段并重判三态，返回可与报告比对的字典列表。

    与引擎平行的语义（两份独立实现必须收敛到同一结论）：
    撤销目标在当前水位不可见时，仅当存在缺页（目标可能藏在缺失帧中）
    才打开 GAP；链完整时该撤销无法作用于任何可见记录，不阻断判定。
    """
    related = [r for r in visible if r.event_id == event_id or r.event_id == WILDCARD_EVENT]
    by_id = {r.id: r for r in visible}

    dangling = sorted(
        r.id for r in related if r.kind == REVOKE and r.resolve not in by_id
    )
    gap_open = has_gap or (has_gap and bool(dangling))

    revoke_of: dict[str, Record] = {}
    for r in related:
        if r.kind == REVOKE and r.resolve in by_id:
            revoke_of[r.resolve] = r

    def alive(rec: Record, t: int) -> bool:
        if not (rec.valid_from <= t < rec.valid_to):
            return False
        rev = revoke_of.get(rec.id)
        if rev is not None and rev.valid_from <= t < rev.valid_to:
            return False
        return True

    endpoints: set[int] = set()
    for r in related:
        if r.valid_to > r.valid_from:
            endpoints.add(r.valid_from)
            endpoints.add(r.valid_to)

    if not endpoints:
        # 全轴无界片段：start == end
        return [{"start": 0, "end": 0,
                 "verdict": GAP if gap_open else RETAIN}]

    out = []
    for start, end in zip(sorted(endpoints), sorted(endpoints)[1:]):
        out.append({
            "start": start,
            "end": end,
            "verdict": _verdict_at(start, related, alive, gap_open),
        })
    return out


def _verdict_at(t, related, alive, gap_open) -> str:
    if gap_open:
        return GAP
    holds = [r for r in related if r.kind == HOLD and alive(r, t)]
    approvals = [r for r in related if r.kind == APPROVAL and alive(r, t)]
    if holds:
        return RETAIN
    if approvals:
        return CLEAR
    return RETAIN


# --------------------------------------------------------------------------- #
# 第三层：报告核验
# --------------------------------------------------------------------------- #
def verify_report(store, report: Report) -> VerificationResult:
    """核验单份报告。store 为任意 BlockStore（建议 ReadCountingBlockStore）。"""
    result = VerificationResult()
    tenant = report.tenant
    records, missing_pages, chain_result = rebuild_partition(store, tenant)
    if not chain_result.ok:
        result.errors.extend(chain_result.errors)
        result.ok = False
    result.checked_frames = chain_result.checked_frames
    result.checked_pages = chain_result.checked_pages
    result.missing_pages_confirmed = chain_result.missing_pages_confirmed

    # 水位视图重建（独立过滤 received_at）
    visible = [
        r for r in records
        if r is not None and r.received_at <= report.watermark
    ]

    # 可见帧哈希应与报告清单完全一致（顺序比较）
    rebuilt_visible_hashes: list[str] = []
    prev_hash = GENESIS_HASH
    manifest = _load_manifest(store, tenant)
    flat_hashes = [h for p in manifest["pages"] for h in p["frame_hashes"]]
    for seq, rec in enumerate(records):
        if rec is None:
            prev_hash = flat_hashes[seq]
            continue
        fhash = sha256_hex(prev_hash + canonical_json(rec.to_frame()))
        prev_hash = fhash
        if rec.received_at <= report.watermark:
            rebuilt_visible_hashes.append(fhash)
    if rebuilt_visible_hashes != list(report.visible_frame_hashes):
        result.fail("报告的 visible_frame_hashes 与按水位独立重建结果不一致")

    # 缺页注记（仅已确认缺页才构成证据缺口）
    gap_notes = [f"missing_page:{p}" for p in missing_pages]
    expected_segments = independent_segments(
        report.event_id, visible, bool(missing_pages), gap_notes
    )
    actual_segments = [
        {"start": s.start, "end": s.end, "verdict": s.verdict}
        for s in report.verdict_segments
    ]
    if expected_segments != actual_segments:
        result.fail(
            "片段边界或结论与独立重判不一致："
            f"expected={expected_segments} actual={actual_segments}"
        )

    # 安全侧断言
    verdicts = {s.verdict for s in report.verdict_segments}
    if missing_pages and GAP not in verdicts:
        result.fail("存在已确认缺页，但报告未给出 GAP 缺页结论")
    if not missing_pages and GAP in verdicts:
        result.fail("无任何证据缺口却出现 GAP 结论")

    # 报告哈希与指纹重算（均为验证器本地配方）
    if _recompute_report_hash(report) != report.report_hash:
        result.fail("report_hash 重算不一致（报告内容被改动）")
    fp_input = {
        "tenant": report.tenant,
        "event_id": report.event_id,
        "watermark": report.watermark,
        "visible_hashes": list(report.visible_frame_hashes),
        "missing_pages": list(report.missing_page_nos),
        "quarantine_count": report.quarantine_count,
    }
    if sha256_hex(canonical_json(fp_input)) != report.fingerprint:
        result.fail("报告指纹 fingerprint 重算不一致")
    if tuple(sorted(report.missing_page_nos)) != tuple(sorted(missing_pages)):
        result.fail("报告登记的缺页号与分区实际缺页不一致")
    return result


# --------------------------------------------------------------------------- #
# 隔离账本核验
# --------------------------------------------------------------------------- #
def verify_quarantine(store, tenant: str) -> VerificationResult:
    """逐条复现隔离原因（独立调用无状态的入口规则）。"""
    result = VerificationResult()
    entries = store.read_quarantine(tenant)
    revoked: set[str] = set()
    for entry in entries:
        rec = Record.from_frame(entry["record"])
        reason = entry["reason"]
        ok, reproduced = validate_intake(
            rec,
            partition_tenant=tenant,
            revoked_targets=frozenset(revoked),
        )
        if ok:
            result.fail(f"隔离记录 {rec.id} 按入口规则其实应当通过")
        elif reproduced != reason:
            result.fail(f"隔离记录 {rec.id} 原因 {reason} 无法复现（得 {reproduced}）")
        if rec.kind == REVOKE and rec.resolve:
            revoked.add(rec.resolve)
    return result
