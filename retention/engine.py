"""决策引擎：水位视图、最少决策片段、三态判定与可验证证明束。

输入侧（写入）
==============
``RetentionEngine.ingest`` 做入口校验（跨租户、双重撤销等），通过校验的记录
追加进分区的哈希链分页日志并推进接收水位；被拒记录写入隔离账本。

评估侧（判定）
==============
1. **水位视图**：只取 ``received_at <= W`` 的帧。历史报告在其交付水位
   ``W0`` 重现时，晚于 W0 到达的令不可见——“以原接收水位重现”。
2. **撤销解析**：每条 REVOKE 与全局唯一记录号对应的目标配对；目标缺失
   （缺页/尚未到达/不存在）即悬空撤销，按安全侧判 GAP。
3. **最少决策片段**：对单个事件，收集其可见且相关的全部令的有效期端点
   （``valid_from`` / ``valid_to``），排序去重后把时间轴切成相邻半开区间，
   片段数为端点数 - 1（且只输出覆盖轴上实际存在的最小划分）。片段内无任何
   令的有效状态发生切换，故一个片段只需一次判定。
4. **三态判定**：禁删令优先；无禁删令时以未撤销的有效签批判 CLEAR，否则
   RETAIN；证据不完整判 GAP。

增量重算
========
报告按 (租户, 事件) 索引并缓存其输入指纹（可见帧哈希集合）。追加新帧后，
只有指纹变化的 (租户, 事件) 才重算；其他事件连分区块都不会被读取
（由 ``ReadCountingBlockStore`` 实测）。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import (
    APPROVAL,
    CLEAR,
    GAP,
    HOLD,
    RETAIN,
    REVOKE,
    Record,
    canonical_json,
    sha256_hex,
    validate_intake,
)
from .pagedlog import (
    GENESIS_HASH,
    MissingFrame,
    PagedLog,
    StoredFrame,
)


# --------------------------------------------------------------------------- #
# 证明束数据结构
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class Segment:
    """最少决策片段：半开区间 [start, end) 内结论恒定。

    ``start == end`` 是特殊的全轴无界片段（轴上不存在任何令窗口时）。
    ``notes`` 记录不影响结论的观察项（如完整链下暂不可解析的撤销）；
    ``gaps`` 只记录导致 GAP 的证据缺口（缺页）。
    """

    start: int
    end: int
    verdict: str
    reason: str
    active_holds: tuple[str, ...] = field(default_factory=tuple)
    active_approvals: tuple[str, ...] = field(default_factory=tuple)
    active_revokes: tuple[str, ...] = field(default_factory=tuple)
    gaps: tuple[str, ...] = field(default_factory=tuple)
    notes: tuple[str, ...] = field(default_factory=tuple)


def verdict_at(report: "Report", t: int) -> str:
    """查询时刻 t 的结论。

    最少片段只切在令有效期端点之间；所有片段之外的区域无任何令，取缺省
    结论：证据链有缺口时为 GAP，否则为 RETAIN。
    """
    for seg in report.verdict_segments:
        if seg.start == seg.end or seg.start <= t < seg.end:
            return seg.verdict
    if any(s.gaps for s in report.verdict_segments):
        return GAP
    return RETAIN


@dataclass(frozen=True, slots=True)
class Report:
    """一份可独立核验的判定报告（一个事件在一个接收水位下）。"""

    tenant: str
    event_id: str
    watermark: int
    verdict_segments: tuple[Segment, ...]
    visible_frame_seqs: tuple[int, ...]
    visible_frame_hashes: tuple[str, ...]
    chain_head: str                       # 重现时需要对齐的链头
    missing_page_nos: tuple[int, ...]
    fingerprint: str                      # 输入指纹：决定是否需要重算
    report_hash: str                      # 报告内容哈希，供逐字节比对
    quarantine_count: int
    delivered_at: int | None = None       # 历史报告的交付水位（重现用）

    def to_dict(self) -> dict:
        return {
            "tenant": self.tenant,
            "event_id": self.event_id,
            "watermark": self.watermark,
            "delivered_at": self.delivered_at,
            "chain_head": self.chain_head,
            "missing_page_nos": list(self.missing_page_nos),
            "visible_frame_seqs": list(self.visible_frame_seqs),
            "visible_frame_hashes": list(self.visible_frame_hashes),
            "quarantine_count": self.quarantine_count,
            "fingerprint": self.fingerprint,
            "report_hash": self.report_hash,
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
                for s in self.verdict_segments
            ],
        }

    @classmethod
    def from_dict(cls, obj: dict) -> "Report":
        segs = tuple(
            Segment(
                start=int(s["start"]),
                end=int(s["end"]),
                verdict=s["verdict"],
                reason=s["reason"],
                active_holds=tuple(s.get("active_holds", [])),
                active_approvals=tuple(s.get("active_approvals", [])),
                active_revokes=tuple(s.get("active_revokes", [])),
                gaps=tuple(s.get("gaps", [])),
                notes=tuple(s.get("notes", [])),
            )
            for s in obj["verdict_segments"]
        )
        return cls(
            tenant=obj["tenant"],
            event_id=obj["event_id"],
            watermark=int(obj["watermark"]),
            verdict_segments=segs,
            visible_frame_seqs=tuple(obj["visible_frame_seqs"]),
            visible_frame_hashes=tuple(obj["visible_frame_hashes"]),
            chain_head=obj["chain_head"],
            missing_page_nos=tuple(obj.get("missing_page_nos", [])),
            fingerprint=obj["fingerprint"],
            report_hash=obj["report_hash"],
            quarantine_count=int(obj.get("quarantine_count", 0)),
            delivered_at=obj.get("delivered_at"),
        )


def report_canonical_hash(report: Report) -> str:
    """报告哈希只覆盖判定内容，不含交付元数据，便于跨水位比较。"""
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


# --------------------------------------------------------------------------- #
# 内部：水位视图
# --------------------------------------------------------------------------- #
@dataclass
class _View:
    """一个分区在指定接收水位下的可见证据视图。"""

    tenant: str
    watermark: int
    records: list[Record]                       # 可见记录（保持帧序）
    visible_frames: list[StoredFrame]
    missing: list[MissingFrame]
    chain_head: str
    missing_pages: tuple[int, ...]
    quarantine_count: int


# --------------------------------------------------------------------------- #
# 引擎
# --------------------------------------------------------------------------- #
class RetentionEngine:
    def __init__(self, logs: dict[str, PagedLog], event_registry: dict[str, list[str]] | None = None,
                 store=None, page_size: int = 50, autoflush: bool = True):
        """
        参数
        ----
        logs:
            租户 -> 分区分页日志。
        event_registry:
            租户 -> 该租户需要出报告的事件号清单。为 None 时从日志中
            实际出现过的事件号推导（不含纯通配令的租户）。
        store / page_size / autoflush:
            可选的块存储、页大小与清单落盘策略，供首次写入的分区惰性打开。
        """
        self.logs = logs
        self.logs_store = store
        self.page_size = page_size
        self.autoflush = autoflush
        self.event_registry = event_registry or {}
        # 已撤销目标集合（入口侧，用于双重撤销检测），按分区维护；
        # 从已有链上重建，保证进程重启后检测仍然有效
        self._revoked_targets: dict[str, set[str]] = {t: set() for t in logs}
        for tenant, log in logs.items():
            for frame in log.read_all():
                if isinstance(frame, StoredFrame) and frame.record.is_revoke:
                    if frame.record.resolve:
                        self._revoked_targets[tenant].add(frame.record.resolve)
        # 报告缓存：(tenant, event) -> Report
        self._cache: dict[tuple[str, str], Report] = {}
        # 视图缓存：(tenant, watermark) -> _View，保证同一轮增量中
        # 一个分区的块文件只实际读取一次
        self._view_cache: dict[tuple[str, int], _View] = {}
        # 自上一轮全量评估以来发生过写入的租户（增量重算的唯一候选范围）
        self._dirty_tenants: set[str] = set()

    # ------------------------------------------------------------------ #
    # 写入侧
    # ------------------------------------------------------------------ #
    def ingest(self, record: Record, partition_tenant: str | None = None) -> bool:
        """入口校验并追加记录。返回 True 表示入链，False 表示隔离。"""
        tenant = partition_tenant or record.tenant
        log = self.logs.get(tenant)
        if log is None:
            # 首次写入的分区惰性打开
            log = PagedLog(self.logs_store, tenant, self.page_size,
                           autoflush=self.autoflush)
            self.logs[tenant] = log
        ok, reason = validate_intake(
            record,
            partition_tenant=tenant,
            revoked_targets=frozenset(self._revoked_targets.setdefault(tenant, set())),
        )
        # 新分区可能在 __init__ 之后才出现
        self._revoked_targets.setdefault(tenant, set())
        if not ok:
            log.quarantine(record, reason)
            return False
        log.append(record)
        if record.is_revoke:
            self._revoked_targets[tenant].add(record.resolve)
        self._dirty_tenants.add(tenant)
        # 输入变化，清空该租户全部事件的缓存（报告与视图）
        for (t, _e), rep in list(self._cache.items()):
            if t == tenant:
                del self._cache[(t, _e)]
        for (t, _w) in list(self._view_cache):
            if t == tenant:
                del self._view_cache[(t, _w)]
        return True

    # ------------------------------------------------------------------ #
    # 读取侧：水位视图
    # ------------------------------------------------------------------ #
    def invalidate(self, tenant: str) -> None:
        """分区底层证据发生非追加变化（如注入缺页）后，清空其全部缓存。"""
        for (t, _e) in list(self._cache):
            if t == tenant:
                del self._cache[(t, _e)]
        for (t, _w) in list(self._view_cache):
            if t == tenant:
                del self._view_cache[(t, _w)]

    def flush_all(self) -> None:
        """批量导入（autoflush=False）结束后统一落盘全部分区清单。"""
        for log in self.logs.values():
            log.flush()

    def _view_at(self, tenant: str, watermark: int) -> _View:
        key = (tenant, watermark)
        cached = self._view_cache.get(key)
        if cached is not None:
            return cached
        log = self.logs[tenant]
        frames = log.read_all()
        records: list[Record] = []
        visible: list[StoredFrame] = []
        missing: list[MissingFrame] = []
        chain_head = GENESIS_HASH
        for frame in frames:
            if isinstance(frame, MissingFrame):
                missing.append(frame)
                chain_head = frame.frame_hash
                continue
            chain_head = frame.frame_hash
            if frame.record.received_at <= watermark:
                records.append(frame.record)
                visible.append(frame)
        view = _View(
            tenant=tenant,
            watermark=watermark,
            records=records,
            visible_frames=visible,
            missing=missing,
            chain_head=chain_head,
            missing_pages=log.missing_pages,
            quarantine_count=len(log.read_quarantine()),
        )
        self._view_cache[key] = view
        return view

    # ------------------------------------------------------------------ #
    # 单事件判定
    # ------------------------------------------------------------------ #
    def evaluate(
        self,
        tenant: str,
        event_id: str,
        watermark: int | None = None,
    ) -> Report:
        """评估一个事件在给定水位下的最少决策片段与证明束。"""
        log = self.logs[tenant]
        if watermark is None:
            watermark = log.high_water_mark
        cache_key = (tenant, event_id)
        view = self._view_at(tenant, watermark)

        visible_hashes = tuple(f.frame_hash for f in view.visible_frames)
        fingerprint = sha256_hex(
            canonical_json({
                "tenant": tenant,
                "event_id": event_id,
                "watermark": watermark,
                "visible_hashes": list(visible_hashes),
                "missing_pages": list(view.missing_pages),
                "quarantine_count": view.quarantine_count,
            })
        )
        cached = self._cache.get(cache_key)
        if cached is not None and cached.fingerprint == fingerprint:
            return cached

        segments = self._segments_for_event(event_id, view)
        report = Report(
            tenant=tenant,
            event_id=event_id,
            watermark=watermark,
            verdict_segments=tuple(segments),
            visible_frame_seqs=tuple(f.seq for f in view.visible_frames),
            visible_frame_hashes=visible_hashes,
            chain_head=view.chain_head,
            missing_page_nos=view.missing_pages,
            fingerprint=fingerprint,
            report_hash="",
            quarantine_count=view.quarantine_count,
        )
        object.__setattr__(report, "report_hash", report_canonical_hash(report))
        self._cache[cache_key] = report
        return report

    def _segments_for_event(self, event_id: str, view: _View) -> list[Segment]:
        records = view.records

        # 与该事件相关的记录：精确匹配 event_id，或租户级通配令
        def relevant(rec: Record) -> bool:
            return rec.event_id == event_id or rec.is_wildcard

        related = [r for r in records if relevant(r)]

        # 全局记录号索引（视图内），用于一对一撤销解析
        by_id: dict[str, Record] = {r.id: r for r in records}

        # ---- 证据缺口与观察项 --------------------------------------------- #
        gap_notes: list[str] = []
        info_notes: list[str] = []
        for mf in view.missing:
            gap_notes.append(f"missing_page:{mf.page_no}:frame:{mf.seq}")

        # 撤销目标在当前水位视图中不存在：
        #  - 若存在缺页，目标可能正是缺失帧 -> 证据不足，归入 gaps；
        #  - 若链完整，目标确定不在链上（或尚未到达），该撤销此刻无法作用
        #    于任何可见记录，记为观察项 notes，不阻断判定。
        dangling = sorted({
            r.id for r in related
            if r.is_revoke and r.resolve not in by_id
        })
        for rid in dangling:
            note = f"unresolved_revoke:{rid}"
            (gap_notes if view.missing else info_notes).append(note)

        # 预先解析每条撤销的目标，构建“被撤销目标号”集合（仅含可解析者）
        resolved_revokes: dict[str, Record] = {}
        for rec in related:
            if rec.is_revoke and rec.resolve in by_id:
                resolved_revokes[rec.id] = rec

        revoked_target_ids = {rec.resolve for rec in resolved_revokes.values()}

        def is_effective(rec: Record, t: int) -> bool:
            """令在时刻 t 是否有效（覆盖 t 且未被有效撤销覆盖）。"""
            if not rec.covers(t):
                return False
            if rec.id in revoked_target_ids:
                # 找到撤销它的那条 REVOKE，要求撤销本身在 t 也处于有效期
                for rev in resolved_revokes.values():
                    if rev.resolve == rec.id and rev.covers(t):
                        return False
            return True

        holds = [r for r in related if r.kind == HOLD]
        approvals = [r for r in related if r.kind == APPROVAL]
        revokes = list(resolved_revokes.values())

        # ---- 最少片段端点 ------------------------------------------------- #
        endpoints: set[int] = set()
        for rec in related:
            if rec.valid_to > rec.valid_from:      # 零宽令不贡献端点
                endpoints.add(rec.valid_from)
                endpoints.add(rec.valid_to)

        if not endpoints:
            # 轴上没有任何有效令窗口：切出唯一一个覆盖全轴的无界片段
            # （start == end，判定时覆盖任意 t）
            return [self._judge_segment(
                0, 0, holds, approvals, revokes,
                is_effective, gap_notes, info_notes, empty_axis=True,
            )]

        ordered = sorted(endpoints)
        segments: list[Segment] = []
        for start, end in zip(ordered, ordered[1:]):
            segments.append(self._judge_segment(
                start, end, holds, approvals, revokes,
                is_effective, gap_notes, info_notes, empty_axis=False,
            ))
        return segments

    def _judge_segment(
        self,
        start: int,
        end: int,
        holds: list[Record],
        approvals: list[Record],
        revokes: list[Record],
        is_effective,
        gap_notes: list[str],
        info_notes: list[str],
        *,
        empty_axis: bool,
    ) -> Segment:
        probe = start  # 半开区间内任一点等价；左端点即可代表
        active_holds = tuple(sorted(r.id for r in holds if is_effective(r, probe)))
        active_approvals = tuple(sorted(r.id for r in approvals if is_effective(r, probe)))
        target_by_id = {r.id: r for grp in (holds, approvals) for r in grp}
        # 生效中的撤销：撤销窗口覆盖探针点，且其目标此刻确实已失效
        active_revokes = tuple(sorted(
            r.id for r in revokes
            if r.covers(probe)
            and r.resolve in target_by_id
            and not is_effective(target_by_id[r.resolve], probe)
        ))

        gaps = tuple(gap_notes)
        notes = tuple(info_notes)
        if gaps:
            return Segment(
                start, end, GAP,
                "证据链不完整：存在缺页（缺失帧可能携带关键令），无法安全清退",
                active_holds, active_approvals, active_revokes, gaps, notes,
            )
        if active_holds:
            return Segment(
                start, end, RETAIN,
                "存在覆盖该片段的有效禁删令，禁删令优先于签批",
                active_holds, active_approvals, active_revokes, gaps, notes,
            )
        if active_revokes and not active_approvals:
            return Segment(
                start, end, RETAIN,
                "清退签批已被一对一撤销且无其他有效签批",
                active_holds, active_approvals, active_revokes, gaps, notes,
            )
        if active_approvals:
            return Segment(
                start, end, CLEAR,
                "存在有效清退签批且无禁删令约束",
                active_holds, active_approvals, active_revokes, gaps, notes,
            )
        return Segment(
            start, end, RETAIN,
            "无有效清退签批，缺省保留",
            active_holds, active_approvals, active_revokes, gaps, notes,
        )

    # ------------------------------------------------------------------ #
    # 全量评估与增量重算
    # ------------------------------------------------------------------ #
    def _events_of(self, tenant: str) -> list[str]:
        if tenant in self.event_registry and self.event_registry[tenant]:
            return list(self.event_registry[tenant])
        seen: set[str] = set()
        for rec in self._view_at(tenant, self.logs[tenant].high_water_mark).records:
            if not rec.is_wildcard:
                seen.add(rec.event_id)
        return sorted(seen)

    def evaluate_all(
        self,
        watermark: int | None = None,
        *,
        tenants: list[str] | None = None,
        previous: dict[tuple[str, str], Report] | None = None,
        incremental: bool = False,
    ) -> dict[tuple[str, str], Report]:
        """全量（或指定租户集）评估。

        ``incremental=True`` 且提供 ``previous`` 时：只重算自上一轮以来
        发生过写入的脏租户；其余租户的旧报告**原值保留**，其分区块文件
        一次都不会被打开（读取计数为 0）。脏标记在本轮结束后清空。
        """
        previous = previous or {}
        result: dict[tuple[str, str], Report] = dict(previous)
        if incremental:
            if tenants is not None:
                targets = sorted(set(tenants) & self._dirty_tenants)
            else:
                targets = sorted(self._dirty_tenants)
        else:
            targets = sorted(self.logs) if tenants is None else list(tenants)

        for tenant in targets:
            wm = self.logs[tenant].high_water_mark if watermark is None else watermark
            for event_id in self._events_of(tenant):
                result[(tenant, event_id)] = self.evaluate(tenant, event_id, wm)
        if incremental:
            self._dirty_tenants.clear()
        return result

    def replay_at_watermark(
        self,
        tenant: str,
        event_id: str,
        delivered_watermark: int,
    ) -> Report:
        """以历史交付水位重现：晚于该水位到达的令全部不可见。"""
        report = self.evaluate(tenant, event_id, delivered_watermark)
        object.__setattr__(report, "delivered_at", delivered_watermark)
        return report
