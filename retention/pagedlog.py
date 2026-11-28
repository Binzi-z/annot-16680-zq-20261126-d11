"""块存储与哈希链分页日志。

存储布局（每个租户分区一个目录，纯标准库、JSON 文本）::

    <store_root>/<tenant>/
        blocks/page_00000000.jsonl      块文件：每行一个帧，追加写
        manifest.json                   清单：页边界、帧哈希链、水位、隔离账本
        quarantine.jsonl                隔离账本：入口校验拒绝的记录及原因

哈希链
======
每个帧在入块时计算 ``frame_hash = H(prev_hash || canonical(frame))``，
``prev_hash`` 为同分区前一帧的 frame_hash（首帧为 64 个 '0'）。
清单按页记录每帧的 frame_hash 与该页最后一个帧序号。验证器逐帧重算链，
任何篡改、删除（配合缺页标记）、重排都会导致链断裂。

缺页
====
``mark_page_missing`` 把某页登记进清单的 ``missing_pages`` 并删除块文件中
该页对应的行范围（模拟归档丢失）。读取到缺口时返回帧级 ``MissingFrame``，
引擎据此产出“未证缺页证明”；验证器通过清单中留存的帧哈希确认缺口范围，
证明“确曾存在且现已不可用”，而非日志本来就为空。

读取计数
========
``ReadCountingBlockStore`` 在块存储层统计 ``get_block`` 调用次数与读取的
块字节数。增量重算只应触碰覆盖范围变化所影响分区的块，其他分区计数为 0——
这是压力场景中“只重算相关范围”的实测证据。
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Iterable

from .model import Record, canonical_json, sha256_hex

GENESIS_HASH = "0" * 64
BLOCK_PREFIX = "page_"
BLOCK_SUFFIX = ".jsonl"


# --------------------------------------------------------------------------- #
# 块存储：只负责按分区读写“块（页）文件”，不理解帧语义
# --------------------------------------------------------------------------- #
class BlockStore:
    def __init__(self, root: str):
        self.root = root

    # ---- 路径 ------------------------------------------------------------- #
    def partition_dir(self, tenant: str) -> str:
        return os.path.join(self.root, tenant)

    def block_path(self, tenant: str, page_no: int) -> str:
        return os.path.join(
            self.partition_dir(tenant),
            f"{BLOCK_PREFIX}{page_no:08d}{BLOCK_SUFFIX}",
        )

    def manifest_path(self, tenant: str) -> str:
        return os.path.join(self.partition_dir(tenant), "manifest.json")

    def quarantine_path(self, tenant: str) -> str:
        return os.path.join(self.partition_dir(tenant), "quarantine.jsonl")

    # ---- 原始读写 ---------------------------------------------------------- #
    def append_block_line(self, tenant: str, page_no: int, line: str) -> None:
        os.makedirs(self.partition_dir(tenant), exist_ok=True)
        with open(self.block_path(tenant, page_no), "a", encoding="utf-8", newline="\n") as fh:
            fh.write(line + "\n")

    def get_block(self, tenant: str, page_no: int) -> list[str] | None:
        """读取整页，返回行列表；页文件不存在返回 None（缺页）。"""
        path = self.block_path(tenant, page_no)
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as fh:
            return [line.rstrip("\n") for line in fh if line.strip()]

    def delete_block(self, tenant: str, page_no: int) -> None:
        path = self.block_path(tenant, page_no)
        if os.path.exists(path):
            os.remove(path)

    def write_json(self, tenant: str, name: str, obj) -> None:
        os.makedirs(self.partition_dir(tenant), exist_ok=True)
        with open(os.path.join(self.partition_dir(tenant), name), "w",
                  encoding="utf-8", newline="\n") as fh:
            fh.write(canonical_json(obj))

    def read_json(self, tenant: str, name: str):
        with open(os.path.join(self.partition_dir(tenant), name), "r",
                  encoding="utf-8") as fh:
            return json.load(fh)

    def append_quarantine(self, tenant: str, entry: dict) -> None:
        os.makedirs(self.partition_dir(tenant), exist_ok=True)
        with open(self.quarantine_path(tenant), "a", encoding="utf-8", newline="\n") as fh:
            fh.write(canonical_json(entry) + "\n")

    def read_quarantine(self, tenant: str) -> list[dict]:
        path = self.quarantine_path(tenant)
        if not os.path.exists(path):
            return []
        with open(path, "r", encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    def list_tenants(self) -> list[str]:
        if not os.path.isdir(self.root):
            return []
        return sorted(
            name for name in os.listdir(self.root)
            if os.path.isdir(os.path.join(self.root, name))
        )


class ReadCountingBlockStore(BlockStore):
    """带实测读取计数的块存储（装饰器，不改变任何判定语义）。"""

    def __init__(self, root: str):
        super().__init__(root)
        self.reset_counters()

    def reset_counters(self) -> None:
        # 按分区计数：get_block 次数、读取字节数、缺页读取次数
        self.block_reads: dict[str, int] = {}
        self.bytes_read: dict[str, int] = {}
        self.missing_reads: dict[str, int] = {}
        # 清单与隔离账本读取也计入，保证“零触碰”断言覆盖全部证据读取
        self.manifest_reads: dict[str, int] = {}
        self.quarantine_reads: dict[str, int] = {}

    def _bump(self, table: dict[str, int], tenant: str, amount: int = 1) -> None:
        table[tenant] = table.get(tenant, 0) + amount

    def get_block(self, tenant: str, page_no: int) -> list[str] | None:
        lines = super().get_block(tenant, page_no)
        if lines is None:
            self._bump(self.missing_reads, tenant)
            return None
        self._bump(self.block_reads, tenant)
        self._bump(self.bytes_read, tenant,
                   sum(len(line.encode("utf-8")) for line in lines))
        return lines

    def read_json(self, tenant: str, name: str):
        if name == "manifest.json":
            self._bump(self.manifest_reads, tenant)
        return super().read_json(tenant, name)

    def read_quarantine(self, tenant: str) -> list[dict]:
        self._bump(self.quarantine_reads, tenant)
        return super().read_quarantine(tenant)

    def touched_tenants(self) -> set[str]:
        out: set[str] = set()
        for table in (self.block_reads, self.bytes_read, self.missing_reads,
                      self.manifest_reads, self.quarantine_reads):
            out.update(table.keys())
        return out


# --------------------------------------------------------------------------- #
# 帧与缺页占位
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class StoredFrame:
    seq: int                # 分区内单调帧序号（从 0 开始）
    page_no: int            # 所在页
    frame_hash: str         # 链上哈希：H(prev_hash || canonical(frame_body))
    record: Record


@dataclass(frozen=True, slots=True)
class MissingFrame:
    """缺页占位：该帧的链上哈希仍保存在清单中，内容不可用。"""

    seq: int
    page_no: int
    frame_hash: str          # 清单中留存的链哈希，验证器据此确认缺口
    prev_hash: str


# --------------------------------------------------------------------------- #
# 分页日志
# --------------------------------------------------------------------------- #
@dataclass
class _Manifest:
    tenant: str
    page_size: int
    high_water_mark: int = 0                 # 已接收的最大 received_at
    last_frame_hash: str = GENESIS_HASH
    pages: list[dict] = field(default_factory=list)   # [{page_no, start_seq, end_seq, frame_hashes:[...]}]
    missing_pages: list[int] = field(default_factory=list)
    frame_count: int = 0

    def to_json(self) -> dict:
        return {
            "tenant": self.tenant,
            "page_size": self.page_size,
            "high_water_mark": self.high_water_mark,
            "last_frame_hash": self.last_frame_hash,
            "pages": self.pages,
            "missing_pages": sorted(self.missing_pages),
            "frame_count": self.frame_count,
        }

    @classmethod
    def from_json(cls, obj: dict) -> "_Manifest":
        return cls(
            tenant=obj["tenant"],
            page_size=int(obj["page_size"]),
            high_water_mark=int(obj["high_water_mark"]),
            last_frame_hash=obj["last_frame_hash"],
            pages=obj["pages"],
            missing_pages=[int(x) for x in obj.get("missing_pages", [])],
            frame_count=int(obj["frame_count"]),
        )


class PagedLog:
    """一个租户分区一条哈希链分页日志。"""

    def __init__(self, store: BlockStore, tenant: str, page_size: int = 50,
                 autoflush: bool = True):
        """``autoflush=False`` 时清单只在页边界与显式 ``flush()`` 时落盘，
        供大批量导入减少重复写；块行仍为即时追加，链状态在内存中完整。"""
        if page_size <= 0:
            raise ValueError("page_size 必须为正整数")
        self.store = store
        self.tenant = tenant
        self.page_size = page_size
        self.autoflush = autoflush
        self._manifest = self._load_or_init()

    # ---- 清单装载 ---------------------------------------------------------- #
    def _load_or_init(self) -> _Manifest:
        try:
            obj = self.store.read_json(self.tenant, "manifest.json")
            manifest = _Manifest.from_json(obj)
        except FileNotFoundError:
            manifest = _Manifest(tenant=self.tenant, page_size=self.page_size)
        if manifest.page_size != self.page_size:
            raise ValueError(
                f"分区 {self.tenant} 的 page_size={manifest.page_size} "
                f"与打开参数 {self.page_size} 不一致"
            )
        return manifest

    @property
    def high_water_mark(self) -> int:
        return self._manifest.high_water_mark

    @property
    def frame_count(self) -> int:
        return self._manifest.frame_count

    @property
    def missing_pages(self) -> tuple[int, ...]:
        return tuple(sorted(self._manifest.missing_pages))

    # ---- 追加 -------------------------------------------------------------- #
    def append(self, record: Record) -> StoredFrame:
        """追加一帧；帧哈希链接在清单内存态上维护，落盘后持久化。"""
        seq = self._manifest.frame_count
        page_no = seq // self.page_size
        prev_hash = self._manifest.last_frame_hash
        body = record.to_frame()
        frame_hash = sha256_hex(prev_hash + canonical_json(body))
        frame_line = canonical_json(
            {"seq": seq, "page_no": page_no, "frame_hash": frame_hash, "record": body}
        )
        self.store.append_block_line(self.tenant, page_no, frame_line)

        self._manifest.last_frame_hash = frame_hash
        self._manifest.frame_count = seq + 1
        self._manifest.high_water_mark = max(
            self._manifest.high_water_mark, record.received_at
        )
        pages = self._manifest.pages
        page_closed = False
        if not pages or pages[-1]["page_no"] != page_no:
            pages.append({
                "page_no": page_no,
                "start_seq": seq,
                "end_seq": seq,
                "frame_hashes": [frame_hash],
            })
            page_closed = seq > 0   # 新页诞生意味着上一页已封口
        else:
            pages[-1]["end_seq"] = seq
            pages[-1]["frame_hashes"].append(frame_hash)
        if self.autoflush or page_closed or seq % self.page_size == self.page_size - 1:
            self._flush_manifest()
        return StoredFrame(seq, page_no, frame_hash, record)

    def flush(self) -> None:
        """显式落盘清单（autoflush=False 的批量导入结束时调用）。"""
        self._flush_manifest()

    def _flush_manifest(self) -> None:
        self.store.write_json(self.tenant, "manifest.json", self._manifest.to_json())

    # ---- 缺页注入 ---------------------------------------------------------- #
    def mark_page_missing(self, page_no: int) -> None:
        """登记缺页并移除该页块文件；清单中的帧哈希链原样保留。"""
        page_nos = {p["page_no"] for p in self._manifest.pages}
        if page_no not in page_nos:
            raise KeyError(f"分区 {self.tenant} 不存在页 {page_no}")
        if page_no not in self._manifest.missing_pages:
            self._manifest.missing_pages.append(page_no)
            self._manifest.missing_pages.sort()
            self._flush_manifest()
        self.store.delete_block(self.tenant, page_no)

    # ---- 顺序读取（含缺页占位） -------------------------------------------- #
    def read_all(self) -> list[StoredFrame | MissingFrame]:
        """按帧序号顺序重建全部分区内容；缺页处给 MissingFrame。"""
        missing = set(self._manifest.missing_pages)
        out: list[StoredFrame | MissingFrame] = []
        prev_hash = GENESIS_HASH
        for page in self._manifest.pages:
            page_no = page["page_no"]
            hashes: list[str] = page["frame_hashes"]
            if page_no in missing:
                for offset, fh in enumerate(hashes):
                    seq = page["start_seq"] + offset
                    out.append(MissingFrame(seq, page_no, fh, prev_hash))
                    prev_hash = fh
                continue
            lines = self.store.get_block(self.tenant, page_no)
            if lines is None:
                # 块文件丢失但清单未登记：按缺页处理并回写清单，保持账实一致
                self._manifest.missing_pages.append(page_no)
                self._manifest.missing_pages.sort()
                self._flush_manifest()
                for offset, fh in enumerate(hashes):
                    seq = page["start_seq"] + offset
                    out.append(MissingFrame(seq, page_no, fh, prev_hash))
                    prev_hash = fh
                continue
            for offset, line in enumerate(lines):
                envelope = json.loads(line)
                body = envelope["record"]
                out.append(StoredFrame(
                    seq=int(envelope["seq"]),
                    page_no=int(envelope["page_no"]),
                    frame_hash=envelope["frame_hash"],
                    record=Record.from_frame(body),
                ))
                prev_hash = envelope["frame_hash"]
        return out

    # ---- 隔离账本 ---------------------------------------------------------- #
    def quarantine(self, record: Record, reason: str) -> None:
        self.store.append_quarantine(self.tenant, {
            "record": record.to_frame(),
            "reason": reason,
        })

    def read_quarantine(self) -> list[dict]:
        return self.store.read_quarantine(self.tenant)


def open_logs(store: BlockStore, page_size: int = 50) -> dict[str, PagedLog]:
    """打开存储根下全部分区日志。"""
    return {
        tenant: PagedLog(store, tenant, page_size)
        for tenant in store.list_tenants()
    }


def iter_frame_records(frames: Iterable[StoredFrame | MissingFrame]):
    """便捷迭代器：跳过缺页，只产出实际记录帧。"""
    for frame in frames:
        if isinstance(frame, StoredFrame):
            yield frame
