"""领域模型：带双时间轴的签批、禁删令与一对一撤销记录。

时间轴语义
==========
每条记录携带两个相互独立的整数时间轴（单位为“时刻刻度”，由调用方约定，
例如 Unix 毫秒）：

* ``valid_from`` / ``valid_to`` —— 业务有效期轴。有效期一律取半开区间
  ``[valid_from, valid_to)``，因此 ``valid_from == valid_to`` 是合法的零宽
  区间，它在任何时刻都不覆盖任何点（“有效期前后相等”反例即针对此语义）。
* ``received_at`` —— 接收水位轴。记录只有在评估水位 ``W >= received_at``
  时才可见；``W < received_at`` 的晚到令在该水位下视同不存在。

判定问题固定为“事件在指定时刻 ``t`` 能否清退”，答案三态：

* ``RETAIN`` 保留：存在未撤销且覆盖 ``t`` 的禁删令，或签批已被撤销；
* ``CLEAR``  可清退：无禁删令约束，且存在未撤销且覆盖 ``t`` 的清退签批；
* ``GAP``    未证缺页：证据页缺失或撤销指向的目标不存在/不可见，
  证据链不完整，无法安全清退（缺省安全侧 = 保留，但出“缺页证明”而非
  “保留证明”）。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

# ---- 记录类型 ---------------------------------------------------------------
APPROVAL = "APPROVAL"   # 清退签批：有效期内授权清退
HOLD = "HOLD"           # 禁删令：有效期内禁止清退（强于签批）
REVOKE = "REVOKE"       # 一对一撤销：resolve 精确指向被撤销的记录
RECORD_TYPES = frozenset({APPROVAL, HOLD, REVOKE})

# ---- 判定结论 ---------------------------------------------------------------
RETAIN = "RETAIN"
CLEAR = "CLEAR"
GAP = "GAP"

# ---- 覆盖范围通配 -----------------------------------------------------------
# event_id 为 "*" 表示租户级令，覆盖该租户的全部事件，用于压力场景中
# “一条令改变整个租户覆盖范围”的增量重算证明。
WILDCARD_EVENT = "*"

# ---- 隔离账本原因（validate_intake 的失败码） -------------------------------
REASON_CROSS_TENANT = "CROSS_TENANT_CONFLICT"   # 记录被投递到其他租户分区
REASON_DOUBLE_REVOKE = "DOUBLE_REVOKE"          # 同一目标被第二次一对一撤销
REASON_BAD_TYPE = "BAD_RECORD_TYPE"
REASON_BAD_INTERVAL = "BAD_VALIDITY_INTERVAL"
REASON_BAD_RESOLVE = "BAD_RESOLVE"


def canonical_json(obj) -> str:
    """确定性 JSON：键排序、无空白、保留非 ASCII，供哈希与持久化统一使用。"""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def new_record_id(kind: str, tenant: str, seq: int) -> str:
    """生成带租户前缀的确定性记录号；租户前缀用于跨租户冲突检测。"""
    return f"{tenant}#{kind}#{seq:08d}"


def record_payload_hash(
    record_id: str,
    kind: str,
    tenant: str,
    event_id: str,
    valid_from: int,
    valid_to: int,
    received_at: int,
    resolve: str | None,
) -> str:
    """对记录的业务载荷计算内容哈希（不含存放位置，便于独立重建核验）。"""
    payload = {
        "id": record_id,
        "kind": kind,
        "tenant": tenant,
        "event_id": event_id,
        "valid_from": valid_from,
        "valid_to": valid_to,
        "received_at": received_at,
        "resolve": resolve,
    }
    return sha256_hex(canonical_json(payload))


@dataclass(frozen=True, slots=True)
class Record:
    """不可变的双时间轴记录。

    撤销记录（kind == REVOKE）以 ``resolve`` 一对一指向目标记录号，
    自身仍携带有效期（撤销生效窗口）与接收水位。
    """

    id: str
    kind: str
    tenant: str
    event_id: str
    valid_from: int
    valid_to: int
    received_at: int
    resolve: str | None = None
    phash: str = ""

    @classmethod
    def create(
        cls,
        record_id: str,
        kind: str,
        tenant: str,
        event_id: str,
        valid_from: int,
        valid_to: int,
        received_at: int,
        resolve: str | None = None,
    ) -> "Record":
        phash = record_payload_hash(
            record_id, kind, tenant, event_id,
            valid_from, valid_to, received_at, resolve,
        )
        return cls(
            record_id, kind, tenant, event_id,
            valid_from, valid_to, received_at, resolve, phash,
        )

    def to_frame(self) -> dict:
        """序列化为分页日志中的帧（字典）。"""
        return {
            "id": self.id,
            "kind": self.kind,
            "tenant": self.tenant,
            "event_id": self.event_id,
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "received_at": self.received_at,
            "resolve": self.resolve,
            "phash": self.phash,
        }

    @classmethod
    def from_frame(cls, frame: dict) -> "Record":
        return cls(
            id=frame["id"],
            kind=frame["kind"],
            tenant=frame["tenant"],
            event_id=frame["event_id"],
            valid_from=int(frame["valid_from"]),
            valid_to=int(frame["valid_to"]),
            received_at=int(frame["received_at"]),
            resolve=frame.get("resolve"),
            phash=frame["phash"],
        )

    def covers(self, t: int) -> bool:
        """有效期半开区间 [valid_from, valid_to) 是否覆盖时刻 t。"""
        return self.valid_from <= t < self.valid_to

    @property
    def is_revoke(self) -> bool:
        return self.kind == REVOKE

    @property
    def is_wildcard(self) -> bool:
        return self.event_id == WILDCARD_EVENT


def make_record(
    kind: str,
    tenant: str,
    seq: int,
    event_id: str,
    valid_from: int,
    valid_to: int,
    received_at: int,
    resolve: str | None = None,
    record_id: str | None = None,
) -> Record:
    """便捷构造器：按 (类型, 租户, 序号) 生成确定性记录号。"""
    rid = record_id or new_record_id(kind, tenant, seq)
    return Record.create(
        rid, kind, tenant, event_id,
        valid_from, valid_to, received_at, resolve,
    )


def validate_intake(
    record: Record,
    *,
    partition_tenant: str,
    revoked_targets: frozenset[str],
) -> tuple[bool, str | None]:
    """入口校验。通过返回 (True, None)，拒绝返回 (False, 原因码)。

    被拒绝的记录不进入分页日志，而是写入分区的隔离账本，供验证器核验。

    参数
    ----
    partition_tenant:
        记录实际投递到的分区租户。记录自带租户与之不同即跨租户冲突。
    revoked_targets:
        该分区此前已经被一对一撤销成功的目标记录号集合，用于检测
        对同一目标的第二次撤销（撤销本身必须一对一）。
    """
    if record.kind not in RECORD_TYPES:
        return False, REASON_BAD_TYPE
    # 半开区间允许 valid_from == valid_to（零宽），但不允许反向。
    if record.valid_from > record.valid_to:
        return False, REASON_BAD_INTERVAL
    if record.kind == REVOKE:
        if not record.resolve:
            return False, REASON_BAD_RESOLVE
        if record.resolve in revoked_targets:
            return False, REASON_DOUBLE_REVOKE
    if record.tenant != partition_tenant:
        return False, REASON_CROSS_TENANT
    return True, None
