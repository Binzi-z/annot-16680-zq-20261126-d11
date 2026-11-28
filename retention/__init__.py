"""应急留存程序：双时间轴签批/禁删令/撤销的最少片段判定与可验证证明。

模块划分
--------
* ``model``     领域模型：记录类型、双时间轴、规范序列化与内容哈希
* ``pagedlog``  块存储、哈希链分页日志、清单、缺页注入、读取计数、隔离账本
* ``engine``    水位视图、最少决策片段、保留/清退/缺页判定、增量重算
* ``verifier``  独立验证器：只依赖块存储与 model 原语，重新核验整条证据链
* ``scenarios`` 验收反例与压力场景的确定性合成数据构造
"""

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
    make_record,
    new_record_id,
    record_payload_hash,
    sha256_hex,
    validate_intake,
)

__all__ = [
    "APPROVAL",
    "CLEAR",
    "GAP",
    "HOLD",
    "RETAIN",
    "REVOKE",
    "WILDCARD_EVENT",
    "Record",
    "canonical_json",
    "make_record",
    "new_record_id",
    "record_payload_hash",
    "sha256_hex",
    "validate_intake",
]
