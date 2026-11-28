"""确定性合成数据：验收反例与压力场景。

所有数据由整数种子确定性生成，无随机源、无网络、无第三方依赖。
"""

from __future__ import annotations

from .model import (
    APPROVAL,
    HOLD,
    REVOKE,
    WILDCARD_EVENT,
    Record,
    make_record,
)

# 公共时间刻度（毫秒风格的整数）
T0 = 1_700_000_000_000
HOUR = 3_600_000
DAY = 24 * HOUR


# --------------------------------------------------------------------------- #
# 反例 1：有效期前后相等（零宽区间）
# --------------------------------------------------------------------------- #
def build_zero_width_case() -> dict:
    """清退签批的 valid_from == valid_to，半开区间 [t, t) 不覆盖任何点。

    期望：任何探针时刻都看不到该签批生效，事件缺省 RETAIN。
    对照组：同参数但 valid_to = valid_from + 1 的正常签批应判 CLEAR。
    """
    tenant = "T-ZERO"
    event = "EV-1"
    edge = T0 + 10 * HOUR
    zero_width = make_record(
        APPROVAL, tenant, 1, event,
        valid_from=edge, valid_to=edge,          # 前后相等
        received_at=T0,
    )
    control = make_record(
        APPROVAL, tenant, 2, event,
        valid_from=edge, valid_to=edge + HOUR,   # 对照：正常一小时窗口
        received_at=T0,
        record_id=f"{tenant}#APPROVAL#00000002",
    )
    return {
        "tenant": tenant,
        "event": event,
        "edge": edge,
        "records": [zero_width],
        "control_records": [control],
        "probes": [edge - 1, edge, edge + 1],
    }


# --------------------------------------------------------------------------- #
# 反例 2：晚到令（接收水位轴晚于交付水位）
# --------------------------------------------------------------------------- #
def build_late_arrival_case() -> dict:
    """签批在交付水位 W0 之后到达，另有一条更晚到达的禁删令。

    期望：
      * 在交付水位 W0 重现：两条晚到令均不可见 -> RETAIN（无签批）；
      * 水位推进到 W1 后：签批可见 -> CLEAR；
      * 水位推进到 W2 后：禁删令可见且优先 -> RETAIN。
    """
    tenant = "T-LATE"
    event = "EV-9"
    approval = make_record(
        APPROVAL, tenant, 1, event,
        valid_from=T0, valid_to=T0 + 30 * DAY,
        received_at=T0 + 5 * HOUR,               # 晚到令 1
    )
    hold = make_record(
        HOLD, tenant, 1, event,
        valid_from=T0 + 2 * DAY, valid_to=T0 + 20 * DAY,
        received_at=T0 + 9 * HOUR,               # 晚到令 2，更晚
    )
    return {
        "tenant": tenant,
        "event": event,
        "records": [approval, hold],
        "watermarks": {
            "W0_delivered": T0 + 2 * HOUR,       # 交付水位：什么都没到
            "W1_approval": T0 + 6 * HOUR,        # 签批已到
            "W2_hold": T0 + 10 * HOUR,           # 禁删令也到了
        },
        "probe": T0 + 5 * DAY,
    }


# --------------------------------------------------------------------------- #
# 反例 3：跨租户冲突（令被投递到别人的分区）
# --------------------------------------------------------------------------- #
def build_cross_tenant_case() -> dict:
    """属于 T-A 的禁删令被误投到 T-B 分区。

    期望：入口校验拒绝并写入 T-B 隔离账本（原因 CROSS_TENANT_CONFLICT），
    T-B 事件不受外来令影响，仍按自身证据判 CLEAR；T-A 的判定不受污染。
    """
    tenant_a = "T-A"
    tenant_b = "T-B"
    event_b = "EV-B1"
    foreign_hold = make_record(
        HOLD, tenant_a, 1, event_b,              # 记录自带租户是 T-A
        valid_from=T0, valid_to=T0 + 10 * DAY,
        received_at=T0,
    )
    own_approval = make_record(
        APPROVAL, tenant_b, 1, event_b,
        valid_from=T0, valid_to=T0 + 10 * DAY,
        received_at=T0,
    )
    return {
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "event_b": event_b,
        # 投递意图：foreign_hold 错误地进入 T-B 的分区
        "misdelivered": [(foreign_hold, tenant_b)],
        "records_b": [own_approval],
        "probe": T0 + DAY,
    }


# --------------------------------------------------------------------------- #
# 补充场景：一对一撤销、悬空撤销与缺页
# --------------------------------------------------------------------------- #
def build_revoke_case() -> dict:
    """签批被一对一撤销；另有一条指向不存在目标的撤销（悬空）。"""
    tenant = "T-REV"
    event = "EV-R"
    approval = make_record(
        APPROVAL, tenant, 1, event,
        valid_from=T0, valid_to=T0 + 10 * DAY,
        received_at=T0,
    )
    revoke = make_record(
        REVOKE, tenant, 1, event,
        valid_from=T0 + 2 * DAY, valid_to=T0 + 10 * DAY,
        received_at=T0 + HOUR,
        resolve=approval.id,
    )
    dangling = make_record(
        REVOKE, tenant, 2, event,
        valid_from=T0, valid_to=T0 + 10 * DAY,
        received_at=T0 + 2 * HOUR,
        resolve=f"{tenant}#HOLD#99999999",        # 目标从不存在
    )
    return {
        "tenant": tenant,
        "event": event,
        "records": [approval, revoke, dangling],
        "probe_before_revoke": T0 + DAY,
        "probe_after_revoke": T0 + 3 * DAY,
    }


def build_missing_page_case(page_size: int = 4) -> dict:
    """构造足以跨 2 页的记录集，供测试注入缺页后出 GAP 缺页证明。"""
    tenant = "T-GAP"
    event = "EV-G"
    records: list[Record] = []
    for i in range(page_size + 2):
        records.append(make_record(
            APPROVAL if i % 2 == 0 else HOLD,
            tenant, i + 1, event,
            valid_from=T0 + i * HOUR,
            valid_to=T0 + (i + 2) * HOUR,
            received_at=T0,
        ))
    return {
        "tenant": tenant,
        "event": event,
        "records": records,
        "page_size": page_size,
        "missing_page": 1,
        "probe": T0 + (page_size + 1) * HOUR,
    }


# --------------------------------------------------------------------------- #
# 压力场景：600 租户 × 100 事件 = 60000 个租户分区事件
# --------------------------------------------------------------------------- #
STRESS_TENANTS = 600
STRESS_EVENTS_PER_TENANT = 100


def build_stress_case(*, tenant_count: int = STRESS_TENANTS,
                      events_per_tenant: int = STRESS_EVENTS_PER_TENANT,
                      page_size: int = 100) -> dict:
    """每个事件配一条清退签批（基线全部可清退），数据量 = 租户×事件。

    覆盖范围变化（由测试单独追加）：向 0 号租户写入一条租户级通配禁删令
    （event_id='*'），其覆盖范围从单事件扩大到整租户 100 个事件。
    """
    def gen():
        for ti in range(tenant_count):
            tenant = f"T{ti:04d}"
            for ei in range(events_per_tenant):
                event = f"E{ei:04d}"
                yield tenant, make_record(
                    APPROVAL, tenant, ei + 1, event,
                    valid_from=T0,
                    valid_to=T0 + 30 * DAY,
                    received_at=T0,
                )

    wildcard_hold = make_record(
        HOLD, "T0000", 1, WILDCARD_EVENT,
        valid_from=T0, valid_to=T0 + 30 * DAY,
        received_at=T0 + HOUR,
    )
    return {
        "tenant_count": tenant_count,
        "events_per_tenant": events_per_tenant,
        "page_size": page_size,
        "generator": gen,
        "changed_tenant": "T0000",
        "coverage_change": wildcard_hold,
        "probe": T0 + DAY,
    }
