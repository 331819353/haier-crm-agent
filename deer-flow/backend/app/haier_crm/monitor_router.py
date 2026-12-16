"""飞书咨询监控的同源页面、管理员查询和单条回放。"""

from __future__ import annotations

import logging
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import Float, case, cast, extract, func, or_, select

from app.gateway.deps import require_admin_user
from app.gateway.routers.auth import require_session_source
from app.haier_crm import consultations
from app.haier_crm.consultations import ConsultationStore

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/feishu-monitor", tags=["feishu-monitor"])
_ASSETS = Path(__file__).parent / "monitor"
_HEADERS = {
    "Cache-Control": "private, no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
}
Status = Literal["answered", "clarifying", "pending", "failed", "undelivered"]


@router.get("", include_in_schema=False)
async def monitor_page() -> FileResponse:
    """公开页面仅含登录表单和布局，业务数据必须另行通过管理员接口读取。"""
    return FileResponse(_ASSETS / "index.html", media_type="text/html", headers=_HEADERS)


@router.get("/monitor.css", include_in_schema=False)
async def monitor_css() -> FileResponse:
    """只返回固定的本地样式，不接受任意路径。"""
    return FileResponse(_ASSETS / "monitor.css", media_type="text/css", headers=_HEADERS)


@router.get("/monitor.js", include_in_schema=False)
async def monitor_js() -> FileResponse:
    """返回本地交互脚本，不引入第三方分析或资源请求。"""
    return FileResponse(_ASSETS / "monitor.js", media_type="text/javascript", headers=_HEADERS)


async def _admin_store(request: Request, response: Response) -> ConsultationStore:
    """仅限已登录的真实管理员。匿名调试身份、内部服务令牌及个人令牌均没有回放权限。"""
    require_session_source(request)
    await require_admin_user(request, detail="仅限网关管理员查看咨询记录")
    if consultations.store is None:
        raise HTTPException(503, "咨询监控未就绪，请检查网关的 PostgreSQL 配置")
    response.headers.update(_HEADERS)
    return consultations.store


AdminStore = Annotated[ConsultationStore, Depends(_admin_store)]


class MonitorQuery(BaseModel):
    """日期按网关时区包含首尾两天。搜索条件放入请求体，避免在 URL 或访问日志中记录查询内容。"""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    start: date = Field(ge=date(1970, 1, 1), le=date(9999, 12, 30))
    end: date = Field(ge=date(1970, 1, 1), le=date(9999, 12, 30))
    keyword: str = Field(default="", max_length=150)
    sender_id: str = Field(default="", max_length=256)
    chat_type: Literal["p2p", "group", "unknown"] | None = None
    status: Status | None = None
    view: Literal["users", "records"] = "users"
    page: int = Field(default=1, ge=1, le=1000000)
    size: int = Field(default=15, ge=1, le=100)

    @model_validator(mode="after")
    def validate_range(self) -> MonitorQuery:
        """拒绝倒置日期，避免把输入错误展示成无人咨询。"""
        if self.end < self.start or "\x00" in self.keyword + self.sender_id:
            raise ValueError("请检查日期范围与搜索内容")
        return self


def _rows(statement):
    """将已排序的分组或分页子查询聚合成 JSON 数组，所有区域共用一条 SQL 的一致快照。"""
    rows = statement.subquery()
    return select(func.jsonb_agg(rows.table_valued())).scalar_subquery()


def _report_statement(store: ConsultationStore, query: MonitorQuery):
    """先按提问时间及统一条件过滤，再计算区间总数、耗时分位数、趋势和当前页，明细仅传正文摘要。"""
    c = store.table.c
    start = datetime.combine(query.start, time.min, store.zone)
    stop = datetime.combine(query.end + timedelta(days=1), time.min, store.zone)
    filters = [c.asked_at >= start, c.asked_at < stop]
    if query.sender_id:
        filters.append(c.sender_id == query.sender_id)
    if query.chat_type:
        filters.append(c.chat_type == query.chat_type)
    if query.status:
        filters.append(c.status == query.status)
    if query.keyword:
        filters.append(or_(*(column.icontains(query.keyword, autoescape=True) for column in (c.sender_id, c.sender_name, c.question, c.reply))))

    # 耗时只覆盖正常答复，不能用失败返回的短耗时拉低分位数。
    seconds = cast(extract("epoch", c.finished_at - c.asked_at), Float)
    scope = (
        select(
            c.id,
            c.sender_id,
            c.sender_name,
            c.asked_at,
            c.chat_type,
            c.status,
            c.is_followup,
            case((c.status == "answered", func.greatest(0, seconds))).label("seconds"),
        )
        .where(*filters)
        .cte("scope")
    )
    s = scope.c
    total = func.count().label("total")
    answered = func.count().filter(s.status == "answered").label("answered")
    pending = func.count().filter(s.status == "pending").label("pending")
    clarifying = func.count().filter(s.status == "clarifying").label("clarifying")
    errors = func.count().filter(s.status.in_(("failed", "undelivered"))).label("errors")
    median = func.percentile_cont(0.5).within_group(s.seconds).label("median")
    users = (
        select(
            s.sender_id,
            func.max(s.sender_name).label("sender_name"),
            total,
            answered,
            pending,
            clarifying,
            errors,
            median,
            func.max(s.asked_at).label("last_at"),
        )
        .group_by(s.sender_id)
        .cte("users")
    )
    if query.view == "users":
        listing = select(users).order_by(users.c.total.desc(), users.c.last_at.desc(), users.c.sender_id)
    else:
        listing = select(scope, func.left(c.question, 160).label("question"), func.left(c.reply, 200).label("reply")).join_from(scope, store.table, s.id == c.id).order_by(s.asked_at.desc(), s.id.desc())
    # 按天、小时或月分组，时区与日期过滤一致，避免把跨午夜的答复计到第二天。
    days = (query.end - query.start).days + 1
    granularity = "hour" if days == 1 else ("day" if days <= 93 else "month")
    bucket = func.date_trunc(granularity, func.timezone(store.zone.key, s.asked_at)).label("bucket")
    trend = select(bucket, total, func.count(func.distinct(s.sender_id)).label("users")).group_by(bucket).order_by(bucket)
    return select(
        total,
        answered,
        pending,
        clarifying,
        func.count().filter(s.status == "failed").label("failed"),
        func.count().filter(s.status == "undelivered").label("undelivered"),
        func.count().filter(s.chat_type == "group").label("groups"),
        func.count().filter(s.is_followup).label("followups"),
        func.count(func.distinct(s.sender_id)).label("users"),
        select(func.count()).select_from(users).where(users.c.total > 1).scalar_subquery().label("repeat_users"),
        median,
        func.percentile_cont(0.95).within_group(s.seconds).label("p95"),
        _rows(trend).label("trend"),
        _rows(listing.limit(query.size).offset((query.page - 1) * query.size)).label("rows"),
    ).select_from(scope), granularity


async def _read(store: ConsultationStore, statement):
    """通过已有异步连接池只读查询，错误日志只带类型，避免暴露关键词和数据库连接信息。"""
    try:
        async with store.sessions() as session:
            return (await session.execute(statement)).mappings().one_or_none()
    except Exception as exc:
        logger.error("飞书咨询监控查询失败 (%s)", type(exc).__name__)
        raise HTTPException(503, "咨询记录读取失败，请稍后重试") from None


@router.get("/session")
async def monitor_session(request: Request, store: AdminStore) -> dict:
    """以网关业务时区初始化日期控件，浏览器本机位于其他时区也使用同一统计口径。"""
    return {"today": datetime.now(store.zone).date(), "zone": store.zone.key, "email": request.state.user.email}


@router.post("/query")
async def query_monitor(query: MonitorQuery, store: AdminStore) -> dict:
    """一次返回同一范围的完整汇总和有限页记录，空集保留未知耗时而非补零。"""
    statement, interval = _report_statement(store, query)
    result = dict(await _read(store, statement))
    return {
        "rows": result.pop("rows") or [],
        "trend": result.pop("trend") or [],
        "interval": interval,
        "summary": result,
        "updated_at": datetime.now(store.zone),
    }


@router.get("/records/{record_id}")
async def consultation_detail(record_id: int, store: AdminStore) -> dict:
    """仅在管理员主动查看时返回脱敏后的完整问答，限定在当前项目的飞书咨询表。"""
    if not 0 < record_id < 2**63:
        raise HTTPException(404, "未找到该咨询")
    record = await _read(store, select(store.table).where(store.table.c.id == record_id))
    if record is None:
        raise HTTPException(404, "未找到该咨询")
    return dict(record)
