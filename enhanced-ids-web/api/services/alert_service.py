"""Alert bucketing (5-minute windows), severity evaluation, persistence, and retention pruning."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, AppSetting, DEFAULT_SEVERITY_RULES


def advisory_text(pred_class: str, src_ip: Optional[str], dst_ip: Optional[str]) -> str:
    if pred_class in ("DDoS", "DoS Hulk", "DoS GoldenEye", "DoS Slowhttptest", "DoS slowloris"):
        target = f"traffic from {src_ip}" if src_ip else "this traffic pattern"
        return (
            f"Advisory: investigate and consider rate-limiting or upstream filtering for {target} "
            f"({pred_class}). No automatic firewall change applied."
        )
    if pred_class == "PortScan":
        target = f"source {src_ip}" if src_ip else "scanning source"
        return (
            f"Advisory: review firewall exposure and consider blocking/throttling {target} "
            f"({pred_class}). No automatic firewall change applied."
        )
    if pred_class in ("FTP Patator", "SSH Patator", "Web Attack", "Bot", "Other Attack"):
        dst = f" toward {dst_ip}" if dst_ip else ""
        return (
            f"Advisory: inspect host logs{dst}, validate auth/WAF rules, and quarantine affected "
            f"endpoint if confirmed ({pred_class})."
        )
    return f"Advisory: inspect flagged {pred_class} activity."


def floor_5min(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    minute = (dt.minute // 5) * 5
    return dt.replace(minute=minute, second=0, microsecond=0)


def parse_flow_timestamp(raw: Optional[str]) -> datetime:
    if raw:
        parsed = pd.to_datetime(raw, errors="coerce")
        if pd.notna(parsed):
            dt = parsed.to_pydatetime()
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return datetime.now(timezone.utc)


def compute_severity(
    predicted_class: str,
    max_score: float,
    flow_count: int,
    rules: Dict[str, Any],
) -> str:
    crit_score = float(rules.get("critical_min_score", 0.95))
    crit_flows = int(rules.get("critical_min_flows", 10))
    high_score = float(rules.get("high_min_score", 0.85))
    high_flows = int(rules.get("high_min_flows", 3))
    med_score = float(rules.get("medium_min_score", 0.60))
    high_risk = set(rules.get("high_risk_classes", []))

    if max_score >= crit_score and (flow_count >= crit_flows or predicted_class in high_risk and flow_count >= high_flows):
        return "critical"
    if max_score >= high_score or (predicted_class in high_risk and flow_count >= high_flows):
        return "high"
    if max_score >= med_score:
        return "medium"
    return "low"


def load_severity_rules(setting: Optional[AppSetting]) -> Dict[str, Any]:
    if setting and setting.severity_rules_json:
        try:
            data = json.loads(setting.severity_rules_json)
            if isinstance(data, dict):
                merged = dict(DEFAULT_SEVERITY_RULES)
                merged.update(data)
                return merged
        except json.JSONDecodeError:
            pass
    return dict(DEFAULT_SEVERITY_RULES)


async def upsert_alerts_for_flagged_flows(
    session: AsyncSession,
    flagged_events: List[Dict[str, Any]],
    rules: Dict[str, Any],
) -> List[Alert]:
    """
    Group flagged flow dicts by (source_ip, destination_ip, predicted_class, 5m_bucket)
    and upsert into `alerts`. Never stores raw packet payloads.
    """
    if not flagged_events:
        return []

    grouped: Dict[Tuple[datetime, str, str, str], Dict[str, Any]] = {}
    for ev in flagged_events:
        src = str(ev.get("source_ip") or "").strip()
        dst = str(ev.get("destination_ip") or "").strip()
        cls_name = str(ev["predicted_class"])
        ts = parse_flow_timestamp(ev.get("timestamp"))
        bucket = floor_5min(ts)
        score = float(ev["attack_score"])

        key = (bucket, src, dst, cls_name)
        acc = grouped.get(key)
        if acc is None:
            grouped[key] = {
                "flow_count": 1,
                "max_score": score,
                "sum_score": score,
                "sample_flow_id": ev.get("flow_id"),
                "top_features": ev.get("top_features"),
                "first_seen": ts,
                "last_seen": ts,
            }
        else:
            acc["flow_count"] += 1
            acc["sum_score"] += score
            if score >= acc["max_score"]:
                acc["max_score"] = score
                if ev.get("top_features"):
                    acc["top_features"] = ev.get("top_features")
                if ev.get("flow_id"):
                    acc["sample_flow_id"] = ev.get("flow_id")
            if ts < acc["first_seen"]:
                acc["first_seen"] = ts
            if ts > acc["last_seen"]:
                acc["last_seen"] = ts

    touched: List[Alert] = []
    for (bucket, src, dst, cls_name), acc in grouped.items():
        existing = (
            await session.execute(
                select(Alert).where(
                    Alert.bucket_start == bucket,
                    Alert.source_ip == src,
                    Alert.destination_ip == dst,
                    Alert.predicted_class == cls_name,
                )
            )
        ).scalar_one_or_none()

        if existing is None:
            cnt = acc["flow_count"]
            mean_s = acc["sum_score"] / cnt
            sev = compute_severity(cls_name, acc["max_score"], cnt, rules)
            alert = Alert(
                id=str(uuid.uuid4()),
                bucket_start=bucket,
                source_ip=src,
                destination_ip=dst,
                predicted_class=cls_name,
                severity=sev,
                status="new",
                flow_count=cnt,
                max_attack_score=acc["max_score"],
                mean_attack_score=mean_s,
                sum_attack_score=acc["sum_score"],
                sample_flow_id=acc["sample_flow_id"],
                top_features_json=json.dumps(acc["top_features"]) if acc["top_features"] else None,
                advisory_action=advisory_text(cls_name, src or None, dst or None),
                analyst_notes="",
                first_seen=acc["first_seen"],
                last_seen=acc["last_seen"],
            )
            session.add(alert)
            touched.append(alert)
        else:
            existing.flow_count += acc["flow_count"]
            existing.sum_attack_score += acc["sum_score"]
            existing.mean_attack_score = existing.sum_attack_score / existing.flow_count
            if acc["max_score"] >= existing.max_attack_score:
                existing.max_attack_score = acc["max_score"]
                if acc["top_features"]:
                    existing.top_features_json = json.dumps(acc["top_features"])
            if acc["last_seen"] > (
                existing.last_seen.replace(tzinfo=timezone.utc)
                if existing.last_seen.tzinfo is None
                else existing.last_seen
            ):
                existing.last_seen = acc["last_seen"]
            existing.severity = compute_severity(
                cls_name, existing.max_attack_score, existing.flow_count, rules
            )
            touched.append(existing)

    await session.commit()
    return touched


async def prune_expired_alerts(session: AsyncSession, retention_days: int) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))
    res = await session.execute(delete(Alert).where(Alert.last_seen < cutoff))
    await session.commit()
    return int(getattr(res, "rowcount", 0) or 0)

