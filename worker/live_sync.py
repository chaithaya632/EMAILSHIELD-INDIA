"""
worker/live_sync.py
Bridges ephemeral/scheduled worker polling with PostgreSQL RPCs (checkpoint seed,
Web-compatible case/indicator persistence, and encrypted Telegram/WhatsApp alerts).
Zero direct table access; executes strictly under least-privilege worker role.
"""

import datetime
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple
import uuid

from core.sentinel_crypto import CONTEXT_ALERT, CONTEXT_MAILBOX
from worker.logging import get_worker_logger

logger = get_worker_logger("sentinel.worker.live_sync")

UPI_REGEX = re.compile(
    r"\b[a-zA-Z0-9._-]{2,64}@(?:oksbi|okaxis|okicici|okhdfcbank|ybl|paytm|ibl|axl|sbi|upi|apl|pingpay|icici|hdfcbank)\b(?![.-])",
    re.IGNORECASE,
)
IFSC_REGEX = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
BANK_ACCT_REGEX = re.compile(r"(?:account|a/c|acct)[^\d]{0,12}(\d{9,18})", re.IGNORECASE)
OTP_SENSITIVE_RE = re.compile(r"(?i)(?:otp|code|pin|password|verification)[^\d]{0,16}\b(\d{4,8})\b")


def _strip_nul(value: Any) -> Any:
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {k: _strip_nul(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strip_nul(v) for v in value]
    return value


def _mask_otps(text: str) -> str:
    if not text:
        return ""
    return OTP_SENSITIVE_RE.sub(lambda m: m.group(0).replace(m.group(1), "••••••"), text)


def normalize_risk_fields(investigation: Optional[Dict[str, Any]]) -> Tuple[int, str, str]:
    """Converts agent risk output into numeric score (0..100), threat_verdict, and case_severity."""
    if not isinstance(investigation, dict):
        return 10, "CLEAN", "LOW"

    raw_score = investigation.get("risk_score", 0)
    try:
        numeric = int(round(float(raw_score)))
    except (TypeError, ValueError):
        raw_upper = str(raw_score).upper()
        numeric = 85 if "CRITICAL" in raw_upper else (75 if "HIGH" in raw_upper else (45 if "SUSP" in raw_upper else 10))
    numeric = max(0, min(numeric, 100))

    if numeric >= 85:
        return numeric, "MALICIOUS", "CRITICAL"
    if numeric >= 70:
        return numeric, "MALICIOUS", "HIGH"
    if numeric >= 40:
        return numeric, "SUSPICIOUS", "MEDIUM"
    return numeric, "CLEAN", "LOW"


def build_indicator_rows(
    extracted_iocs: Optional[Dict[str, Any]],
    body_text: str = "",
) -> Tuple[List[Dict[str, str]], Dict[str, Any]]:
    """Normalizes core indicator dicts + Indian financial tokens into DB indicator rows."""
    rows: List[Dict[str, str]] = []
    seen = set()

    def _add(ind_type: str, val: str, source: str) -> None:
        cleaned = str(val or "").strip()[:500]
        if not cleaned:
            return
        key = (ind_type, cleaned)
        if key in seen:
            return
        seen.add(key)
        rows.append({"type": ind_type, "value": cleaned, "source": source[:120]})

    iocs = extracted_iocs if isinstance(extracted_iocs, dict) else {}
    for ip in iocs.get("ipv4", []) or []:
        _add("IP", str(ip), "Relay/Headers")
    for url in iocs.get("urls", []) or []:
        _add("URL", str(url), "Email Body")
    for email_addr in iocs.get("emails", []) or []:
        _add("Email", str(email_addr), "Body/Headers")

    upis = sorted(set(UPI_REGEX.findall(body_text or "")))
    ifscs = sorted(set(IFSC_REGEX.findall(body_text or "")))
    accounts = sorted(set(BANK_ACCT_REGEX.findall(body_text or "")))

    for upi in upis:
        _add("UPI", upi, "Indian Financial Extractor")
    for acct in accounts:
        _add("Bank_Account", acct, "Indian Financial Extractor")

    indian_financial = {
        "upi_handles": upis,
        "ifsc_codes": ifscs,
        "bank_accounts": accounts,
        "financial_lures": [],
    }
    return rows[:100], indian_financial


def build_live_case_payload(
    *,
    uid: int,
    raw_bytes: bytes,
    subject: str,
    sender: str,
    date_str: str,
    message_id: str,
    body_preview: str,
    extracted_iocs: Optional[Dict[str, Any]],
    investigation: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
    """Builds a Web-compatible case + indicator payload matching Next.js Live Mail / PDF routes."""
    numeric_score, threat_verdict, case_severity = normalize_risk_fields(investigation)
    raw_text = ""
    if raw_bytes:
        raw_text = raw_bytes.decode("utf-8", errors="replace")[:32768]

    inv = investigation if isinstance(investigation, dict) else {}
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes else hashlib.sha256(f"LIVE-{uid}".encode()).hexdigest()

    ml_pred = inv.get("ml_pred") if isinstance(inv.get("ml_pred"), dict) else {}
    verdict_conf = ml_pred.get("confidence_score")
    try:
        conf_int = max(0, min(int(round(float(verdict_conf))), 100)) if verdict_conf is not None else 85
    except (TypeError, ValueError):
        conf_int = 85

    reasons = inv.get("reasons") if isinstance(inv.get("reasons"), list) else []
    briefing = inv.get("briefing") or "; ".join(str(r) for r in reasons[:3]) or f"Live Mail analyzed UID {uid}: {threat_verdict}."
    rule_findings = []
    for rf in inv.get("rule_findings") or []:
        if hasattr(rf, "model_dump"):
            rule_findings.append(rf.model_dump())
        elif isinstance(rf, dict):
            rule_findings.append(rf)

    geo = inv.get("geo_result") if isinstance(inv.get("geo_result"), dict) else {}
    infra_raw = inv.get("infrastructure_intel")
    if hasattr(infra_raw, "model_dump"):
        infra_dict = infra_raw.model_dump()
    elif isinstance(infra_raw, dict):
        infra_dict = dict(infra_raw)
    else:
        infra_dict = {}

    if geo:
        infra_dict.setdefault("origin_ip", geo.get("ip"))
        infra_dict.setdefault("country", geo.get("country"))
        infra_dict.setdefault("city", geo.get("city"))
        infra_dict.setdefault("region", geo.get("region"))
        infra_dict.setdefault("latitude", geo.get("lat") if "lat" in geo else geo.get("latitude"))
        infra_dict.setdefault("longitude", geo.get("lon") if "lon" in geo else geo.get("longitude"))
        infra_dict.setdefault("isp", geo.get("isp"))
        infra_dict.setdefault("asn", geo.get("asn"))
        infra_dict.setdefault("is_identified", bool(geo.get("is_identified", geo.get("country"))))

    indicator_rows, indian_financial = build_indicator_rows(extracted_iocs, raw_text or body_preview)
    masked_preview = _mask_otps(body_preview or "")[:500]
    url_list = [r["value"] for r in indicator_rows if r["type"] == "URL"]

    raw_json = _strip_nul({
        "case_id": f"LIVE-{uid}",
        "uid": str(uid),
        "sha256": sha256_hex,
        "sender": sender or "Unknown",
        "subject": subject or "(No Subject)",
        "date": date_str or datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "message_id": message_id,
        "message_uid": uid,
        "live_message_uid": uid,
        "source": "live_mail",
        "source_mode": "LIVE_MAIL",
        "threat_verdict": threat_verdict,
        "risk_score": numeric_score,
        "verdict_confidence": conf_int,
        "case_severity": case_severity,
        "body_preview": masked_preview,
        "raw_email": raw_text,
        "plain_language_summary": str(briefing)[:1000],
        "ai_reasoning": reasons[:10],
        "rule_findings": rule_findings,
        "auth_alignment": inv.get("auth_alignment") if isinstance(inv.get("auth_alignment"), dict) else {},
        "domain_reputation": inv.get("domain_rep") if isinstance(inv.get("domain_rep"), dict) else {},
        "urls": url_list,
        "indicators": indicator_rows,
        "indian_financial": indian_financial,
        "infrastructure_intel": infra_dict,
    })

    case_payload = _strip_nul({
        "case_number": f"LIVE-{uid}",
        "sha256": sha256_hex,
        "threat_verdict": threat_verdict,
        "risk_score": str(numeric_score),
        "verdict_confidence": conf_int,
        "assigned_investigator": "Live Mail Monitor",
        "analyst_notes": str(briefing)[:500],
        "case_severity": case_severity,
        "subject": subject or "(No Subject)",
        "sender": sender or "Unknown",
        "content_type": "message/rfc822",
        "raw_json": raw_json,
    })

    return case_payload, indicator_rows


def seed_checkpoint_from_db(
    db_client: Any,
    worker_id: uuid.UUID,
    lease_token: Optional[str],
    checkpoint_store: Any,
    tenant_user_id: str,
    mailbox_id: str,
    folder_name: str = "INBOX",
) -> None:
    """Seeds in-memory CheckpointStore from persisted PostgreSQL checkpoint under active lease."""
    if not db_client or not lease_token or not hasattr(db_client, "get_leased_mailbox_checkpoint"):
        return
    try:
        res = db_client.get_leased_mailbox_checkpoint(worker_id, lease_token, folder_name)
        if not res or not res.get("success"):
            return
        db_uid = int(res.get("last_processed_uid") or 0)
        db_uid_val = int(res.get("uid_validity") or 0)
        has_cp = bool(res.get("has_checkpoint"))
        cp = checkpoint_store.get_checkpoint(
            user_id=tenant_user_id,
            worker_id=str(worker_id),
            mailbox_id=mailbox_id,
            folder_name=folder_name,
        )
        if db_uid > cp.last_processed_uid:
            cp.last_processed_uid = db_uid
        if db_uid_val > 0:
            cp.uid_validity = db_uid_val
        elif has_cp:
            cp.uid_validity = 0
        if has_cp:
            cp.has_polled = True
    except Exception as err:
        logger.debug("DB checkpoint seed skipped for worker %s: %s", worker_id, err)


def sync_checkpoint_to_db(
    db_client: Any,
    worker_id: uuid.UUID,
    lease_token: Optional[str],
    mailbox_id: str,
    highest_uid: int,
    last_msg_id: Optional[str] = None,
    folder_name: str = "INBOX",
    uid_validity: int = 0,
    error_message: Optional[str] = None,
) -> bool:
    """Persists checkpoint and worker heartbeat into Supabase via least-privilege RPC."""
    if not db_client or not lease_token or not hasattr(db_client, "advance_leased_checkpoint"):
        return False
    try:
        return bool(
            db_client.advance_leased_checkpoint(
                worker_id=worker_id,
                lease_token=lease_token,
                mailbox_id=uuid.UUID(str(mailbox_id)),
                last_processed_uid=int(highest_uid or 0),
                last_processed_msg_id=last_msg_id,
                folder_name=folder_name,
                uid_validity=int(uid_validity or 0),
                error_message=error_message,
            )
        )
    except Exception as err:
        logger.warning("Failed to advance DB checkpoint for worker %s: %s", worker_id, err)
        return False


def dispatch_alerts_for_case(
    db_client: Any,
    worker_id: uuid.UUID,
    lease_token: Optional[str],
    tenant_user_id: str,
    keyring: Any,
    case_payload: Dict[str, Any],
    reasons: Optional[List[str]] = None,
) -> int:
    """Decrypts enabled Telegram/WhatsApp targets and dispatches notifications on risk hits."""
    if not db_client or not lease_token or not keyring:
        return 0
    if not hasattr(db_client, "fetch_leased_alert_targets"):
        return 0

    severity = str(case_payload.get("case_severity", "LOW")).upper()
    is_high_or_critical = severity in ("HIGH", "CRITICAL")

    try:
        res = db_client.fetch_leased_alert_targets(worker_id, lease_token)
        targets = res.get("alerts", []) if res and res.get("success") else []
    except Exception as err:
        logger.warning("Alert target fetch failed for worker %s: %s", worker_id, err)
        return 0

    if not targets:
        return 0

    from core.sentinel import format_threat_alert_text
    from core.telegram_alert import send_telegram_alert
    from core.whatsapp_alert import send_whatsapp_alert

    dispatched = 0
    alert_text = format_threat_alert_text({
        "risk_score": severity,
        "risk_score_numeric": case_payload.get("risk_score", "0"),
        "subject": case_payload.get("subject", "(No Subject)"),
        "sender": case_payload.get("sender", "Unknown"),
        "risk_reasons": reasons or [case_payload.get("analyst_notes", "Suspicious pattern detected.")],
    })

    for target in targets:
        if target.get("high_risk_only", True) and not is_high_or_critical:
            continue
        enc_cfg = target.get("encrypted_dispatch_config")
        if not enc_cfg:
            continue

        cfg_json = None
        for purpose in (CONTEXT_MAILBOX, CONTEXT_ALERT):
            try:
                cfg_json = keyring.decrypt(enc_cfg, user_id=tenant_user_id, purpose=purpose)
                break
            except Exception:
                continue

        if not cfg_json:
            logger.warning("Unable to decrypt alert target %s for worker %s.", target.get("id"), worker_id)
            continue

        try:
            cfg = json.loads(cfg_json)
        except Exception:
            continue

        channel = str(target.get("channel", "")).lower()
        ok = False
        err_msg = ""
        if channel == "telegram":
            ok, err_msg = send_telegram_alert(cfg.get("bot_token", ""), cfg.get("chat_id", ""), alert_text)
        elif channel == "whatsapp":
            ok, err_msg = send_whatsapp_alert(cfg.get("phone_number", ""), cfg.get("api_key", ""), alert_text)

        if not ok and err_msg:
            logger.warning("Alert delivery failed on channel %s for worker %s: %s", channel, worker_id, err_msg)

        if ok and hasattr(db_client, "record_leased_alert_dispatch"):
            dispatched += 1
            try:
                db_client.record_leased_alert_dispatch(worker_id, lease_token, uuid.UUID(str(target["id"])))
            except Exception:
                pass

    return dispatched
