"""
tests/test_worker_cron_polling.py
Verifies scheduled/ephemeral Live Mail worker execution (--cron / --once),
DB-persisted checkpoint seeding, Web-compatible case/indicator schema,
encrypted Telegram/WhatsApp alert dispatch, and least-privilege SQL boundaries.
"""

import json
import os
import uuid
from unittest.mock import patch

import pytest

from core.sentinel_crypto import (
    CONTEXT_MAILBOX,
    encrypt_credential_asymmetric,
    export_private_key_pem,
    generate_worker_asymmetric_keypair,
)
from worker.config import WorkerConfig
from worker.db import MockWorkerDBClient
from worker.live_sync import build_live_case_payload, dispatch_alerts_for_case
from worker.service import WorkerService


class _FakeImapConnection:
    """In-memory IMAP adapter simulating a tenant's Gmail inbox across runs."""

    def __init__(self, messages_by_uid):
        self.messages_by_uid = dict(messages_by_uid)
        self.logged_in = False
        self.selected = False

    def login(self, username, password):
        self.logged_in = True
        return True

    def select(self, folder_name="INBOX"):
        self.selected = True
        return "OK", len(self.messages_by_uid)

    def get_uid_validity(self):
        return 42

    def search(self, since_uid=0):
        return sorted(u for u in self.messages_by_uid if u > since_uid)

    def fetch(self, uid):
        return {"uid": uid, "rfc822": self.messages_by_uid[uid]}

    def close(self):
        self.selected = False

    def logout(self):
        self.logged_in = False


def test_worker_config_unescapes_single_line_pem():
    priv_key, _ = generate_worker_asymmetric_keypair()
    pem = export_private_key_pem(priv_key)
    escaped_quoted = '"' + pem.strip().replace("\n", "\\n") + '"'

    cfg = WorkerConfig.from_env(
        {
            "SENTINEL_ENABLE_PRODUCTION_POLLING": "1",
            "SENTINEL_WORKER_PRIVATE_KEY": escaped_quoted,
        }
    )
    assert cfg.production_polling_enabled is True
    assert "BEGIN PRIVATE KEY" in cfg.private_key_pem
    assert "\\n" not in cfg.private_key_pem


def test_build_live_case_payload_normalizes_schema_and_redacts_otps():
    raw_eml = (
        b"From: urgent@sbi-kyc-helpdesk.xyz\r\n"
        b"To: victim@gmail.com\r\n"
        b"Subject: Urgent KYC Freeze OTP 948271\r\n"
        b"Message-ID: <phish-99@bad.xyz>\r\n\r\n"
        b"Your verification code is 948271. Pay Rs 5000 to scammer@oksbi "
        b"or Account 123456789012 IFSC SBIN0001234 at http://evil-verify.xyz/login\r\n"
    )
    investigation = {
        "risk_score": 91,
        "ml_pred": {"probability": 0.94, "confidence_score": 94},
        "reasons": ["Suspicious URL + Urgent financial demand"],
        "briefing": "High confidence UPI & KYC phishing lure.",
        "geo_result": {"ip": "185.220.101.5", "country": "Germany", "city": "Berlin", "lat": 52.52, "lon": 13.405},
    }
    iocs = {
        "ipv4": ["185.220.101.5"],
        "urls": ["http://evil-verify.xyz/login"],
        "emails": ["urgent@sbi-kyc-helpdesk.xyz"],
        "anchor_spoofs": [],
    }

    case_payload, indicators = build_live_case_payload(
        uid=501,
        raw_bytes=raw_eml,
        subject="Urgent KYC Freeze OTP 948271",
        sender="urgent@sbi-kyc-helpdesk.xyz",
        date_str="2026-11-28T09:00:00Z",
        message_id="<phish-99@bad.xyz>",
        body_preview="Your verification code is 948271. Pay Rs 5000 to scammer@oksbi",
        extracted_iocs=iocs,
        investigation=investigation,
    )

    assert case_payload["case_number"] == "LIVE-501"
    assert case_payload["risk_score"] == "91"
    assert case_payload["threat_verdict"] == "MALICIOUS"
    assert case_payload["case_severity"] == "CRITICAL"
    assert "948271" not in case_payload["raw_json"]["body_preview"]
    assert "scammer@oksbi" in case_payload["raw_json"]["indian_financial"]["upi_handles"]
    assert "SBIN0001234" in case_payload["raw_json"]["indian_financial"]["ifsc_codes"]
    assert case_payload["raw_json"]["raw_email"]

    ind_types = {row["type"]: row["value"] for row in indicators}
    assert ind_types["IP"] == "185.220.101.5"
    assert ind_types["URL"] == "http://evil-verify.xyz/login"
    assert ind_types["UPI"] == "scammer@oksbi"
    assert ind_types["Bank_Account"] == "123456789012"


def test_ephemeral_cron_polls_active_tenants_persists_cases_and_dispatches_alerts(monkeypatch):
    monkeypatch.setenv("SENTINEL_ENABLE_PRODUCTION_POLLING", "1")
    priv_key, pub_key = generate_worker_asymmetric_keypair()
    priv_pem = export_private_key_pem(priv_key)

    db = MockWorkerDBClient(session_user="sentinel_worker_daemon")
    user_running = uuid.uuid4()
    worker_running = uuid.uuid4()
    mailbox_running = uuid.uuid4()

    user_stopped = uuid.uuid4()
    worker_stopped = uuid.uuid4()
    mailbox_stopped = uuid.uuid4()

    db.seed_worker(worker_running, user_running, desired_state="RUNNING")
    db.seed_worker(worker_stopped, user_stopped, desired_state="STOPPED")

    enc_mb = encrypt_credential_asymmetric("app-pass-1234", pub_key, str(user_running), purpose=CONTEXT_MAILBOX)
    enc_mb_stopped = encrypt_credential_asymmetric("app-pass-9999", pub_key, str(user_stopped), purpose=CONTEXT_MAILBOX)
    db.seed_mailbox(mailbox_running, worker_running, user_running, enc_mb, is_active=True)
    db.seed_mailbox(mailbox_stopped, worker_stopped, user_stopped, enc_mb_stopped, is_active=True)

    # Seed existing DB checkpoint (even UID 0 from empty inbox initial connect must NOT trigger skip loop!)
    db.checkpoints[f"{user_running}:{mailbox_running}:INBOX"] = {
        "user_id": str(user_running),
        "worker_id": str(worker_running),
        "mailbox_id": str(mailbox_running),
        "folder_name": "INBOX",
        "uid_validity": 42,
        "last_processed_uid": 0,
    }

    # Seed encrypted Telegram + WhatsApp alert channels matching web/app/api/alerts/route.ts
    tg_alert_id = uuid.uuid4()
    wa_alert_id = uuid.uuid4()
    enc_tg = encrypt_credential_asymmetric(
        json.dumps({"bot_token": "123456789:AABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPQQR", "chat_id": "99887766"}),
        pub_key,
        str(user_running),
        purpose=CONTEXT_MAILBOX,
    )
    enc_wa = encrypt_credential_asymmetric(
        json.dumps({"phone_number": "+919876543210", "api_key": "callmebot1234"}),
        pub_key,
        str(user_running),
        purpose=CONTEXT_MAILBOX,
    )
    db.seed_alert(tg_alert_id, worker_running, user_running, "telegram", enc_tg, is_enabled=True, high_risk_only=True)
    db.seed_alert(wa_alert_id, worker_running, user_running, "whatsapp", enc_wa, is_enabled=True, high_risk_only=True)

    phish_email = (
        b"From: alerts@sbi-kyc-update.xyz\r\n"
        b"To: target@gmail.com\r\n"
        b"Subject: URGENT Account Blocked Verify OTP 445566\r\n"
        b"Message-ID: <live-msg-1@phish.xyz>\r\n\r\n"
        b"Click http://sbi-kyc-update.xyz/verify and send Rs 2000 to fraud@oksbi immediately.\r\n"
    )
    fake_imap = _FakeImapConnection({1: phish_email})

    cfg = WorkerConfig(
        db_url="postgresql://mock",
        private_key_pem=priv_pem,
        production_polling_enabled=True,
    )

    class _MockResp:
        def __init__(self, status_code=200, json_data=None, text="OK"):
            self.status_code = status_code
            self._json = json_data or {"ok": True}
            self.text = text
            self.headers = {"content-type": "application/json"}

        def json(self):
            return self._json

    with (
        patch("worker.poller.RealIMAPConnection", return_value=fake_imap),
        patch("core.telegram_alert.requests.post", return_value=_MockResp(200, {"ok": True})) as mock_tg_post,
        patch("core.whatsapp_alert.requests.get", return_value=_MockResp(200, text="Message Queued")) as mock_wa_get,
    ):
        res = WorkerService.poll_all_active(cfg, db_client=db)

        # Second immediate run with zero new UIDs should deduplicate and keep count at 1
        res_second = WorkerService.poll_all_active(cfg, db_client=db)

    assert res["status"] == "completed"
    assert res["workers_polled"] == 1
    assert res["results"][0]["poll_status"] == "SUCCESS"
    assert res["results"][0]["processed_count"] == 1

    # Verify DB persistence & schema compatibility
    case_key = f"{user_running}:LIVE-1"
    assert case_key in db.cases
    saved_case = db.cases[case_key]
    assert int(saved_case["risk_score"]) >= 0
    assert saved_case["threat_verdict"] in ("CLEAN", "SUSPICIOUS", "MALICIOUS")
    assert saved_case["case_severity"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert saved_case["raw_json"]["source"] == "live_mail"
    assert "445566" not in saved_case["raw_json"]["body_preview"]

    # Verify DB checkpoint advanced to UID 1 cleanly
    cp = db.checkpoints[f"{user_running}:{mailbox_running}:INBOX"]
    assert cp["last_processed_uid"] == 1

    # Verify duplicate run didn't re-ingest or double-dispatch alerts
    assert res_second["results"][0]["processed_count"] == 0
    assert len(db.cases) == 1

    # Real phishing email should score HIGH or CRITICAL and dispatch Telegram & WhatsApp alerts
    assert saved_case["case_severity"] in ("HIGH", "CRITICAL")
    assert mock_tg_post.call_count == 1
    wa_calls = [call for call in mock_wa_get.call_args_list if "api.callmebot.com" in str(call)]
    assert len(wa_calls) == 1
    assert db.alerts[str(tg_alert_id)]["dispatch_count"] == 1
    assert db.alerts[str(wa_alert_id)]["dispatch_count"] == 1
    tg_text = mock_tg_post.call_args.kwargs["json"]["text"]
    assert "445566" not in tg_text


def test_sql_migration_and_worker_enforce_least_privilege_boundaries():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sql_path = os.path.join(root, "data", "migrations", "phase_j_worker_polling_rpcs.sql")
    with open(sql_path, "r", encoding="utf-8") as fh:
        sql_text = fh.read()

    assert "SECURITY DEFINER" in sql_text
    assert "GRANT EXECUTE ON FUNCTION public.rpc_list_active_workers() TO sentinel_worker_role" in sql_text
    assert "REVOKE EXECUTE ON FUNCTION public.rpc_save_leased_live_case(UUID, TEXT, JSONB, JSONB) FROM PUBLIC, anon, authenticated" in sql_text
    assert "service_role" not in sql_text.lower()

    sync_path = os.path.join(root, "worker", "live_sync.py")
    with open(sync_path, "r", encoding="utf-8") as fh:
        sync_text = fh.read()
    assert "service_role" not in sync_text.lower()


def test_worker_annotations_resolvable_without_pep649():
    """Ensure eager Python 3.12/3.13 annotation evaluation cannot raise NameError."""
    import ast
    import builtins
    import pathlib

    root = pathlib.Path(__file__).resolve().parent.parent
    missing = []

    def _collect_defined(body):
        names = set(dir(builtins)) | {"Self"}
        for node in body:
            if isinstance(node, ast.Import):
                names.update(a.asname or a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.update(a.asname or a.name for a in node.names if a.name != "*")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(node.name)
            elif isinstance(node, ast.Assign):
                names.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names.add(node.target.id)
            elif isinstance(node, ast.Try):
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Import):
                        names.update(a.asname or a.name.split(".")[0] for a in sub.names)
                    elif isinstance(sub, ast.ImportFrom):
                        names.update(a.asname or a.name for a in sub.names if a.name != "*")
                    elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        names.add(sub.name)
                    elif isinstance(sub, ast.Assign):
                        names.update(t.id for t in sub.targets if isinstance(t, ast.Name))
        return names

    for folder in ("worker", "core"):
        for path in sorted((root / folder).glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
            has_future = any(
                isinstance(n, ast.ImportFrom) and n.module == "__future__"
                and any(a.name == "annotations" for a in n.names)
                for n in tree.body
            )
            if has_future:
                continue

            defined = _collect_defined(tree.body)

            def _check(expr, scope_names):
                if expr is None or (isinstance(expr, ast.Constant) and isinstance(expr.value, str)):
                    return
                if isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load):
                    if expr.id not in scope_names:
                        missing.append((f"{folder}/{path.name}", expr.lineno, expr.id))
                    return
                for child in ast.iter_child_nodes(expr):
                    _check(child, scope_names)

            def _check_fn(fn_node, scope_names):
                _check(fn_node.returns, scope_names)
                for arg in fn_node.args.posonlyargs + fn_node.args.args + fn_node.args.kwonlyargs:
                    _check(arg.annotation, scope_names)
                _check(fn_node.args.vararg.annotation if fn_node.args.vararg else None, scope_names)
                _check(fn_node.args.kwarg.annotation if fn_node.args.kwarg else None, scope_names)

            for node in tree.body:
                if isinstance(node, ast.ClassDef):
                    cls_names = defined | {node.name}
                    for item in node.body:
                        if isinstance(item, ast.AnnAssign):
                            if isinstance(item.target, ast.Name):
                                cls_names.add(item.target.id)
                            _check(item.annotation, cls_names)
                        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            _check_fn(item, cls_names)
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _check_fn(node, defined)
                elif isinstance(node, ast.AnnAssign):
                    _check(node.annotation, defined)

    assert not missing, f"Undefined eager annotations: {missing}"
