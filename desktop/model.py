"""Local desktop data and the offline engine bridge; no network operations."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import date, datetime, timezone
from pathlib import Path

from ot_pqc import __version__ as ENGINE_VERSION
from ot_pqc.safe_output import write_new

UI_VERSION = "1.0.0-preview.5"
SCHEMA = "liangdun.desktop.workspace/1"
STAGES = {"vendor": "原廠公告", "version": "版本核對", "config": "設定核對",
          "peer": "對端核對", "test": "現場測試", "signoff": "工程簽核"}
STATES = {"unknown": "未知", "evidence": "有證據", "mismatch": "不符", "na": "不適用"}
PURPOSES = {"key_establishment": "網路金鑰建立", "authentication": "身分驗證",
            "firmware_signing": "韌體簽章／開機鏈", "security_remediation": "一般安全修正核對"}
REPORT_LIMIT = 2_000_000


def fresh_stages():
    return {key: {"status": "unknown", "ref": "", "date": "", "reviewer": "", "note": ""}
            for key in STAGES}


def new_card(**values):
    fields = ("alias", "vendor", "model", "hardware", "installed", "protocol", "owner",
              "due", "source_title", "source_url", "scope", "rollback", "note")
    result = {key: str(values.get(key, "")).strip() for key in fields}
    result.update(id=values.get("id", uuid.uuid4().hex), purpose=values.get("purpose", "key_establishment"),
                  kind=values.get("kind", "synthetic"), stages=fresh_stages(), history=[])
    return validate_card(result)


def _text(value, name, maximum=2000, required=False):
    if not isinstance(value, str) or len(value) > maximum or (required and not value.strip()):
        raise ValueError(f"{name} 未填寫或格式不符")
    return value


def _date(value):
    if value:
        date.fromisoformat(value)
    return value


def validate_stage(stage, value):
    if stage not in STAGES or not isinstance(value, dict) or value.get("status") not in STATES:
        raise ValueError("未知的證據階段或狀態")
    out = {"status": value["status"]}
    out.update({key: _text(value.get(key, ""), key) for key in ("ref", "date", "reviewer", "note")})
    _date(out["date"])
    if out["status"] in ("evidence", "mismatch") and not (out["ref"].strip() and out["date"]):
        raise ValueError("有證據或不符，必須填寫來源與日期；資料不足請保留未知。")
    if out["status"] == "na" and not out["note"].strip():
        raise ValueError("請填寫不適用的具體理由。")
    if out["status"] == "evidence":
        if stage == "test" and not out["note"].strip():
            raise ValueError("現場測試需記錄方法、結果及回退情況。")
        if stage == "signoff" and not out["reviewer"].strip():
            raise ValueError("工程簽核需填寫覆核者。")
    return out


def validate_card(card):
    if not isinstance(card, dict):
        raise ValueError("證據卡格式錯誤")
    out = {key: _text(card.get(key), key, 180, True) for key in ("id", "alias", "vendor", "model", "protocol")}
    out.update({key: _text(card.get(key, ""), key) for key in
                ("hardware", "installed", "owner", "due", "source_title", "source_url", "scope", "rollback", "note")})
    _date(out["due"])
    if out["source_url"]:
        from urllib.parse import urlsplit
        url = urlsplit(out["source_url"])
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError("來源需為沒有帳密的 HTTPS 網址。網址只是文字紀錄，不會自動連線。")
    if card.get("purpose") not in PURPOSES or card.get("kind") not in ("synthetic", "real_deidentified"):
        raise ValueError("評估用途或資料類型錯誤")
    out.update(purpose=card["purpose"], kind=card["kind"])
    if not isinstance(card.get("stages"), dict):
        raise ValueError("證據階段需為物件")
    out["stages"] = {key: validate_stage(key, card["stages"].get(key)) for key in STAGES}
    history = card.get("history", [])
    if not isinstance(history, list) or len(history) > 30:
        raise ValueError("修訂紀錄格式錯誤或超過 30 筆")
    out["history"] = [{key: _text(row.get(key), key, 30000) for key in ("at", "summary", "previous")}
                      for row in history if isinstance(row, dict)]
    if len(out["history"]) != len(history):
        raise ValueError("修訂紀錄格式錯誤")
    from .vendor_check import validate_field_evidence, validate_conditions
    out['field_evidence'] = validate_field_evidence(card.get('field_evidence', {}))
    out['conditions'] = validate_conditions(card.get('conditions', {}))
    return out


def save_stage(card, stage, value):
    new = validate_stage(stage, value)
    old = card["stages"][stage]
    card["history"] = [*card["history"], {"at": datetime.now(timezone.utc).isoformat(),
        "summary": STAGES[stage] + "：" + STATES[old["status"]] + " → " + STATES[new["status"]],
        "previous": json.dumps(old, ensure_ascii=False)}][-30:]
    card["stages"][stage] = new


def update_card(original, candidate):
    candidate = validate_card(candidate)
    critical = ("alias", "vendor", "model", "hardware", "installed", "protocol", "purpose", "kind",
                "source_title", "source_url", "scope", "rollback")
    if any(original[key] != candidate[key] for key in critical):
        candidate["history"] = [*original["history"], {"at": datetime.now(timezone.utc).isoformat(),
            "summary": "核心設備或來源修訂；證據重設待覆核",
            "previous": json.dumps({k: original[k] for k in (*critical, "stages")}, ensure_ascii=False)}][-30:]
        candidate["stages"] = fresh_stages()
        candidate['field_evidence'] = {}
        candidate['conditions'] = {}
    elif original.get('conditions', {}) != candidate.get('conditions', {}):
        candidate['history'] = [*original['history'], {'at':datetime.now(timezone.utc).isoformat(),
            'summary':'升級條件覆核已修訂', 'previous':json.dumps(original.get('conditions',{}),ensure_ascii=False)}][-30:]
    return candidate


def pending(card):
    return [label for key, label in STAGES.items() if card["stages"][key]["status"] in ("unknown", "mismatch")]


def demo_cards():
    return [new_card(alias="DEMO-IR1101-001", vendor="Cisco", model="IR1101", protocol="IKEv2 / IPsec",
                     note="合成格式示範，沒有對應客戶或現場設備。"),
            new_card(alias="DEMO-FG100F-001", vendor="Fortinet", model="FG-100F", protocol="HTTPS 管理介面",
                     note="合成格式示範，沒有實際已裝版本、協商或簽核證據。")]


def bounded_json(path, limit=REPORT_LIMIT):
    with Path(path).open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("JSON 檔案超過讀取上限")
    try:
        parsed = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValueError("JSON 內容無法讀取或結構過深") from exc
    return parsed, hashlib.sha256(raw).hexdigest()


def summarize_report(path):
    obj, digest = bounded_json(path)
    if not isinstance(obj, dict) or obj.get("overall_pqc_readiness") != "unknown":
        raise ValueError("需為整體狀態 unknown 的量盾報告")
    obs = obj.get("observations", [])
    if obj.get("schema_version") == "0.2" and obj.get("pack_type") == "single_asset_pqc_evidence":
        obs = [entry.get("observation") for entry in obs if isinstance(entry, dict)]
        kind = "單資產證據包"
    elif obj.get("comparison_type") == "firmware_report_observations" and obj.get("schema_version") == "0.1":
        kind = "韌體觀察比較"
    elif obj.get("schema_version") == "0.1" and isinstance(obs, list) and obs:
        kind = "離線觀察報告"
    else:
        raise ValueError("不支援的報告格式")
    if not isinstance(obs, list) or len(obs) > 50 or any(not isinstance(o, dict) for o in obs):
        raise ValueError("觀察格式錯誤")
    asset = obj.get("asset", {})
    alias = _text(asset.get("id"), "設備代碼", 180, True)
    model = _text(asset.get("model"), "型號", 180, True)
    if any(not isinstance(o.get("worker_execution", {}), dict) for o in obs):
        raise ValueError("worker 狀態格式錯誤")
    partial = any(o.get("worker_execution", {}).get("status", "completed") != "completed"
                  or o.get("skipped_members") or str(o.get("inspection_mode", "")).startswith("hash_only")
                  or str(o.get("archive_member_scan_status", "")).startswith("partial") for o in obs)
    return {"id": uuid.uuid4().hex, "filename": Path(path).name, "alias": alias, "model": model,
            "type": kind, "coverage": "部分證據" if partial else "觀察摘要", "sha256": digest}, obj


class Workspace:
    def __init__(self):
        self.cards = []
        self.reports = []
        self.pqc_operations = []
        self.vendor_bulletins = []
        self.dirty = False

    def add_card(self, card):
        card = validate_card(card)
        if len(self.cards) >= 200:
            raise ValueError("每個工作區最多 200 張卡片")
        if any((c["alias"], c["protocol"], c["purpose"]) == (card["alias"], card["protocol"], card["purpose"]) for c in self.cards):
            raise ValueError("這個設備、介面與用途已經有一張卡")
        self.cards.append(card)
        self.dirty = True

    def add_report(self, path):
        summary, _ = summarize_report(path)
        if any(r["sha256"] == summary["sha256"] for r in self.reports):
            raise ValueError("已匯入相同檔案指紋的報告")
        if len(self.reports) >= 100:
            raise ValueError("每個工作區最多 100 份報告摘要")
        self.reports.append(summary)
        self.dirty = True
        return summary

    def document(self):
        return {"schema": SCHEMA, "ui_version": UI_VERSION, "engine_version": ENGINE_VERSION,
                "cards": self.cards, "reports": self.reports, "pqc_operations": self.pqc_operations,
                "vendor_bulletins":self.vendor_bulletins}

    def add_bulletin(self, bulletin):
        from .vendor_check import validate_bulletin, bulletin_fingerprint
        checked = validate_bulletin(bulletin)
        if len(self.vendor_bulletins) >= 20: raise ValueError('每個工作區最多 20 份公告核對包')
        if any(bulletin_fingerprint(d) == bulletin_fingerprint(checked) for d in self.vendor_bulletins):
            raise ValueError('相同公告核對包已存在')
        if sum(len(d['source_text'].encode('utf-8')) for d in [*self.vendor_bulletins,checked]) > 4_000_000:
            raise ValueError('公告文字合計上限 4 MB，請分批建立工作區')
        self.vendor_bulletins.append(checked); self.dirty = True

    def merge_inventory(self, cards):
        import copy
        from .vendor_check import field_binding
        pending_cards = copy.deepcopy(self.cards)
        seen = set()
        for value in cards:
            card = validate_card(value)
            identity = tuple(card[k] for k in ('alias','protocol','purpose'))
            if identity in seen: raise ValueError('匯入清單包含重複設備、介面與用途')
            seen.add(identity)
            if not card['field_evidence'] or card['field_evidence']['card_binding'] != field_binding(card):
                raise ValueError('現場清單來源與卡片內容不一致')
            index = next((i for i,c in enumerate(pending_cards) if tuple(c[k] for k in ('alias','protocol','purpose'))==identity), None)
            if index is None:
                if len(pending_cards) >= 200: raise ValueError('設備卡超過 200 張')
                pending_cards.append(card)
            else:
                old = pending_cards[index]
                candidate = copy.deepcopy(old)
                for k in ('vendor','model','hardware','installed','kind','owner','due'):
                    if card[k] or k not in ('owner','due'): candidate[k] = card[k]
                candidate = update_card(old,candidate)
                candidate['field_evidence'] = card['field_evidence']
                candidate['history'] = [*candidate['history'],{'at':datetime.now(timezone.utc).isoformat(),
                    'summary':'現場清單匯入／更新；CSV 列 '+str(card['field_evidence']['row']),
                    'previous':json.dumps(old.get('field_evidence',{}),ensure_ascii=False)}][-30:]
                pending_cards[index] = candidate
        self.cards = pending_cards; self.dirty = True

    def load(self, path):
        obj, _ = bounded_json(path, limit=8_000_000)
        if not isinstance(obj, dict) or obj.get("schema") != SCHEMA or not isinstance(obj.get("cards"), list) or not isinstance(obj.get("reports"), list):
            raise ValueError("不是此桌面版支援的工作區備份")
        if len(obj["cards"]) > 200 or len(obj["reports"]) > 100:
            raise ValueError("工作區超過上限")
        checked = Workspace()
        bulletins = obj.get('vendor_bulletins', [])
        if not isinstance(bulletins,list) or len(bulletins)>20: raise ValueError('公告核對包清單格式錯誤')
        for bulletin in bulletins: checked.add_bulletin(bulletin)
        for c in obj["cards"]:
            checked.add_card(c)
        ids = [c["id"] for c in checked.cards]
        if len(ids) != len(set(ids)):
            raise ValueError("工作區含重複卡片代碼")
        reports = []
        for r in obj["reports"]:
            if not isinstance(r, dict):
                raise ValueError("報告摘要格式錯誤")
            row = {k: _text(r.get(k), k, 500, True) for k in ("id", "filename", "alias", "model", "type", "coverage", "sha256")}
            if len(row["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in row["sha256"]):
                raise ValueError("報告指紋格式錯誤")
            reports.append(row)
        operations = obj.get("pqc_operations", [])
        allowed = {"schema", "operation", "result", "performed_at", "scope", "cryptography_version", "key_trust_basis",
                   "algorithms", "public_key_fingerprints", "private_key_storage", "profile", "plaintext_bytes",
                   "source_sha256", "envelope_sha256", "recipient_fingerprint_sha256", "recovery_validation",
                   "restored_sha256", "restored_bytes", "original_comparison", "algorithm", "file_sha256",
                   "signer_fingerprint_sha256", "signature_file_sha256", "verification_origin",
                   "source_name", "signature_name", "error_code", "error_details"}
        if not isinstance(operations, list) or len(operations) > 100:
            raise ValueError("PQC 作業紀錄格式錯誤")
        clean = []
        for record in operations:
            if (not isinstance(record, dict) or set(record) - allowed
                or record.get("schema") != "liangdun.pqc.operation/1"
                or record.get("scope") != "local_file_pqc_operations"
                or len(json.dumps(record)) > 65536):
                raise ValueError("不支援的 PQC 作業紀錄")
            for key in ('operation','result'):
                _text(record.get(key),key,180,True)
            if 'error_details' in record:
                detail_keys = {'selected_name','expected_algorithm','document_algorithm','document_schema',
                               'source_name','signature_name','expected_file_sha256','actual_file_sha256',
                               'expected_file_bytes','actual_file_bytes'}
                detail = record['error_details']
                if not isinstance(detail,dict) or set(detail)-detail_keys or any(type(v) not in (str,int) for v in detail.values()):
                    raise ValueError('PQC 錯誤診斷包含不支援欄位')
            clean.append({**record, "verification_origin": "imported_record_not_reexecuted"})
        self.cards, self.reports, self.pqc_operations, self.dirty = checked.cards, reports, clean, False
        self.vendor_bulletins = checked.vendor_bulletins

    def save(self, path):
        data = (json.dumps(self.document(), ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        if len(data) > 8_000_000:
            raise ValueError("工作區超過 8 MB，請分批保存")
        write_new(Path(path), data)
        self.dirty = False


def run_offline_analysis(path, alias, model, version, *, certificate=False, source_url=None,
                         expected_sha256=None, select_member=None):
    from ot_pqc.isolated_firmware import scan_firmware_isolated
    from ot_pqc.scanner import report, scan_certificate_file
    for value, name in ((alias, "設備代碼"), (model, "型號"), (version, "版本標籤")):
        _text(value, name, 180, True)
    observation = scan_certificate_file(Path(path)) if certificate else scan_firmware_isolated(
        Path(path), source_url=source_url or None, expected_sha256=expected_sha256 or None,
        select_member=select_member or None)
    result = report(alias, model, version, observation)
    result["desktop_context"] = {"ui_version": UI_VERSION, "engine_version": ENGINE_VERSION,
                                  "source": "local desktop offline analysis"}
    return result


def save_json(path, data):
    write_new(Path(path), (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))


def export_cards(cards):
    lines = ["# 量盾｜設備 PQC 證據卡", "", "人工登錄之證據與覆核；不是數位簽章、設備認證或整機就緒判定。", ""]
    def clean(v):
        return str(v).replace("\n", " ").replace("|", "\\|").replace("<", "&lt;").replace(">", "&gt;")
    for c in cards:
        lines += [f"## {clean(c['alias'])}｜{clean(c['model'])}", "",
                  "資料類型：" + ("合成示範，沒有實際設備" if c["kind"] == "synthetic" else "授權去識別"),
                  f"介面：{clean(c['protocol'])}；用途：{PURPOSES[c['purpose']]}",
                  f"已裝版本：{clean(c['installed'] or '未知')}",
                  f"來源：{clean(c['source_title'])} {clean(c['source_url'])}",
                  f"適用限制：{clean(c['scope'] or '待查')}", f"升級／回復：{clean(c['rollback'] or '待查')}", "",
                  "| 階段 | 狀態 | 來源 | 日期 | 覆核者 | 理由 |", "| --- | --- | --- | --- | --- | --- |"]
        for key, label in STAGES.items():
            s = c["stages"][key]
            lines.append("| " + " | ".join(map(clean, [label, STATES[s["status"]], s["ref"], s["date"], s["reviewer"], s["note"]])) + " |")
        lines += ["", "備註：" + clean(c["note"]), ""]
    return "\n".join(lines)


def export_csv(cards):
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    writer.writerow(["設備代碼", "廠牌", "型號", "已裝版本", "介面", "用途", "資料類型", "待查項目", "責任人", "追查日"])
    for c in cards:
        values = [c["alias"], c["vendor"], c["model"], c["installed"], c["protocol"], PURPOSES[c["purpose"]],
                  c["kind"], "／".join(pending(c)), c["owner"], c["due"]]
        writer.writerow(["'" + v if v.lstrip().startswith(("=", "+", "-", "@")) or v.startswith(("\t", "\r", "\n")) else v for v in values])
    return ("\ufeff" + out.getvalue()).encode("utf-8")
