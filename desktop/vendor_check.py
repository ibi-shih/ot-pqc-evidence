"""Offline, source-linked rule matching; never probes equipment or certifies PQC.

Rules are explicit operator-reviewed transcriptions of local vendor documents.
Hash/quote checks establish consistency of the supplied copy, not authenticity.
"""
from __future__ import annotations

import copy
import csv
import hashlib
import io
import json
import re
import uuid
from collections import deque
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from ot_pqc.input_snapshot import capture_input
from ot_pqc.scanner import ProbeError
from ot_pqc.safe_output import create_run_directory, write_new

SCHEMA = "liangdun.vendor-bulletin/1"
SCHEMA_V2 = "liangdun.vendor-bulletin/2"
CLAIMS = {"pqc_support": "PQC 支援聲明", "security_fix": "一般安全修正"}
LIMIT = 1_000_000
PURPOSES = {"key_establishment", "authentication", "firmware_signing", "security_remediation"}
RESULTS = {
    "needs_bulletin": "待補適用公告", "not_applicable": "公告不適用此硬體／介面",
    "conflict": "規則衝突，待覆核", "stale": "公告或現場資料待更新",
    "needs_version_evidence": "待補現場版本證據", "needs_review": "待人工覆核",
    "declared_version_match": "版本符合公告範圍，待現場驗證",
    "needs_upgrade_path": "需升級，待補升級路徑", "needs_conditions": "需升級，條件待確認",
    "upgrade_blocked": "升級條件不符", "upgrade_plan_ready": "升級規劃條件已齊，尚未升級"}
CSV_FIELDS = ["alias", "vendor", "model", "hardware", "installed", "protocol", "purpose",
              "observed_on", "collector", "owner", "due"]


class CheckError(ValueError):
    pass


def _text(value, maximum=2000, *, optional=False):
    if not isinstance(value, str) or len(value) > maximum or (not optional and not value.strip()):
        raise CheckError("必要文字缺漏或超過長度上限")
    return value


def _iso(value):
    try:
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value): raise ValueError()
        return date.fromisoformat(value)
    except ValueError as exc: raise CheckError("日期需為 YYYY-MM-DD") from exc


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _hash(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise CheckError("SHA-256 格式錯誤")
    return value


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise CheckError("JSON 有重複欄位")
        result[key] = value
    return result


def _bytes(path, limit):
    try:
        with capture_input(Path(path), file_limit=limit, buffer_limit=0, chunk_size=1024*1024) as snapshot:
            data = snapshot.stream.read(limit + 1)
            if len(data) != snapshot.size or len(data) > limit: raise CheckError("輸入快照不完整")
            return data, snapshot.sha256
    except ProbeError as exc: raise CheckError("輸入需為非空一般檔案、大小合規且快照未變更") from exc


def _json(raw):
    try:
        return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique,
                          parse_constant=lambda x: (_ for _ in ()).throw(CheckError("非法 JSON 數值")))
    except (ValueError, UnicodeError, RecursionError) as exc: raise CheckError("JSON 內容無效") from exc


def numeric_version(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,9}(?:\.\d{1,9}){0,7}", value, re.ASCII):
        raise CheckError("此規則只支援純數字點分版本；含字尾的版本需明列 exact_list 規則")
    out = [int(v) for v in value.split('.')]
    while len(out) > 1 and out[-1] == 0: out.pop()
    return tuple(out)


def _fields(obj, fields):
    if not isinstance(obj, dict) or set(obj) != set(fields.split()): raise CheckError("欄位缺漏或包含不支援欄位")


def validate_bulletin(doc):
    _fields(doc, "schema bulletin_id vendor title url published_on review_due reviewed_by reviewed_on data_kind source_file source_sha256 source_text rules")
    if doc["schema"] not in (SCHEMA, SCHEMA_V2) or doc["data_kind"] not in ("synthetic", "real_deidentified"):
        raise CheckError("不支援的公告格式或資料類型")
    for key in ("bulletin_id", "vendor", "title", "reviewed_by"): _text(doc[key], 180)
    _text(doc["url"], 2000)
    u = urlsplit(doc["url"])
    if u.scheme != "https" or not u.hostname or u.username or u.password: raise CheckError("公告來源需為無帳密的 HTTPS 網址")
    published, due, reviewed = (_iso(doc[k]) for k in ("published_on", "review_due", "reviewed_on"))
    if not published <= reviewed <= due: raise CheckError("公告發布、覆核及複查日期順序不符")
    name = _text(doc["source_file"], 180)
    if not re.fullmatch(r"[\w .-]+\.(?:txt|md)", name, re.IGNORECASE) or name.startswith('.'):
        raise CheckError("公告原文檔需為同資料夾內的 TXT／MD 檔名，不可包含路徑")
    text = _text(doc["source_text"], LIMIT)
    if len(text.encode("utf-8")) > LIMIT or _digest(text.encode("utf-8")) != _hash(doc["source_sha256"]):
        raise CheckError("公告原文 SHA-256 不符")
    if not isinstance(doc["rules"], list) or not 1 <= len(doc["rules"]) <= 30: raise CheckError("每份公告需含 1 至 30 條規則")
    ids = set()
    for rule in doc["rules"]:
        fields = "id model hardware protocol purpose algorithm version_scheme supported target_version upgrade_edges requirements quote"
        _fields(rule, fields + (" claim_type" if doc["schema"] == SCHEMA_V2 else ""))
        for k in ("id", "model", "protocol", "target_version"): _text(rule[k], 180)
        claim = rule.get("claim_type", "pqc_support")
        if claim not in CLAIMS: raise CheckError("公告聲明類型不支援")
        if claim == "security_fix":
            if rule["purpose"] != "security_remediation" or rule["algorithm"] != "":
                raise CheckError("一般安全修正需使用 security_remediation 用途，演算法欄留空；不能冒稱 PQC 支援")
        else:
            _text(rule["algorithm"], 180)
            if rule["purpose"] == "security_remediation": raise CheckError("PQC 聲明需指定密碼技術用途")
        if rule["id"] in ids: raise CheckError("公告規則代碼重複")
        ids.add(rule["id"])
        quote = _text(rule["quote"], 12000)
        if quote not in text: raise CheckError("規則引文不存在於公告原文")
        schemes = ("numeric_dotted", "exact_list", "numeric_minimum") if doc["schema"] == SCHEMA_V2 else ("numeric_dotted", "exact_list")
        if rule["purpose"] not in PURPOSES or rule["version_scheme"] not in schemes: raise CheckError("用途或版本規則不支援")
        minimum_hardware = 0 if doc["schema"] == SCHEMA_V2 else 1
        if not isinstance(rule["hardware"], list) or not minimum_hardware <= len(rule["hardware"]) <= 50: raise CheckError("硬體版次格式錯誤；未明列請使用第二版格式的空清單，核對結果保留待覆核")
        for h in rule["hardware"]:
            _text(h, 180)
            if h == "*": raise CheckError("硬體版次不能使用萬用字元")
        supported = rule["supported"]
        if not isinstance(supported, list) or not 1 <= len(supported) <= 100: raise CheckError("需明列支援版本範圍或版本清單")
        for v in supported: _text(v, 180)
        if rule["version_scheme"] == "numeric_dotted":
            if len(supported) != 2 or numeric_version(supported[0]) > numeric_version(supported[1]): raise CheckError("版本範圍順序錯誤")
            if not numeric_version(supported[0]) <= numeric_version(rule["target_version"]) <= numeric_version(supported[1]): raise CheckError("目標版本不在公告支援範圍")
        elif rule["version_scheme"] == "numeric_minimum":
            if len(supported) != 1 or numeric_version(rule["target_version"]) < numeric_version(supported[0]):
                raise CheckError("某版起及更新需僅填一個最低版本，目標版本不得低於此版本")
        elif rule["target_version"] not in supported: raise CheckError("目標版本未列為支援版本")
        edges = rule["upgrade_edges"]
        if not isinstance(edges, list) or len(edges) > 100: raise CheckError("升級路徑格式錯誤")
        for edge in edges:
            if not isinstance(edge, list) or len(edge) != 2: raise CheckError("每個升級步驟需有起點與終點")
            for v in edge:
                _text(v, 180)
                if rule["version_scheme"] != "exact_list": numeric_version(v)
        reqs = rule["requirements"]
        if not isinstance(reqs, list) or len(reqs) > 20: raise CheckError("升級條件超過上限")
        req_ids = set()
        for req in reqs:
            _fields(req, "id label quote")
            _text(req["id"], 80); _text(req["label"], 500); _text(req["quote"], 4000)
            if req["id"] in req_ids or req["quote"] not in text: raise CheckError("升級條件代碼重複或引文不符")
            req_ids.add(req["id"])
    return copy.deepcopy(doc)


def import_bulletin(path):
    raw, _ = _bytes(path, LIMIT)
    doc = _json(raw)
    if not isinstance(doc, dict) or "source_text" in doc: raise CheckError("匯入包不可內嵌取代原文；請附同資料夾 TXT／MD 原文")
    name = doc.get("source_file")
    if not isinstance(name, str) or not re.fullmatch(r"[\w .-]+\.(?:txt|md)", name, re.IGNORECASE) or name.startswith('.'):
        raise CheckError("公告原文檔名不符")
    source, digest = _bytes(Path(path).parent / name, LIMIT)
    try: text = source.decode("utf-8")
    except UnicodeError as exc: raise CheckError("公告文字原文需為 UTF-8；PDF 需先人工轉錄並覆核") from exc
    if digest != doc.get("source_sha256"): raise CheckError("公告原文雜湊不符，停止匯入")
    return validate_bulletin({**doc, "source_text": text})


def bulletin_fingerprint(doc):
    return _digest(json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii'))


def requirement_key(doc, rule, requirement, *, fingerprint=None):
    return (fingerprint or bulletin_fingerprint(doc)) + ":" + rule["id"] + ":" + requirement["id"]


def field_binding(card):
    return _digest(json.dumps([card.get(k, "") for k in
        ("alias", "vendor", "model", "hardware", "installed", "protocol", "purpose", "kind")], ensure_ascii=True).encode('ascii'))


def validate_field_evidence(value):
    if value == {}: return {}
    _fields(value, "schema csv_sha256 row observed_on collector card_binding")
    if value["schema"] != "liangdun.field-inventory-row/1" or type(value["row"]) is not int or not 2 <= value["row"] <= 201:
        raise CheckError("現場版本證據格式錯誤")
    _hash(value["csv_sha256"]); _hash(value["card_binding"]); _iso(value["observed_on"]); _text(value["collector"], 180)
    return copy.deepcopy(value)


def validate_conditions(value):
    if not isinstance(value, dict) or len(value) > 20: raise CheckError("升級條件記錄錯誤或超過上限")
    for key, row in value.items():
        _text(key, 500); _fields(row, "state reviewer reviewed_on")
        if row["state"] not in ("yes", "no", "unknown"): raise CheckError("條件狀態錯誤")
        _text(row["reviewer"], 180, optional=True); _text(row["reviewed_on"], 10, optional=True)
        if row["state"] != "unknown":
            _text(row["reviewer"], 180); _iso(row["reviewed_on"])
    return copy.deepcopy(value)


def inventory_cards(path, *, kind="real_deidentified", today=None):
    from .model import new_card
    today = today or date.today()
    raw, digest = _bytes(path, LIMIT)
    try: rows = list(csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline='')))
    except (UnicodeError, csv.Error) as exc: raise CheckError("設備清單需為 UTF-8 CSV") from exc
    if not rows or rows[0] != CSV_FIELDS or not 1 <= len(rows)-1 <= 200: raise CheckError("CSV 標頭不符或設備數不在 1 至 200 筆")
    cards, seen = [], set()
    for i, row in enumerate(rows[1:], 2):
        if len(row) != len(CSV_FIELDS): raise CheckError(f"CSV 第 {i} 列欄位數不符")
        values = dict(zip(CSV_FIELDS, (v.strip() for v in row)))
        if _iso(values['observed_on']) > today: raise CheckError(f"CSV 第 {i} 列觀察日期在未來")
        _text(values['collector'], 180)
        card = new_card(**{k:v for k,v in values.items() if k not in ('observed_on','collector')}, kind=kind)
        # Missing field data is a finding, never a reason to invent a value.
        identity = (card['alias'], card['protocol'], card['purpose'])
        if identity in seen: raise CheckError("CSV 含重複設備、介面及用途")
        seen.add(identity)
        card['field_evidence'] = {'schema':'liangdun.field-inventory-row/1','csv_sha256':digest,'row':i,
            'observed_on':values['observed_on'],'collector':values['collector'],'card_binding':field_binding(card)}
        cards.append(card)
    return cards


def _normal(value):
    return value.strip().casefold()


def matching_rules(card, bulletins):
    return [(doc, rule) for doc in bulletins if _normal(card['vendor']) == _normal(doc['vendor'])
            for rule in doc['rules'] if _normal(card['model']) == _normal(rule['model'])]


def applicable_rules(card, bulletins):
    return [(d, r) for d,r in matching_rules(card, bulletins)
            if _normal(card['hardware']) in [_normal(h) for h in r['hardware']]
            and _normal(card['protocol']) == _normal(r['protocol']) and card['purpose'] == r['purpose']]


def _version(rule, value):
    return value if rule['version_scheme'] == 'exact_list' else numeric_version(value)


def version_supported(rule, value):
    version = _version(rule, value)
    if rule['version_scheme'] == 'numeric_minimum':
        return version >= numeric_version(rule['supported'][0])
    if rule['version_scheme'] == 'numeric_dotted':
        return numeric_version(rule['supported'][0]) <= version <= numeric_version(rule['supported'][1])
    return value in rule['supported']


def upgrade_path(rule, current):
    start, goal = _version(rule, current), _version(rule, rule['target_version'])
    queue = deque([(start, [current])]); seen = {start}
    while queue:
        here, route = queue.popleft()
        if here == goal: return route
        for a,b in rule['upgrade_edges']:
            dest = _version(rule, b)
            if _version(rule, a) == here and dest not in seen:
                seen.add(dest); queue.append((dest, route+[b]))
    return []


def check_card(card, bulletins, *, today=None):
    today = today or date.today()
    result = {'schema':'liangdun.device-check/1','asset_id':card['alias'], 'card_id':card['id'],
              'checked_on':today.isoformat(),'card_binding':field_binding(card),
              'data_kind':card['kind'], 'scope':'supplied local vendor and field records; not live equipment verification',
              'device_pqc_verified':False, 'claim_type':'not_determined',
              'source_authenticity':'operator_provided_not_automatically_authenticated',
              'findings':[], 'requirements':[], 'upgrade_path':[]}
    def finish(status, reason):
        result.update(status=status, label=RESULTS[status]); result['findings'].append(reason); return result
    candidates = matching_rules(card, bulletins)
    if not candidates: return finish('needs_bulletin', '找不到同廠牌與精確型號的公告規則。')
    result['candidate_sources'] = [{'bulletin_id':d['bulletin_id'], 'rule_id':r['id'],
        'claim_type':r.get('claim_type','pqc_support'), 'quote':r['quote'],
        'source_sha256':d['source_sha256'], 'url':d['url']} for d,r in candidates]
    if not card['hardware'] or not card['protocol']: return finish('needs_review', '缺少硬體版次或指定介面，不能選定適用規則。')
    if any(not r['hardware'] and _normal(card['protocol']) == _normal(r['protocol']) and card['purpose'] == r['purpose'] for d,r in candidates):
        return finish('needs_review', '公告尚未明列或確認硬體版次適用性；不以空清單當成全部硬體皆適用。')
    exact = applicable_rules(card, bulletins)
    if not exact: return finish('not_applicable', '已匯入公告明列的硬體版次、介面或用途不符；未判定設備不具備 PQC。')
    if len(exact) != 1: return finish('conflict', '有多筆同時適用的規則，請移除舊包或覆核衝突，程式不自行選一筆。')
    doc, rule = exact[0]
    package_hash = bulletin_fingerprint(doc)
    result['source'] = {k:doc[k] for k in ('bulletin_id','title','url','published_on','review_due','reviewed_by','reviewed_on','source_sha256','source_file','data_kind')}
    result['source'].update(rule_id=rule['id'], quote=rule['quote'], bulletin_sha256=package_hash)
    result.update(algorithm=rule['algorithm'], target_version=rule['target_version'], installed_version=card['installed'],
                  claim_type=rule.get('claim_type','pqc_support'), version_scheme=rule['version_scheme'], supported=rule['supported'])
    if card['kind'] != doc['data_kind']: return finish('needs_review', '合成公告與實際設備資料不得混用為通過證據。')
    if not _iso(doc['reviewed_on']) <= today <= _iso(doc['review_due']): return finish('stale', '公告已過複查日，或覆核日期在未來。')
    field = card.get('field_evidence', {})
    if not card['installed']: return finish('needs_version_evidence', '現場已裝版本尚未取得；不能進行版本比較。')
    if not field or field.get('card_binding') != field_binding(card): return finish('needs_version_evidence', '已裝版本只有人工欄位或設備資料已變更；請匯入對應現場版本清單。')
    result['field_evidence'] = field
    age = (today - _iso(field['observed_on'])).days
    if age < 0 or age > 30: return finish('stale', '現場版本資料超過 30 天或日期在未來，請重新取得清單。')
    try:
        supported = version_supported(rule, card['installed'])
        route = upgrade_path(rule, card['installed'])
    except CheckError: return finish('needs_review', '現場版本格式不符原廠明列的比較規則；未以字串大小推測。')
    if supported:
        note = '一般安全修正的版本條件符合；不代表設備支援或已啟用 PQC。' if result['claim_type']=='security_fix' else '匯入的現場版本符合這份公告規則；仍需核對設定、對端與現場協商。'
        return finish('declared_version_match', note)
    result['upgrade_path'] = route
    if not route: return finish('needs_upgrade_path', '目前版本不在公告支援範圍；公告未明列從此版本到目標版的完整升級路徑。')
    for req in rule['requirements']:
        key = requirement_key(doc,rule,req,fingerprint=package_hash)
        recorded = card.get('conditions', {}).get(key, {})
        state = recorded.get('state', 'unknown')
        if state != 'unknown':
            try: valid = bool(recorded.get('reviewer')) and 0 <= (today-_iso(recorded.get('reviewed_on'))).days <= 30
            except CheckError: valid = False
            if not valid: state = 'unknown'
        result['requirements'].append({'label':req['label'],'quote':req['quote'],'state':state,
                                       'record':recorded, 'key':key})
    if any(r['state']=='no' for r in result['requirements']): return finish('upgrade_blocked', '至少一項已覆核的原廠升級條件不符。')
    if not result['requirements'] or any(r['state']!='yes' for r in result['requirements']):
        return finish('needs_conditions', '升級路徑已找到，但條件尚未完整覆核；未列條件也需人工確認。')
    return finish('upgrade_plan_ready', '原廠明列路徑及條件資料已齊；尚未執行設備升級或證明 PQC 已啟用。')


def export_checks(workspace, *, today=None):
    return {'schema':'liangdun.device-check-batch/1', 'generated_at':datetime.now(timezone.utc).isoformat(),
            'scope':'offline supplied records comparison; not automatic equipment upgrade',
            'results':[check_card(c,workspace.vendor_bulletins,today=today) for c in workspace.cards]}


def template_files(parent, *, today=None):
    """Synthetic examples only; never ship invented real-vendor support claims."""
    today = today or date.today()
    folder = Path(parent)/('量盾_公告與設備範本_'+uuid.uuid4().hex[:10]); create_run_directory(folder)
    text = ('SYNTHETIC EXAMPLE ONLY — NOT A REAL VENDOR ANNOUNCEMENT.\n'
            'FixtureVendor LabBox hardware H1, TLS 1.3 key establishment: ML-KEM-768 declared for 2.0 to 2.9.\n'
            'Upgrade 1.0 -> 1.5 -> 2.0. Configuration backup is required. Maintenance window is required.\n')
    doc = {'schema':SCHEMA,'bulletin_id':'SYNTHETIC-001','vendor':'FixtureVendor','title':'合成公告格式範例，非實際原廠公告',
           'url':'https://vendor.example.invalid/synthetic-only','published_on':today.isoformat(),
           'review_due':date(today.year+1,today.month,min(today.day,28)).isoformat(),
           'reviewed_by':'synthetic-fixture-generator','reviewed_on':today.isoformat(),'data_kind':'synthetic',
           'source_file':'synthetic-bulletin.txt','source_sha256':_digest(text.encode()),
           'rules':[{'id':'TLS-H1','model':'LabBox','hardware':['H1'],'protocol':'TLS 1.3','purpose':'key_establishment',
                     'algorithm':'ML-KEM-768','version_scheme':'numeric_dotted','supported':['2.0','2.9'],
                     'target_version':'2.0','upgrade_edges':[['1.0','1.5'],['1.5','2.0']],
                     'requirements':[{'id':'backup','label':'設定已備份','quote':'Configuration backup is required.'},
                                     {'id':'maintenance','label':'維護時段已核准','quote':'Maintenance window is required.'}],
                     'quote':text.splitlines()[1]}]}
    csv_out = io.StringIO(newline=''); writer = csv.writer(csv_out); writer.writerow(CSV_FIELDS)
    writer.writerow(['SYNTHETIC-001','FixtureVendor','LabBox','H1','1.0','TLS 1.3','key_establishment',today.isoformat(),'synthetic-fixture-generator','',''])
    files = {'synthetic-bulletin.txt':text.encode(), 'synthetic-rules.json':json.dumps(doc,ensure_ascii=False,indent=2).encode(),
             'synthetic-inventory.csv':('\ufeff'+csv_out.getvalue()).encode(),
             'README.txt':('此資料夾全是合成示範，不是原廠支援證據。\n先匯入規則 JSON，再以「合成示範」匯入 CSV。\n'
                '真實公告請保存 UTF-8 TXT／MD 原文及來源網址、日期、SHA-256；人工轉錄與覆核規則後再匯入。\n'
                'PDF、掃描圖片與自由文字不會自動轉成可信規則；不會連線原廠或現場設備。\n').encode()}
    safety_text = ('SYNTHETIC EXAMPLE ONLY — NOT A REAL VENDOR ANNOUNCEMENT.\n'
                   'FixtureVendor LabBox hardware H1, SSH security correction: 3.17 and later.\n')
    safety = copy.deepcopy(doc)
    safety.update(schema=SCHEMA_V2,bulletin_id='SYNTHETIC-SSH',title='合成一般安全修正範例，非 PQC 聲明',
                  source_file='synthetic-security-bulletin.txt',source_sha256=_digest(safety_text.encode()))
    safety['rules'] = [{'id':'SSH-H1','model':'LabBox','hardware':['H1'],'protocol':'SSH',
        'purpose':'security_remediation','algorithm':'','claim_type':'security_fix',
        'version_scheme':'numeric_minimum','supported':['3.17'],'target_version':'3.17',
        'upgrade_edges':[],'requirements':[],'quote':safety_text.splitlines()[1]}]
    safety_csv = io.StringIO(newline=''); safety_writer=csv.writer(safety_csv); safety_writer.writerow(CSV_FIELDS)
    safety_writer.writerow(['SYNTHETIC-SSH','FixtureVendor','LabBox','H1','3.17','SSH','security_remediation',
                           today.isoformat(),'synthetic-fixture-generator','',''])
    files.update({'synthetic-security-bulletin.txt':safety_text.encode(),
        'synthetic-security-rules.json':json.dumps(safety,ensure_ascii=False,indent=2).encode(),
        'synthetic-security-inventory.csv':('\ufeff'+safety_csv.getvalue()).encode()})
    files['README.txt'] += ('另含 synthetic-security-* 三檔：第二版格式、一般 SSH 安全修正及某版起及更新的範例；未宣告 PQC。\n').encode()
    for name, data in files.items(): write_new(folder/name,data)
    return folder
