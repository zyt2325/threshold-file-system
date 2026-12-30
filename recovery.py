"""多人恢复会话：临时收集份额、跟踪门限进度并生成不含秘密的恢复记录单。"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from locks import file_lock
from storage import DATA_ROOT, now_text, read_json, write_json

SESSION_ROOT = DATA_ROOT / 'sessions'
SESSION_ID_RE = re.compile(r'[A-Za-z0-9_-]{20,64}')


def session_dir(session_id: str) -> Path:
    if not SESSION_ID_RE.fullmatch(session_id):
        raise ValueError('无效恢复会话编号。')
    return SESSION_ROOT / session_id


def create_recovery_session(task: dict, ttl_minutes: int = 30) -> dict:
    """创建可供不同持有人独立提交份额的临时会话。"""
    if not 5 <= ttl_minutes <= 1440:
        raise ValueError('恢复会话有效期须为 5 分钟至 24 小时。')
    session_id = secrets.token_urlsafe(18)
    created = datetime.now().astimezone()
    session = {
        'id': session_id,
        'task_id': task['id'],
        'created_at': created.isoformat(timespec='seconds'),
        'expires_at': (created + timedelta(minutes=ttl_minutes)).isoformat(timespec='seconds'),
        'status': 'collecting',
        'submissions': [],
        'download_ready': False,
        'recovery_record': None,
    }
    with file_lock(DATA_ROOT):
        folder = session_dir(session_id)
        folder.mkdir(parents=True, exist_ok=False)
        write_json(folder / 'session.json', session)
    return session


def save_recovery_session(session: dict) -> None:
    with file_lock(DATA_ROOT):
        write_json(session_dir(session['id']) / 'session.json', session)


def clear_sensitive_material(session: dict) -> None:
    """删除临时份额和恢复明文，只保留不含份额值的会话及审计记录。"""
    with file_lock(DATA_ROOT):
        folder = session_dir(session['id'])
        for path in folder.glob('share_*.json'):
            path.unlink(missing_ok=True)
        (folder / 'recovered.bin').unlink(missing_ok=True)
        session['download_ready'] = False


def load_recovery_session(session_id: str) -> dict:
    with file_lock(DATA_ROOT):
        session = read_json(session_dir(session_id) / 'session.json')
        expires = datetime.fromisoformat(session['expires_at'])
        if datetime.now().astimezone() > expires and session['status'] != 'completed':
            session['status'] = 'expired'
            clear_sensitive_material(session)
            write_json(session_dir(session_id) / 'session.json', session)
        return session


def store_submission(session: dict, share, packet: dict, fingerprint: str) -> None:
    """保存一份已经验签的临时份额；会话结束或到期后由系统清除。"""
    with file_lock(DATA_ROOT):
        if session['status'] != 'collecting':
            raise ValueError('当前会话已结束收集，不能继续提交份额。')
        if any(item['x'] == share.x for item in session['submissions']):
            raise ValueError(f'编号 {share.x} 的份额已经由其他提交记录收录。')
        filename = f'share_{share.x:02d}.json'
        write_json(session_dir(session['id']) / filename, packet)
        session['submissions'].append({
            'x': share.x,
            'file': filename,
            'fingerprint': fingerprint,
            'submitted_at': now_text(),
        })
        write_json(session_dir(session['id']) / 'session.json', session)


def submitted_packets(session: dict) -> list[dict]:
    packets = []
    with file_lock(DATA_ROOT):
        for item in sorted(session['submissions'], key=lambda value: value['x']):
            path = session_dir(session['id']) / item['file']
            packets.append(read_json(path))
    return packets


def make_recovery_record(session: dict, task: dict) -> dict:
    """生成恢复记录单。哈希只用于检查记录是否变化，不冒充第三方签名。"""
    with file_lock(DATA_ROOT):
        record = {
            'record_id': uuid.uuid4().hex,
            'task_id': task['id'],
            'original_name': task['original_name'],
            'original_sha256': task['sha256'],
            'threshold': task['threshold'],
            'total': task['total'],
            'session_created_at': session['created_at'],
            'completed_at': now_text(),
            'result': '门限满足，份额验签、Feldman 承诺校验、AES-GCM 认证及恢复文件摘要核对均通过',
            'submitted_shares': [
                {
                    'x': item['x'],
                    'fingerprint': item['fingerprint'],
                    'submitted_at': item['submitted_at'],
                }
                for item in session['submissions']
            ],
            'note': '本记录不包含份额纵坐标、文件密钥或明文。证据哈希用于检查记录内容是否被修改，不代表第三方签名。',
        }
        canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
        record['evidence_sha256'] = hashlib.sha256(canonical).hexdigest()
        session['recovery_record'] = record
        session['status'] = 'ready'
        write_json(session_dir(session['id']) / 'session.json', session)
        write_json(session_dir(session['id']) / 'recovery_record.json', record)
        return record


__all__ = [
    'create_recovery_session', 'load_recovery_session', 'save_recovery_session',
    'store_submission', 'submitted_packets', 'make_recovery_record',
    'clear_sensitive_material', 'session_dir',
]