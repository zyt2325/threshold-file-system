"""本地原型系统的数据持久化：任务元数据、密文、签名份额和操作日志。"""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime
from pathlib import Path

from crypto_core import (
    FIELD_PRIME,
    VSS_GENERATOR,
    VSS_MODULUS,
    Share,
    encrypt_file,
    generate_file_key,
    generate_signing_keypair,
    public_key_fingerprint,
    share_fingerprint,
    sign_payload,
    split_secret_with_commitments,
)
from locks import file_lock

DATA_ROOT = Path(os.environ.get('THRESHOLD_DATA_ROOT', str(Path(__file__).resolve().parent / 'data'))).resolve()
TASK_ROOT = DATA_ROOT / 'tasks'


def now_text() -> str:
    return datetime.now().astimezone().isoformat(timespec='seconds')


def safe_original_name(name: str) -> str:
    """只保留文件名部分，防止上传路径穿越。"""
    cleaned = Path(name or '未命名文件.bin').name.replace('\x00', '').strip()
    return cleaned[:120] or '未命名文件.bin'


def write_json(path: Path, value: dict | list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8'
    )
    os.replace(temporary, path)


def read_json(path: Path) -> dict | list:
    return json.loads(path.read_text(encoding='utf-8'))


def task_dir(task_id: str) -> Path:
    # 任务编号由服务端生成；此处再次限制字符，避免被构造成路径。
    # 兼容早期12位演示任务；新任务使用128位随机编号，降低公开部署时被枚举的风险。
    if not task_id.isalnum() or len(task_id) not in (12, 32):
        raise ValueError('无效任务编号。')
    return TASK_ROOT / task_id


def load_task(task_id: str) -> dict:
    return read_json(task_dir(task_id) / 'task.json')


def save_task(task: dict) -> None:
    with file_lock(DATA_ROOT):
        write_json(task_dir(task['id']) / 'task.json', task)


def add_log(task: dict, action: str, result: str, detail: str) -> None:
    """在数据目录锁内追加一条操作日志并保存任务。"""
    with file_lock(DATA_ROOT):
        task.setdefault('logs', []).append({
            'time': now_text(), 'action': action, 'result': result, 'detail': detail,
        })
        write_json(task_dir(task['id']) / 'task.json', task)


def associated_data(task: dict) -> bytes:
    """把密文绑定到任务编号和原文件摘要，防止跨任务替换。"""
    return f"{task['id']}:{task['sha256']}".encode('ascii')


def create_task(original_name: str, plaintext: bytes, threshold: int, total: int) -> tuple[dict, list[dict]]:
    """加密上传文件、生成签名份额与 Feldman 承诺；原始明文不写入磁盘。"""
    task_id = uuid.uuid4().hex
    original_name = safe_original_name(original_name)
    file_key = generate_file_key()
    shares, commitments = split_secret_with_commitments(file_key, threshold, total)
    digest = hashlib.sha256(plaintext).hexdigest()
    created_at = now_text()

    with file_lock(DATA_ROOT):
        folder = task_dir(task_id)
        folder.mkdir(parents=True, exist_ok=False)

        task = {
            'id': task_id,
            'original_name': original_name,
            'original_size': len(plaintext),
            'sha256': digest,
            'threshold': threshold,
            'total': total,
            'created_at': created_at,
            'cipher_file': 'ciphertext.bin',
            'recovered_ready': False,
            'logs': [],
            # Feldman 承诺 C_j = g^{a_j} mod P，用于验证份额来自同一条多项式。
            'feldman_commitments': commitments,
            'vss_group': {
                'modulus': format(VSS_MODULUS, 'x'),
                'generator': format(VSS_GENERATOR, 'x'),
                'order': format(FIELD_PRIME, 'x'),
            },
        }
        nonce, ciphertext = encrypt_file(file_key, plaintext, associated_data(task))
        task['nonce'] = nonce.hex()

        signing_key, public_key_b64 = generate_signing_keypair()
        task['share_public_key'] = public_key_b64
        task['public_key_fingerprint'] = public_key_fingerprint(public_key_b64)
        (folder / task['cipher_file']).write_bytes(ciphertext)

        packets = []
        share_summaries = []
        for share in shares:
            payload = {
                'version': 1,
                'scheme': 'Shamir-over-secp256k1-prime-field',
                'task_id': task_id,
                'threshold': threshold,
                'total': total,
                'x': share.x,
                'y': f'{share.y:064x}',
                'file_sha256': digest,
                'created_at': created_at,
            }
            packet = {
                'payload': payload,
                'signature': sign_payload(payload, signing_key),
                'signature_algorithm': 'Ed25519',
            }
            filename = f'share_{share.x:02d}.json'
            write_json(folder / filename, packet)
            fingerprint = share_fingerprint(payload)
            share_summaries.append({
                'x': share.x, 'file': filename, 'fingerprint': fingerprint,
            })
            packets.append(packet)

        task['shares'] = share_summaries
        task['logs'] = [{
            'time': created_at,
            'action': '创建保护任务',
            'result': '成功',
            'detail': f'文件已加密，密钥按（{threshold}，{total}）门限拆分，生成 {threshold} 项 Feldman 承诺并完成份额签名。',
        }]
        write_json(folder / 'task.json', task)
    # 任务级签名私钥不再保存；后续验签只需要公钥。
    return task, packets


def list_tasks() -> list[dict]:
    if not TASK_ROOT.exists():
        return []
    tasks = []
    for path in TASK_ROOT.iterdir():
        metadata = path / 'task.json'
        if path.is_dir() and metadata.exists():
            try:
                tasks.append(read_json(metadata))
            except (OSError, ValueError):
                continue
    return sorted(tasks, key=lambda item: item['created_at'], reverse=True)


def load_packet(task_id: str, filename: str) -> dict:
    if not filename.startswith('share_') or not filename.endswith('.json'):
        raise ValueError('无效份额文件名。')
    return read_json(task_dir(task_id) / filename)


def packet_to_share(packet: dict) -> Share:
    payload = packet['payload']
    return Share(x=int(payload['x']), y=int(payload['y'], 16))


def task_stats() -> dict:
    tasks = list_tasks()
    return {
        'tasks': len(tasks),
        'shares': sum(item['total'] for item in tasks),
        'recoveries': sum(
            1 for item in tasks for log in item.get('logs', [])
            if log['action'] in ('协同恢复', '多人协同恢复') and log['result'] == '成功'
        ),
    }


__all__ = [
    'DATA_ROOT', 'TASK_ROOT', 'Share', 'create_task', 'list_tasks', 'load_task',
    'save_task', 'add_log', 'associated_data', 'task_dir', 'load_packet',
    'packet_to_share', 'task_stats', 'read_json', 'write_json', 'now_text',
    'file_lock',
]