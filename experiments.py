"""可复现安全实验与性能测试；所有结果均由真实算法执行产生。"""
from __future__ import annotations

import json
import platform
import secrets
import statistics
import time
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag

from crypto_core import (
    commitment_matches_secret,
    decrypt_file,
    encrypt_file,
    generate_file_key,
    generate_signing_keypair,
    recover_secret,
    sign_payload,
    split_secret,
    split_secret_with_commitments,
    verify_payload,
    verify_share_commitment,
    SharingError,
)


def timed(function, *args):
    start = time.perf_counter()
    value = function(*args)
    return value, (time.perf_counter() - start) * 1000


def run_security_experiments() -> dict:
    tests = []

    def record(number, name, expectation, passed, actual, elapsed):
        tests.append({
            'number': number,
            'name': name,
            'expectation': expectation,
            'actual': actual,
            'elapsed_ms': round(elapsed, 4),
            'passed': bool(passed),
        })

    # 1. 正常门限恢复与 AES-GCM 解密。
    start = time.perf_counter()
    key = generate_file_key()
    shares = split_secret(key, 3, 5)
    recovered = recover_secret([shares[2], shares[0], shares[4]], 3)
    plaintext = b'Course design: multi-party file protection.\n' * 8
    nonce, ciphertext = encrypt_file(key, plaintext, b'experiment-1')
    decoded = decrypt_file(recovered, nonce, ciphertext, b'experiment-1')
    elapsed = (time.perf_counter() - start) * 1000
    record(1, '任意三份正确份额恢复', '密钥与原文均一致', recovered == key and decoded == plaintext,
           f'恢复密钥一致；解密原文 {len(decoded)} 字节一致', elapsed)

    # 2. 少于门限的份额必须被明确拒绝。
    start = time.perf_counter()
    try:
        recover_secret(shares[:2], 3)
        actual = '错误地返回了密钥'
        passed = False
    except SharingError as exc:
        actual = str(exc)
        passed = True
    record(2, '仅提供两份份额（低于门限）', '拒绝恢复', passed, actual,
           (time.perf_counter() - start) * 1000)

    # 3. 修改份额 y 值后，原 Ed25519 签名不再有效。
    signing_key, public_key = generate_signing_keypair()
    payload = {
        'task_id': 'experiment03', 'threshold': 3, 'total': 5,
        'x': shares[0].x, 'y': f'{shares[0].y:064x}',
    }
    signature = sign_payload(payload, signing_key)
    tampered = dict(payload)
    original_y = tampered['y']
    tampered['y'] = ('0' if original_y[0] != '0' else '1') + original_y[1:]
    start = time.perf_counter()
    verified = verify_payload(tampered, signature, public_key)
    record(3, '份额内容被修改', '签名验证失败', not verified,
           'Ed25519 验签失败，份额已拦截' if not verified else '验签错误通过',
           (time.perf_counter() - start) * 1000)

    # 4. 同一横坐标重复提交，不能冒充两个持有人。
    start = time.perf_counter()
    try:
        recover_secret([shares[0], shares[0], shares[1]], 3)
        actual = '重复份额被错误接受'
        passed = False
    except SharingError as exc:
        actual = str(exc)
        passed = True
    record(4, '重复提交同一编号份额', '识别重复并拒绝', passed, actual,
           (time.perf_counter() - start) * 1000)

    # 5. 翻转密文首字节，即使密钥正确也不能通过认证标签校验。
    tampered_ciphertext = bytearray(ciphertext)
    tampered_ciphertext[0] ^= 0x01
    start = time.perf_counter()
    try:
        decrypt_file(key, nonce, bytes(tampered_ciphertext), b'experiment-1')
        actual = '错误地返回了明文'
        passed = False
    except InvalidTag:
        actual = 'AES-GCM 抛出 InvalidTag，未返回明文'
        passed = True
    record(5, '密文被篡改', '认证失败且不输出明文', passed, actual,
           (time.perf_counter() - start) * 1000)

    # 6. 错误密钥同样无法通过 GCM 完整性校验。
    wrong_key = generate_file_key()
    while wrong_key == key:
        wrong_key = generate_file_key()
    start = time.perf_counter()
    try:
        decrypt_file(wrong_key, nonce, ciphertext, b'experiment-1')
        actual = '错误密钥意外解密成功'
        passed = False
    except InvalidTag:
        actual = 'AES-GCM 抛出 InvalidTag，解密被拒绝'
        passed = True
    record(6, '使用错误文件密钥', '解密失败', passed, actual,
           (time.perf_counter() - start) * 1000)

    # 7. 正常份额应通过 Feldman 承诺校验：g^y = ∏ C_j^{x^j} (mod P)。
    vss_key = generate_file_key()
    vss_shares, vss_commitments = split_secret_with_commitments(vss_key, 3, 5)
    start = time.perf_counter()
    checks = [verify_share_commitment(vss_commitments, share) for share in vss_shares]
    elapsed = (time.perf_counter() - start) * 1000
    record(7, '正常份额通过 Feldman 承诺校验', '5 份全部通过', all(checks),
           f'{sum(checks)}/5 份份额满足 g^y = ∏C_j^(x^j) (mod P)', elapsed)

    # 8. 恶意分发者：公开多项式 A 的承诺，却用另一条多项式 B 生成份额。
    other_shares, _ = split_secret_with_commitments(generate_file_key(), 3, 5)
    start = time.perf_counter()
    rejected = [verify_share_commitment(vss_commitments, share) for share in other_shares]
    elapsed = (time.perf_counter() - start) * 1000
    record(8, '恶意分发者发出另一条多项式的份额', 'Feldman 承诺校验拒绝', not any(rejected),
           f'来自另一条多项式的 5 份份额均未通过承诺校验' if not any(rejected)
           else f'{sum(rejected)}/5 份被错误接受',
           elapsed)

    # 9. 把两条多项式的份额拼在一起恢复：插值得到的密钥不等于承诺 C0 绑定的常数项。
    mixed_shares = [vss_shares[0], vss_shares[1], other_shares[2]]
    start = time.perf_counter()
    wrong_key = recover_secret(mixed_shares, 3)
    matches_commitment = commitment_matches_secret(vss_commitments[0], wrong_key)
    elapsed = (time.perf_counter() - start) * 1000
    record(9, '跨多项式拼接份额恢复', '恢复密钥与承诺 C0 不符并被识别',
           wrong_key != vss_key and not matches_commitment,
           '插值得到的密钥与 C0 不一致，承诺核对拦截' if not matches_commitment else '错误密钥意外通过承诺核对',
           elapsed)

    sharing_performance = []
    for threshold, total in [(2, 3), (3, 5), (4, 7), (5, 9), (6, 10)]:
        split_times = []
        recover_times = []
        for _ in range(15):
            sample_key = generate_file_key()
            sample_shares, elapsed = timed(split_secret, sample_key, threshold, total)
            split_times.append(elapsed)
            _, elapsed = timed(recover_secret, sample_shares[:threshold], threshold)
            recover_times.append(elapsed)
        sharing_performance.append({
            'threshold': threshold,
            'total': total,
            'scheme': f'({threshold}, {total})',
            'split_avg_ms': round(statistics.mean(split_times), 4),
            'recover_avg_ms': round(statistics.mean(recover_times), 4),
            'repeats': 15,
        })

    file_performance = []
    for size in [1024, 64 * 1024, 256 * 1024, 1024 * 1024]:
        data = secrets.token_bytes(size)
        sample_key = generate_file_key()
        encrypt_times = []
        decrypt_times = []
        for _ in range(10):
            (sample_nonce, sample_ciphertext), elapsed = timed(
                encrypt_file, sample_key, data, b'performance'
            )
            encrypt_times.append(elapsed)
            _, elapsed = timed(
                decrypt_file, sample_key, sample_nonce, sample_ciphertext, b'performance'
            )
            decrypt_times.append(elapsed)
        file_performance.append({
            'bytes': size,
            'size_label': f'{size // 1024} KiB',
            'encrypt_avg_ms': round(statistics.mean(encrypt_times), 4),
            'decrypt_avg_ms': round(statistics.mean(decrypt_times), 4),
            'repeats': 10,
        })

    return {
        'title': '可验证门限秘密共享系统安全实验',
        'timestamp': datetime.now().astimezone().isoformat(timespec='seconds'),
        'environment': {
            'python': platform.python_version(),
            'system': platform.system(),
            'architecture': platform.machine(),
        },
        'tests': tests,
        'passed_count': sum(test['passed'] for test in tests),
        'all_passed': all(test['passed'] for test in tests),
        'sharing_performance': sharing_performance,
        'file_performance': file_performance,
    }


def save_results(results: dict) -> Path:
    output = Path(__file__).resolve().parent.parent / '实验结果' / '安全实验结果.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')
    return output


if __name__ == '__main__':
    result = run_security_experiments()
    path = save_results(result)
    print(f"实验完成：{result['passed_count']}/{len(result['tests'])} 项通过；结果保存至 {path}")
