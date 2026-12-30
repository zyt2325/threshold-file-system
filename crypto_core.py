"""密码学核心：Shamir 门限秘密共享、份额签名和 AES-GCM 文件保护。"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Iterable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization

# secp256k1 使用的 256 位素数。所有多项式运算均在该有限域内完成。
FIELD_PRIME = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
KEY_BYTES = 32

# Feldman 可验证秘密共享使用的循环群：模 VSS_MODULUS 的乘法子群，子群阶为 FIELD_PRIME。
# VSS_MODULUS = 4 * FIELD_PRIME + 1（素数）；VSS_GENERATOR 是由 SHA-512 派生的 h 取 4 次方得到，
# 满足 g≠1 且 g^p ≡ 1 (mod P)，因此 g 的阶恰好为 p。这里只做模幂运算，不涉及椭圆曲线点运算。
VSS_MODULUS = 0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBFFFFF0BD
VSS_GENERATOR = 0x21075982DE2A370222515CAC6E6774FCF5C0C9451E58FB09583C6E07D612F0C9E


class SharingError(ValueError):
    """秘密共享输入或恢复条件不满足。"""


@dataclass(frozen=True)
class Share:
    """Shamir 份额，x 是横坐标，y 是多项式在 x 处的值。"""

    x: int
    y: int


def generate_file_key() -> bytes:
    """生成小于有限域素数的 256 位随机 AES 密钥，排除零值。"""
    while True:
        value = secrets.randbelow(FIELD_PRIME)
        if value:
            return value.to_bytes(KEY_BYTES, 'big')


def split_secret_with_commitments(
    secret: bytes, threshold: int, total: int
) -> tuple[list[Share], list[str]]:
    """将秘密拆为 total 份，同时生成 Feldman 承诺 C_j = g^{a_j} mod P。

    Feldman 承诺把多项式每个系数（含常数项即秘密）映射成群元素。任何持有人都可以用
    g^y = ∏ C_j^{x^j} (mod P) 检查自己的份额是否落在分发性公开的同一条多项式上，
    不需要知道秘密本身，也不需要接触其他份额。
    """
    if len(secret) != KEY_BYTES:
        raise SharingError('文件密钥必须为 32 字节。')
    if not isinstance(threshold, int) or not isinstance(total, int):
        raise SharingError('门限和总份额必须为整数。')
    if threshold < 2 or total > 255 or threshold > total:
        raise SharingError('参数须满足 2 ≤ t ≤ n ≤ 255。')

    secret_int = int.from_bytes(secret, 'big')
    if not 0 < secret_int < FIELD_PRIME:
        raise SharingError('秘密超出当前有限域范围。')

    # 最高次系数不能为 0，确保多项式次数恰好为 t-1。
    coefficients = [secret_int]
    coefficients.extend(secrets.randbelow(FIELD_PRIME) for _ in range(threshold - 2))
    coefficients.append(1 + secrets.randbelow(FIELD_PRIME - 1))

    shares = []
    for x in range(1, total + 1):
        # Horner 法求值，减少大整数乘法次数。
        y = 0
        for coefficient in reversed(coefficients):
            y = (y * x + coefficient) % FIELD_PRIME
        shares.append(Share(x=x, y=y))

    commitments = [f'{pow(VSS_GENERATOR, coefficient, VSS_MODULUS):x}' for coefficient in coefficients]
    return shares, commitments


def split_secret(secret: bytes, threshold: int, total: int) -> list[Share]:
    """将秘密拆为 total 份，任意 threshold 份可以恢复。"""
    shares, _ = split_secret_with_commitments(secret, threshold, total)
    return shares


def verify_share_commitment(commitments: Iterable[str], share: Share) -> bool:
    """Feldman 校验：检查 g^y 是否等于 ∏ C_j^{x^j} (mod P)。

    返回 False 说明该份额不属于承诺对应的多项式（例如恶意分发者发出了另一条
    多项式的份额），或者承诺、份额数值格式不合法。
    """
    try:
        if not 0 < share.x < FIELD_PRIME or not 0 <= share.y < FIELD_PRIME:
            return False
        left = pow(VSS_GENERATOR, share.y, VSS_MODULUS)
        right = 1
        power = 1  # x^j mod p，指数按群阶 p 取模
        for item in commitments:
            coefficient = int(item, 16)
            if not 1 <= coefficient < VSS_MODULUS:
                return False
            right = right * pow(coefficient, power, VSS_MODULUS) % VSS_MODULUS
            power = power * share.x % FIELD_PRIME
        return left == right
    except (TypeError, ValueError):
        return False


def commitment_matches_secret(commitment: str, secret: bytes) -> bool:
    """核对恢复出的密钥是否等于承诺 C_0 绑定的常数项。"""
    try:
        if len(secret) != KEY_BYTES:
            return False
        expected = int(commitment, 16)
        return pow(VSS_GENERATOR, int.from_bytes(secret, 'big'), VSS_MODULUS) == expected
    except (TypeError, ValueError):
        return False


def recover_secret(shares: Iterable[Share], threshold: int) -> bytes:
    """使用拉格朗日插值计算 f(0)，恢复 32 字节秘密。"""
    points = list(shares)
    if len(points) < threshold:
        raise SharingError(f'份额不足：当前 {len(points)} 份，至少需要 {threshold} 份。')
    if len({point.x for point in points}) != len(points):
        raise SharingError('检测到重复份额，同一编号不能重复计数。')

    selected = points[:threshold]
    for point in selected:
        if not 0 < point.x < FIELD_PRIME or not 0 <= point.y < FIELD_PRIME:
            raise SharingError('份额数值超出有限域范围。')

    secret_int = 0
    for i, current in enumerate(selected):
        numerator = 1
        denominator = 1
        for j, other in enumerate(selected):
            if i == j:
                continue
            numerator = (numerator * (-other.x)) % FIELD_PRIME
            denominator = (denominator * (current.x - other.x)) % FIELD_PRIME
        lagrange = numerator * pow(denominator, -1, FIELD_PRIME) % FIELD_PRIME
        secret_int = (secret_int + current.y * lagrange) % FIELD_PRIME

    try:
        return secret_int.to_bytes(KEY_BYTES, 'big')
    except OverflowError as exc:
        raise SharingError('恢复结果不是有效的 256 位文件密钥。') from exc


def canonical_payload(payload: dict) -> bytes:
    """生成统一的签名字节，避免字典顺序和空白造成验证差异。"""
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(',', ':')
    ).encode('utf-8')


def generate_signing_keypair() -> tuple[Ed25519PrivateKey, str]:
    """生成任务级 Ed25519 签名密钥对，公钥以 Base64 保存。"""
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return private_key, base64.b64encode(public_bytes).decode('ascii')


def sign_payload(payload: dict, private_key: Ed25519PrivateKey) -> str:
    """对份额的元数据与秘密值签名，返回 Base64 签名。"""
    return base64.b64encode(private_key.sign(canonical_payload(payload))).decode('ascii')


def verify_payload(payload: dict, signature_b64: str, public_key_b64: str) -> bool:
    """验签失败时只返回 False，不向调用方泄露内部验证细节。"""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key_b64, validate=True)
        )
        public_key.verify(
            base64.b64decode(signature_b64, validate=True), canonical_payload(payload)
        )
        return True
    except (ValueError, TypeError, InvalidTag):
        return False
    except Exception:
        # 包括密码库签名验证异常；统一视为无效份额。
        return False


def public_key_fingerprint(public_key_b64: str) -> str:
    """生成便于界面展示的公钥 SHA-256 指纹。"""
    digest = hashlib.sha256(base64.b64decode(public_key_b64)).hexdigest().upper()
    return ':'.join(digest[i:i + 4] for i in range(0, 32, 4))


def share_fingerprint(payload: dict) -> str:
    """份额指纹用于人工核对，不替代 Ed25519 签名验证。"""
    digest = hashlib.sha256(canonical_payload(payload)).hexdigest().upper()
    return ':'.join(digest[i:i + 4] for i in range(0, 32, 4))


def encrypt_file(key: bytes, plaintext: bytes, associated_data: bytes) -> tuple[bytes, bytes]:
    """AES-GCM 同时提供机密性和完整性，返回随机 nonce 与带标签密文。"""
    nonce = secrets.token_bytes(12)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, associated_data)


def decrypt_file(
    key: bytes, nonce: bytes, ciphertext: bytes, associated_data: bytes
) -> bytes:
    """密钥错误或密文被修改时，AESGCM 会抛出 InvalidTag，不返回明文。"""
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data)


__all__ = [
    'FIELD_PRIME', 'KEY_BYTES', 'VSS_MODULUS', 'VSS_GENERATOR', 'Share', 'SharingError',
    'InvalidTag', 'generate_file_key', 'split_secret', 'split_secret_with_commitments',
    'verify_share_commitment', 'commitment_matches_secret', 'recover_secret',
    'canonical_payload', 'generate_signing_keypair', 'sign_payload', 'verify_payload',
    'public_key_fingerprint', 'share_fingerprint', 'encrypt_file', 'decrypt_file',
]
