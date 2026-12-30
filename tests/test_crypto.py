"""核心密码算法的自动化测试，可用 python -m unittest discover 运行。"""
import unittest

from cryptography.exceptions import InvalidTag

from crypto_core import (
    FIELD_PRIME, Share, SharingError, VSS_GENERATOR, VSS_MODULUS, commitment_matches_secret,
    decrypt_file, encrypt_file, generate_file_key, generate_signing_keypair, recover_secret,
    sign_payload, split_secret, split_secret_with_commitments, verify_payload,
    verify_share_commitment,
)


class ShamirTests(unittest.TestCase):
    def setUp(self):
        self.key = generate_file_key()
        self.shares = split_secret(self.key, 3, 5)

    def test_any_three_shares_recover_key(self):
        for indexes in [(0, 1, 2), (0, 3, 4), (1, 2, 4)]:
            selected = [self.shares[i] for i in indexes]
            self.assertEqual(recover_secret(selected, 3), self.key)

    def test_two_shares_are_rejected(self):
        with self.assertRaises(SharingError):
            recover_secret(self.shares[:2], 3)

    def test_duplicate_shares_are_rejected(self):
        with self.assertRaises(SharingError):
            recover_secret([self.shares[0], self.shares[0], self.shares[1]], 3)

    def test_wrong_share_produces_wrong_key_and_gcm_fails(self):
        changed = Share(self.shares[0].x, (self.shares[0].y + 1) % FIELD_PRIME)
        wrong_key = recover_secret([changed, self.shares[1], self.shares[2]], 3)
        self.assertNotEqual(wrong_key, self.key)
        nonce, ciphertext = encrypt_file(self.key, b'test plaintext', b'aad')
        with self.assertRaises(InvalidTag):
            decrypt_file(wrong_key, nonce, ciphertext, b'aad')


class FeldmanVSSTests(unittest.TestCase):
    def test_group_parameters_are_valid(self):
        # 子群阶为 FIELD_PRIME，群阶 P = 4p + 1；生成元阶恰好为 p。
        self.assertEqual(VSS_MODULUS, 4 * FIELD_PRIME + 1)
        self.assertNotEqual(VSS_GENERATOR, 1)
        self.assertEqual(pow(VSS_GENERATOR, FIELD_PRIME, VSS_MODULUS), 1)
        self.assertLess(VSS_GENERATOR, VSS_MODULUS)

    def test_valid_shares_pass_commitment_check(self):
        key = generate_file_key()
        shares, commitments = split_secret_with_commitments(key, 3, 5)
        self.assertEqual(len(commitments), 3)
        for share in shares:
            self.assertTrue(verify_share_commitment(commitments, share))
        self.assertTrue(commitment_matches_secret(commitments[0], key))

    def test_tampered_share_fails_commitment_check(self):
        key = generate_file_key()
        shares, commitments = split_secret_with_commitments(key, 3, 5)
        tampered = Share(shares[0].x, (shares[0].y + 1) % FIELD_PRIME)
        self.assertFalse(verify_share_commitment(commitments, tampered))

    def test_other_polynomial_shares_are_rejected(self):
        # 恶意分发者：公开多项式 A 的承诺，却发出多项式 B 的份额。
        _, commitments_a = split_secret_with_commitments(generate_file_key(), 3, 5)
        shares_b, _ = split_secret_with_commitments(generate_file_key(), 3, 5)
        self.assertFalse(any(verify_share_commitment(commitments_a, share) for share in shares_b))

    def test_mixed_polynomial_shares_fail_commitment_check(self):
        # 即使每份份额各自签名有效，跨多项式拼接恢复出的密钥也通不过 C0 核对。
        key_a = generate_file_key()
        shares_a, commitments_a = split_secret_with_commitments(key_a, 3, 5)
        shares_b, _ = split_secret_with_commitments(generate_file_key(), 3, 5)
        mixed_key = recover_secret([shares_a[0], shares_a[1], shares_b[2]], 3)
        self.assertNotEqual(mixed_key, key_a)
        self.assertFalse(commitment_matches_secret(commitments_a[0], mixed_key))


class SignatureAndFileTests(unittest.TestCase):
    def test_share_signature_detects_modification(self):
        private, public = generate_signing_keypair()
        payload = {'task_id': 'abc123abc123', 'x': 1, 'y': '01ff'}
        signature = sign_payload(payload, private)
        self.assertTrue(verify_payload(payload, signature, public))
        self.assertFalse(verify_payload({**payload, 'y': '01fe'}, signature, public))

    def test_ciphertext_modification_is_detected(self):
        key = generate_file_key()
        nonce, ciphertext = encrypt_file(key, b'important file', b'task')
        modified = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
        with self.assertRaises(InvalidTag):
            decrypt_file(key, nonce, modified, b'task')


if __name__ == '__main__':
    unittest.main()