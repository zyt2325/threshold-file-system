"""多人恢复会话的端到端测试：使用 Flask test client 执行真实加解密。"""
import copy
import io
import json
import secrets
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import storage
import recovery
import app as web


class RecoveryWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='threshold_workflow_test_')
        root = Path(cls.temp.name)
        storage.DATA_ROOT = root
        storage.TASK_ROOT = root / 'tasks'
        recovery.DATA_ROOT = root
        recovery.SESSION_ROOT = root / 'sessions'
        web.DATA_ROOT = root
        web.app.config.update(TESTING=True)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        web.limiter.reset()
        self.task, _ = storage.create_task('协同测试.txt', '多人恢复的真实测试原文'.encode('utf-8'), 3, 5)
        self.client = web.app.test_client()
        self.session = recovery.create_recovery_session(self.task, 30)
        self.packets = [storage.load_packet(self.task['id'], item['file']) for item in self.task['shares']]

    def csrf(self, client=None):
        client = client or self.client
        with client.session_transaction() as sess:
            token = sess.get('_csrf_token')
            if not token:
                token = secrets.token_urlsafe(16)
                sess['_csrf_token'] = token
        return token

    def upload(self, packet, expected=200, client=None, token=None):
        client = client or self.client
        token = token or self.csrf(client)
        response = client.post(
            f"/recover/{self.session['id']}/submit",
            data={
                'csrf_token': token,
                'shares': (io.BytesIO(json.dumps(packet, ensure_ascii=False).encode('utf-8')), 'test_share.json'),
            },
            content_type='multipart/form-data', follow_redirects=True,
        )
        self.assertEqual(response.status_code, expected)
        return response

    def test_threshold_not_met_cannot_recover(self):
        self.upload(self.packets[0])
        self.upload(self.packets[1])
        response = self.client.post(
            f"/recover/{self.session['id']}/restore",
            data={'csrf_token': self.csrf()},
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('至少需要 3 份'.encode('utf-8'), response.data)
        self.assertFalse((recovery.session_dir(self.session['id']) / 'recovered.bin').exists())

    def test_three_members_recover_and_sensitive_files_are_removed(self):
        for index in (0, 2, 4):
            self.upload(self.packets[index])
        response = self.client.post(
            f"/recover/{self.session['id']}/restore",
            data={'csrf_token': self.csrf()},
        )
        self.assertEqual(response.status_code, 200)
        folder = recovery.session_dir(self.session['id'])
        self.assertTrue((folder / 'recovery_record.json').exists())
        self.assertTrue((folder / 'recovered.bin').exists())
        for item in self.session['submissions']:
            self.assertFalse((folder / item['file']).exists())
        record = (folder / 'recovery_record.json').read_text(encoding='utf-8')
        self.assertNotIn(self.packets[0]['payload']['y'], record)
        self.assertNotIn('多人恢复的真实测试原文', record)
        download = self.client.get(f"/recover/{self.session['id']}/download")
        self.assertEqual(download.status_code, 200)
        self.assertEqual(download.data, '多人恢复的真实测试原文'.encode('utf-8'))
        self.assertFalse((folder / 'recovered.bin').exists())

    def test_task_stores_feldman_commitments(self):
        self.assertEqual(len(self.task['feldman_commitments']), 3)
        self.assertIn('feldman_commitments', storage.load_task(self.task['id']))

    def test_duplicate_share_is_rejected(self):
        self.upload(self.packets[0])
        response = self.upload(self.packets[0])
        self.assertIn('重复'.encode('utf-8'), response.data)
        current = recovery.load_recovery_session(self.session['id'])
        self.assertEqual(len(current['submissions']), 1)

    def test_tampered_share_fails_signature_verification(self):
        packet = copy.deepcopy(self.packets[2])
        packet['payload']['y'] = format(int(packet['payload']['y'], 16) + 1, 'x')
        response = self.upload(packet)
        self.assertIn('签名验证失败'.encode('utf-8'), response.data)
        current = recovery.load_recovery_session(self.session['id'])
        self.assertEqual(len(current['submissions']), 0)

    def test_standalone_verification(self):
        response = self.client.post(
            '/verify',
            data={
                'csrf_token': self.csrf(),
                'task_id': self.task['id'],
                'share': (io.BytesIO(json.dumps(self.packets[0]).encode('utf-8')), 'share_1.json'),
            },
            content_type='multipart/form-data',
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('验证通过'.encode('utf-8'), response.data)
        self.assertIn('Feldman 承诺'.encode('utf-8'), response.data)

    def test_expired_session_clears_submitted_share_content(self):
        self.upload(self.packets[0])
        self.session['expires_at'] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        recovery.save_recovery_session(self.session)
        response = self.client.get(f"/recover/{self.session['id']}")
        self.assertEqual(response.status_code, 200)
        self.assertIn('会话已过期'.encode('utf-8'), response.data)
        folder = recovery.session_dir(self.session['id'])
        for item in self.session['submissions']:
            self.assertFalse((folder / item['file']).exists())

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post(f"/recover/{self.session['id']}/submit", data={})
        self.assertEqual(response.status_code, 400)
        response = self.client.post('/tasks', data={})
        self.assertEqual(response.status_code, 400)
        self.assertEqual(len(recovery.load_recovery_session(self.session['id'])['submissions']), 0)

    def test_forms_include_csrf_token_and_creation_flow_works(self):
        page = self.client.get('/')
        self.assertEqual(page.status_code, 200)
        self.assertIn('name="csrf_token"', page.get_data(as_text=True))
        token = self.csrf()
        response = self.client.post(
            '/tasks',
            data={
                'csrf_token': token,
                'file': (io.BytesIO(b'csrf flow test file'), 'csrf_flow.txt'),
                'threshold': '3', 'total': '5',
            },
            content_type='multipart/form-data',
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn('Feldman 承诺'.encode('utf-8'), response.data)

    def test_rate_limit_blocks_repeated_submissions(self):
        original = web.RATE_LIMITS['submit_share']
        web.RATE_LIMITS['submit_share'] = (2, 60)
        web.limiter.reset()
        try:
            token = self.csrf()
            for _ in range(2):
                response = self.client.post(
                    f"/recover/{self.session['id']}/submit",
                    data={'csrf_token': token}, content_type='multipart/form-data',
                )
                self.assertEqual(response.status_code, 302)
            blocked = self.client.post(
                f"/recover/{self.session['id']}/submit",
                data={'csrf_token': token}, content_type='multipart/form-data',
            )
            self.assertEqual(blocked.status_code, 429)
            self.assertIn('操作过于频繁'.encode('utf-8'), blocked.data)
        finally:
            web.RATE_LIMITS['submit_share'] = original
            web.limiter.reset()

    def test_concurrent_share_submissions_are_all_recorded(self):
        session_id = self.session['id']
        token = 'concurrent-test-token'

        def submit(index):
            client = web.app.test_client()
            with client.session_transaction() as sess:
                sess['_csrf_token'] = token
            payload = json.dumps(self.packets[index], ensure_ascii=False).encode('utf-8')
            response = client.post(
                f'/recover/{session_id}/submit',
                data={
                    'csrf_token': token,
                    'shares': (io.BytesIO(payload), f'share_{index + 1}.json'),
                },
                content_type='multipart/form-data',
            )
            return response.status_code

        with ThreadPoolExecutor(max_workers=3) as pool:
            statuses = list(pool.map(submit, [0, 1, 2]))
        self.assertEqual(statuses, [302, 302, 302])
        current = recovery.load_recovery_session(session_id)
        self.assertEqual(sorted(item['x'] for item in current['submissions']), [1, 2, 3])
        self.assertEqual(current['status'], 'ready')
        task = storage.load_task(self.task['id'])
        accepted = [log for log in task['logs'] if log['action'] == '多人恢复提交' and log['result'] == '接收']
        self.assertEqual(len(accepted), 3)


if __name__ == '__main__':
    unittest.main()