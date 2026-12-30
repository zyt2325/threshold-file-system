"""Flask 入口：文件保护、多人恢复会话、独立验签和真实安全实验。"""
from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
from functools import wraps
from pathlib import Path

from flask import (
    Flask, flash, make_response, redirect, render_template, request, send_file,
    session as browser_session, url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix

from crypto_core import (
    SharingError, commitment_matches_secret, decrypt_file, recover_secret,
    share_fingerprint, verify_payload, verify_share_commitment,
)
from experiments import run_security_experiments, save_results
from locks import file_lock
from recovery import (
    clear_sensitive_material, create_recovery_session, load_recovery_session,
    make_recovery_record, save_recovery_session, session_dir, store_submission,
    submitted_packets,
)
from security import RateLimiter, csrf_token_valid, get_csrf_token
from storage import (
    DATA_ROOT, add_log, associated_data, create_task, list_tasks, load_packet,
    load_task, packet_to_share, save_task, task_dir, task_stats,
)

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET_KEY') or secrets.token_hex(32)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
app.config['JSON_AS_ASCII'] = False
app.jinja_env.globals['csrf_token'] = get_csrf_token
PUBLIC_DEMO = os.environ.get('PUBLIC_DEMO', '').lower() in {'1', 'true', 'yes'}
if os.environ.get('TRUST_PROXY', '').lower() in {'1', 'true', 'yes'}:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)

limiter = RateLimiter()
# 每个来源 IP 的限额：bucket -> (次数, 窗口秒数)。课程演示足够宽松，但能挡住脚本批量刷接口。
RATE_LIMITS = {
    'create_task': (20, 300),
    'create_session': (30, 300),
    'submit_share': (120, 60),
    'restore': (30, 60),
    'quick_recover': (30, 60),
    'verify': (60, 60),
    'experiments_run': (10, 60),
}


def rate_limited(bucket: str, methods: tuple[str, ...] = ('POST',)):
    """按来源地址限制单个接口的调用频率，超出时返回 429。"""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if request.method in methods:
                limit, window = RATE_LIMITS[bucket]
                source = request.remote_addr or 'unknown'
                allowed, retry = limiter.allow(f'{bucket}:{source}', limit, window)
                if not allowed:
                    response = make_response(render_template(
                        'error.html', title='操作过于频繁',
                        message=f'同一来源在短时间内提交次数过多，请约 {retry} 秒后再试。',
                    ), 429)
                    response.headers['Retry-After'] = str(retry)
                    return response
            return view(*args, **kwargs)
        return wrapped
    return decorator


@app.before_request
def csrf_guard():
    """所有修改类请求必须携带与浏览器会话一致的 CSRF 令牌。"""
    if request.method in {'POST', 'PUT', 'PATCH', 'DELETE'} and not csrf_token_valid(request):
        return render_template(
            'error.html', title='表单校验未通过',
            message='页面安全令牌缺失或已失效。请返回上一页刷新后重新提交。',
        ), 400


@app.context_processor
def global_context():
    return {'public_demo': PUBLIC_DEMO}


@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'"
    )
    return response


@app.template_filter('filesize')
def filesize(value):
    value = int(value)
    if value < 1024:
        return f'{value} B'
    if value < 1024 * 1024:
        return f'{value / 1024:.1f} KiB'
    return f'{value / 1024 / 1024:.2f} MiB'


@app.template_filter('short_time')
def short_time(value):
    return str(value).replace('T', ' ')[:19]


def parse_share_upload(upload) -> dict:
    """限制单份 JSON 大小，避免把超大上传当作份额解析。"""
    raw = upload.read(65537)
    if len(raw) > 65536:
        raise SharingError('份额文件超过 64 KiB，不是有效的系统份额。')
    return json.loads(raw.decode('utf-8'))


def validate_task_share(task: dict, packet: dict):
    """所有恢复入口共用同一套任务、摘要、参数、签名、承诺和数值检查。"""
    payload = packet['payload']
    task_id = task['id']
    if payload.get('task_id') != task_id:
        raise SharingError('份额属于其他任务。')
    if payload.get('file_sha256') != task['sha256']:
        raise SharingError('份额与原文件摘要不匹配。')
    if payload.get('threshold') != task['threshold'] or payload.get('total') != task['total']:
        raise SharingError('份额门限参数与当前任务不一致。')
    if not verify_payload(payload, packet['signature'], task['share_public_key']):
        raise SharingError('Ed25519 签名验证失败，份额可能已被修改。')
    share = packet_to_share(packet)
    if share.x < 1 or share.x > task['total']:
        raise SharingError('份额编号超出当前任务范围。')
    # Feldman 可验证承诺：确认这份份额确实落在分发性公开的那条多项式上。
    # 旧版演示任务没有承诺字段，保持兼容只做前面的检查。
    if task.get('feldman_commitments') and not verify_share_commitment(task['feldman_commitments'], share):
        raise SharingError('Feldman 承诺校验失败：份额与任务公开的多项式承诺不一致。')
    return share, payload


def restore_plaintext(task: dict, packets: list[dict]):
    """重新验签并执行门限恢复、承诺核对、AES-GCM 认证和文件摘要核对。"""
    shares = []
    for packet in packets:
        share, _ = validate_task_share(task, packet)
        if any(existing.x == share.x for existing in shares):
            raise SharingError(f'编号 {share.x} 的份额重复。')
        shares.append(share)
    if len(shares) < task['threshold']:
        raise SharingError(f"有效份额只有 {len(shares)} 份，至少需要 {task['threshold']} 份。")
    shares.sort(key=lambda item: item.x)
    key = recover_secret(shares, task['threshold'])
    if task.get('feldman_commitments') and not commitment_matches_secret(task['feldman_commitments'][0], key):
        raise SharingError('恢复出的密钥与 Feldman 承诺 C0 不一致，份额可能来自不同的多项式。')
    ciphertext = (task_dir(task['id']) / task['cipher_file']).read_bytes()
    plaintext = decrypt_file(key, bytes.fromhex(task['nonce']), ciphertext, associated_data(task))
    if hashlib.sha256(plaintext).hexdigest() != task['sha256']:
        raise SharingError('恢复文件摘要与原文件不一致。')
    return plaintext


def extract_task_id(value: str) -> str:
    """允许在独立验签页粘贴完整任务链接或任务编号。"""
    return value.strip().rstrip('/').split('/')[-1]


@app.route('/health')
def health():
    return {
        'status': 'ok', 'service': 'threshold-file-protection',
        'multi_party_sessions': True, 'feldman_vss': True,
        'csrf': True, 'file_lock': True, 'rate_limit': True,
    }


@app.route('/')
def index():
    tasks = list_tasks()
    if PUBLIC_DEMO:
        owned = set(browser_session.get('owned_tasks', []))
        tasks = [task for task in tasks if task['id'] in owned]
    return render_template('index.html', tasks=tasks, stats=task_stats())


@app.post('/tasks')
@rate_limited('create_task')
def create():
    upload = request.files.get('file')
    if upload is None or not upload.filename:
        flash('请先选择需要保护的文件。', 'error')
        return redirect(url_for('index'))
    try:
        threshold = int(request.form.get('threshold', '3'))
        total = int(request.form.get('total', '5'))
        task, _ = create_task(upload.filename, upload.read(), threshold, total)
    except (ValueError, SharingError) as exc:
        flash(f'创建失败：{exc}', 'error')
        return redirect(url_for('index'))
    owned = browser_session.get('owned_tasks', [])
    browser_session['owned_tasks'] = [task['id']] + owned[:19]
    flash(f'保护任务已创建：{threshold} 人可恢复，共生成 {total} 份签名份额和 {threshold} 项 Feldman 承诺。', 'success')
    return redirect(url_for('task_detail', task_id=task['id']))


@app.route('/tasks/<task_id>')
def task_detail(task_id):
    task = load_task(task_id)
    return render_template('task.html', task=task)


@app.route('/tasks/<task_id>/shares/<filename>')
def download_share(task_id, filename):
    load_packet(task_id, filename)
    path = task_dir(task_id) / filename
    return send_file(path, as_attachment=True, download_name=filename)


@app.post('/tasks/<task_id>/recover')
@rate_limited('quick_recover')
def recover(task_id):
    """保留单机快速验证入口；多人实际协作推荐使用恢复会话。"""
    task = load_task(task_id)
    uploads = [item for item in request.files.getlist('shares') if item.filename]
    packets = []
    errors = []
    for upload in uploads:
        label = Path(upload.filename).name
        try:
            packets.append(parse_share_upload(upload))
        except (ValueError, TypeError, json.JSONDecodeError, SharingError) as exc:
            errors.append(f'{label}：{exc}')
    try:
        plaintext = restore_plaintext(task, packets)
    except Exception as exc:
        if isinstance(exc, SharingError):
            detail = str(exc)
            title = '份额校验或门限检查未通过'
        else:
            detail = '密钥恢复或 AES-GCM 密文认证失败，系统未输出明文。'
            title = '恢复失败'
        add_log(task, '单机快速恢复', '拒绝', detail)
        return render_template('recovery_result.html', task=task, success=False, title=title, details=[detail]), 400

    with file_lock(DATA_ROOT):
        task = load_task(task_id)
        (task_dir(task_id) / 'recovered.bin').write_bytes(plaintext)
        task['recovered_ready'] = True
        add_log(task, '单机快速恢复', '成功', f"使用 {task['threshold']} 个不同编号的有效份额，原文摘要核对一致。")
    return render_template(
        'recovery_result.html', task=task, success=True, title='文件恢复成功',
        details=[f"已验证 {task['threshold']} 份签名份额和 Feldman 承诺，AES-GCM 认证和 SHA-256 摘要核对均通过。"],
    )


@app.route('/tasks/<task_id>/recovered')
def download_recovered(task_id):
    with file_lock(DATA_ROOT):
        task = load_task(task_id)
        path = task_dir(task_id) / 'recovered.bin'
        if not task.get('recovered_ready') or not path.exists():
            flash('当前没有可下载的恢复文件，请重新提交份额。', 'error')
            return redirect(url_for('task_detail', task_id=task_id))
        data = path.read_bytes()
        path.unlink()
        task['recovered_ready'] = False
        add_log(task, '下载恢复文件', '成功', '临时明文已随下载清除。')
    return send_file(io.BytesIO(data), as_attachment=True, download_name='已恢复_' + task['original_name'])


@app.post('/tasks/<task_id>/recovery-sessions')
@rate_limited('create_session')
def create_session(task_id):
    with file_lock(DATA_ROOT):
        task = load_task(task_id)
        try:
            ttl = int(request.form.get('ttl_minutes', '30'))
            session = create_recovery_session(task, ttl)
        except ValueError as exc:
            flash(str(exc), 'error')
            return redirect(url_for('task_detail', task_id=task_id))
        task.setdefault('recovery_sessions', []).insert(0, {
            'id': session['id'], 'created_at': session['created_at'],
            'expires_at': session['expires_at'],
        })
        add_log(task, '发起多人恢复', '成功', f"创建 {ttl} 分钟恢复会话，等待不同持有人提交份额。")
    flash('多人恢复房间已创建。把链接分别发给份额持有人，每人可独立提交。', 'success')
    return redirect(url_for('recovery_session_page', session_id=session['id']))


@app.route('/recover/<session_id>')
def recovery_session_page(session_id):
    session = load_recovery_session(session_id)
    task = load_task(session['task_id'])
    return render_template('session.html', recovery=session, task=task)


@app.post('/recover/<session_id>/submit')
@rate_limited('submit_share')
def submit_to_session(session_id):
    session = load_recovery_session(session_id)
    task = load_task(session['task_id'])
    if session['status'] not in {'collecting', 'ready'}:
        flash('会话已结束或过期，请由发起人重新创建。', 'error')
        return redirect(url_for('recovery_session_page', session_id=session_id))
    if session['status'] == 'ready':
        flash('已达到门限，可以直接执行恢复；无需继续收集份额。', 'success')
        return redirect(url_for('recovery_session_page', session_id=session_id))

    uploads = [item for item in request.files.getlist('shares') if item.filename]
    if not uploads:
        flash('请选择至少一份份额文件。', 'error')
        return redirect(url_for('recovery_session_page', session_id=session_id))
    pending = []
    errors = []
    for upload in uploads:
        try:
            packet = parse_share_upload(upload)
            share, payload = validate_task_share(task, packet)
            pending.append((share, packet, share_fingerprint(payload)))
        except (ValueError, KeyError, TypeError, json.JSONDecodeError, SharingError) as exc:
            errors.append(f'{Path(upload.filename).name}：{exc}')

    # 重复编号检查、写入和状态更新放在同一个数据目录锁里：并发提交不会互相覆盖。
    with file_lock(DATA_ROOT):
        session = load_recovery_session(session_id)
        task = load_task(session['task_id'])
        if session['status'] != 'collecting':
            if session['status'] == 'ready':
                flash('已达到门限，可以直接执行恢复；无需继续收集份额。', 'success')
            else:
                flash('会话已结束或过期，请由发起人重新创建。', 'error')
            return redirect(url_for('recovery_session_page', session_id=session_id))
        seen = {item['x'] for item in session['submissions']}
        for share, _, _ in pending:
            if share.x in seen:
                errors.append(f'编号 {share.x} 的份额重复，不能重复计数。')
            seen.add(share.x)
        if errors:
            add_log(task, '多人恢复提交', '拒绝', '；'.join(errors))
            for error in errors:
                flash(error, 'error')
            return redirect(url_for('recovery_session_page', session_id=session_id))
        for share, packet, fingerprint in pending:
            store_submission(session, share, packet, fingerprint)
        add_log(task, '多人恢复提交', '接收', f"本次接收 {len(pending)} 份，累计 {len(session['submissions'])} 份有效份额。")
        if len(session['submissions']) >= task['threshold']:
            session['status'] = 'ready'
            save_recovery_session(session)
            flash('已达到恢复门限。现在可以执行认证恢复。', 'success')
        else:
            flash(f"已接收 {len(pending)} 份有效份额，还需要 {task['threshold'] - len(session['submissions'])} 份。", 'success')
    return redirect(url_for('recovery_session_page', session_id=session_id))


@app.post('/recover/<session_id>/restore')
@rate_limited('restore')
def restore_session(session_id):
    session = load_recovery_session(session_id)
    task = load_task(session['task_id'])
    if session.get('recovery_record'):
        flash('本次会话已完成恢复，可直接下载恢复文件或记录单。', 'success')
        return redirect(url_for('recovery_session_page', session_id=session_id))
    try:
        plaintext = restore_plaintext(task, submitted_packets(session))
    except Exception as exc:
        detail = str(exc) if isinstance(exc, SharingError) else '门限密钥恢复或 AES-GCM 认证失败，未输出明文。'
        add_log(task, '多人协同恢复', '失败', detail)
        return render_template('session_result.html', recovery=session, task=task, success=False, title='恢复失败', detail=detail), 400

    with file_lock(DATA_ROOT):
        session = load_recovery_session(session_id)
        if session.get('recovery_record'):
            flash('本次会话已完成恢复，可直接下载恢复文件或记录单。', 'success')
            return redirect(url_for('recovery_session_page', session_id=session_id))
        task = load_task(session['task_id'])
        record = make_recovery_record(session, task)
        folder = session_dir(session_id)
        for item in session['submissions']:
            (folder / item['file']).unlink(missing_ok=True)
        (folder / 'recovered.bin').write_bytes(plaintext)
        session['download_ready'] = True
        session['status'] = 'ready'
        save_recovery_session(session)
        add_log(task, '多人协同恢复', '成功', f"会话收到 {len(session['submissions'])} 份有效份额；Feldman 承诺、密文认证与摘要核对通过，临时份额内容已清除。")
    return render_template('session_result.html', recovery=session, task=task, success=True, title='多人协同恢复成功', detail='已达到门限，所有份额重新验签并通过 Feldman 承诺校验，AES-GCM 认证和 SHA-256 核对一致。', record=record)


@app.route('/recover/<session_id>/download')
def download_session_file(session_id):
    with file_lock(DATA_ROOT):
        session = load_recovery_session(session_id)
        task = load_task(session['task_id'])
        path = session_dir(session_id) / 'recovered.bin'
        if not session.get('download_ready') or not path.exists():
            flash('当前没有可下载的恢复文件，请重新完成恢复。', 'error')
            return redirect(url_for('recovery_session_page', session_id=session_id))
        data = path.read_bytes()
        path.unlink()
        session['download_ready'] = False
        session['status'] = 'completed'
        save_recovery_session(session)
        add_log(task, '多人恢复文件下载', '成功', '临时明文已随下载清除，恢复记录单继续保留。')
    return send_file(io.BytesIO(data), as_attachment=True, download_name='已恢复_' + task['original_name'])


@app.route('/recover/<session_id>/record.json')
def download_recovery_record(session_id):
    session = load_recovery_session(session_id)
    if not session.get('recovery_record'):
        flash('当前会话尚未生成恢复记录单。', 'error')
        return redirect(url_for('recovery_session_page', session_id=session_id))
    return send_file(session_dir(session_id) / 'recovery_record.json', as_attachment=True, download_name='恢复记录单.json')


@app.route('/verify', methods=['GET', 'POST'])
@rate_limited('verify')
def verify_share_page():
    result = None
    if request.method == 'POST':
        try:
            task_id = extract_task_id(request.form.get('task_id', ''))
            task = load_task(task_id)
            upload = request.files.get('share')
            if upload is None or not upload.filename:
                raise SharingError('请选择需要验证的 JSON 份额。')
            packet = parse_share_upload(upload)
            share, payload = validate_task_share(task, packet)
            result = {
                'valid': True, 'task': task, 'x': share.x,
                'fingerprint': share_fingerprint(payload),
                'commitment_checked': bool(task.get('feldman_commitments')),
                'message': '签名、任务归属、门限参数、文件摘要和 Feldman 承诺均匹配。'
                           if task.get('feldman_commitments') else '签名、任务归属、门限参数和文件摘要均匹配。',
            }
        except Exception as exc:
            result = {'valid': False, 'message': str(exc) if isinstance(exc, (SharingError, ValueError, KeyError, TypeError, json.JSONDecodeError)) else '份额验证失败，请检查任务链接和文件。'}
    return render_template('verify.html', result=result)


@app.route('/guide')
def guide():
    return render_template('guide.html')


@app.route('/experiments')
def experiments_page():
    result_path = DATA_ROOT / 'experiment_results.json'
    results = json.loads(result_path.read_text(encoding='utf-8')) if result_path.exists() else None
    return render_template('experiments.html', results=results)


@app.post('/experiments/run')
@rate_limited('experiments_run')
def experiments_run():
    results = run_security_experiments()
    save_results(results)
    with file_lock(DATA_ROOT):
        DATA_ROOT.mkdir(parents=True, exist_ok=True)
        (DATA_ROOT / 'experiment_results.json').write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding='utf-8')
    flash(f"实验已真实执行：{results['passed_count']}/{len(results['tests'])} 项符合预期。", 'success')
    return redirect(url_for('experiments_page'))


@app.route('/experiments/results.json')
def download_results():
    path = DATA_ROOT / 'experiment_results.json'
    if not path.exists():
        flash('尚未运行实验。', 'error')
        return redirect(url_for('experiments_page'))
    return send_file(path, as_attachment=True, download_name='安全实验结果.json')


@app.errorhandler(413)
def too_large(_):
    flash('文件体积超过 16 MiB 上限，请更换较小的文件。', 'error')
    return redirect(url_for('index'))


if __name__ == '__main__':
    app.run(
        host=os.environ.get('HOST', '127.0.0.1'),
        port=int(os.environ.get('PORT', '5000')),
        debug=False,
        threaded=True,
    )