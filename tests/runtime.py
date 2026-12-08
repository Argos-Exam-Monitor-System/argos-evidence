"""Runner de integração da T22; dados sintéticos e serviços reais, sem mocks.

Só o verificador usa root/gestão, no projeto isolado. O serviço sob teste recebe
exclusivamente as credenciais restritas da infra. Nenhum token é impresso.
"""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import requests

STATE = Path('/state/context.json')
API = 'http://api:8080'
PROXY = 'http://proxy:8080'
EVIDENCE = 'http://evidence:8082'
KEYCLOAK = 'http://keycloak:8080'
QUEUE = 'api.evidencias.recebidas'
BUCKET = 'argos-evidence'
JPEG = Path('/tests/fixtures/synthetic.jpg').read_bytes()
HTTP = requests.Session()
HTTP.trust_env = False
CONTEXT = {}


def emit(name, status='PASS', **detail):
    print(json.dumps({'test': name, 'status': status, **detail}), flush=True)


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def case(name, action):
    try:
        action()
        emit(name)
    except Exception as error:
        emit(name, 'FAIL', error_type=type(error).__name__)
        raise


def save():
    STATE.write_text(json.dumps(CONTEXT), encoding='utf-8')
    STATE.chmod(0o600)


def req(method, url, *, expected=None, **kwargs):
    response = HTTP.request(method, url, timeout=20, **kwargs)
    if expected is not None:
        check(response.status_code == expected, f'HTTP {response.status_code}, esperado {expected}: {method} {urlsplit(url).path}')
    return response


def wait(url, expected=200, seconds=180):
    until = time.monotonic() + seconds
    last = None
    while time.monotonic() < until:
        try:
            last = req('GET', url).status_code
            if last == expected:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    raise AssertionError(f'Serviço não atingiu estado esperado; status={last}: {urlsplit(url).path}')


def bearer(token):
    return {'Authorization': 'Bearer ' + token}


def api(method, path, token, body=None, expected=200):
    return req(method, API + '/api/v1' + path, headers=bearer(token), json=body, expected=expected)


class LoginForm(HTMLParser):
    action = None

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == 'form' and attrs.get('id') == 'kc-form-login':
            self.action = attrs.get('action')


def login(username):
    # PKCE real; os clients do realm continuam sem password grant.
    session = requests.Session()
    session.trust_env = False
    verifier = secrets.token_urlsafe(48)
    challenge = b64(hashlib.sha256(verifier.encode()).digest())
    state = secrets.token_urlsafe(24)
    redirect = 'http://127.0.0.1:49152/callback'
    endpoint = KEYCLOAK + '/realms/argos-dev/protocol/openid-connect'
    response = session.get(endpoint + '/auth', params={
        'client_id': 'argos-client', 'response_type': 'code', 'scope': 'openid',
        'redirect_uri': redirect, 'state': state, 'code_challenge': challenge,
        'code_challenge_method': 'S256', 'prompt': 'login',
    }, timeout=20)
    check(response.status_code == 200, 'Página de login indisponível')
    form = LoginForm()
    form.feed(response.text)
    check(form.action and form.action.startswith(KEYCLOAK + '/'), 'Formulário fora do Keycloak de teste')
    # requests respeita cookies Secure; Keycloak em HTTP interno pode emiti-los.
    # Remover a flag somente no cookie jar deste simulador de login do ambiente isolado.
    for cookie in session.cookies:
        cookie.secure = False
    response = session.post(form.action, data={
        'username': username, 'password': os.environ['ARGOS_DEV_PASSWORD'], 'credentialId': '',
    }, allow_redirects=False, timeout=20)
    check(response.status_code in (302, 303), 'Login real não concluiu')
    returned = parse_qs(urlsplit(response.headers['Location']).query)
    check(returned.get('state') == [state] and 'code' in returned, 'Retorno OIDC inválido')
    response = session.post(endpoint + '/token', data={
        'grant_type': 'authorization_code', 'client_id': 'argos-client',
        'code': returned['code'][0], 'code_verifier': verifier, 'redirect_uri': redirect,
    }, timeout=20)
    check(response.status_code == 200, 'Troca PKCE não concluiu')
    return response.json()['access_token']


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def decode_claims(token):
    value = token.split('.')[1]
    return json.loads(base64.urlsafe_b64decode(value + '=' * (-len(value) % 4)))


def sign(claims, **headers):
    jwk = req('GET', API + '/.well-known/jwks.json', expected=200).json()['keys'][0]
    head = b64(json.dumps({'alg': 'ES256', 'typ': 'JWT', 'kid': jwk['kid'], **headers}).encode())
    payload = b64(json.dumps(claims).encode())
    data = (head + '.' + payload).encode()
    key = serialization.load_pem_private_key(os.environ['T22_SIGNING_KEY'].encode(), password=None)
    r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
    return head + '.' + payload + '.' + b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))


def upload(evidence_id, body=JPEG, token=None, hash_value=None, content_type='image/jpeg', **kwargs):
    headers = {'Content-Type': content_type, 'X-Argos-Sha256': hash_value or hashlib.sha256(body).hexdigest()}
    if token is None:
        token = CONTEXT['participants'][0]['proof']
    if token:
        headers.update(bearer(token))
    return req('POST', PROXY + '/evidence/' + str(evidence_id), headers=headers, data=body, **kwargs)


def s3(restricted=False):
    return boto3.client('s3', endpoint_url='http://minio:9000', region_name='us-east-1',
        aws_access_key_id=os.environ['MINIO_EVIDENCIAS_ACCESS_KEY' if restricted else 'MINIO_ROOT_USER'],
        aws_secret_access_key=os.environ['MINIO_EVIDENCIAS_SECRET_KEY' if restricted else 'MINIO_ROOT_PASSWORD'],
        config=Config(signature_version='s3v4', s3={'addressing_style': 'path'}, retries={'max_attempts': 0}, proxies={}))


def storage_key(evidence_id, participant=0):
    return f"sessoes/{CONTEXT['session_id']}/{CONTEXT['participants'][participant]['participation_id']}/{evidence_id}.jpg"


def versions(evidence_id, participant=0):
    return s3().list_object_versions(Bucket=BUCKET, Prefix=storage_key(evidence_id, participant)).get('Versions', [])


def rabbit(method, path, expected=200, **kwargs):
    return req(method, 'http://rabbitmq:15672/api/' + path, expected=expected,
        auth=(os.environ['RABBITMQ_DEFAULT_USER'], os.environ['RABBITMQ_DEFAULT_PASS']), **kwargs)


def drain():
    messages = rabbit('POST', f'queues/%2F/{QUEUE}/get', json={
        'count': 100, 'ackmode': 'ack_requeue_false', 'encoding': 'auto', 'truncate': 10000,
    }).json()
    counts = CONTEXT.setdefault('message_counts', {})
    for message in messages:
        payload = json.loads(message['payload'])
        check(set(payload) == {
            'evidence_id', 'storage_key', 'sha256', 'size_bytes', 'received_at', 'connection_id'
        }, 'Payload incompatível')
        index = next((index for index, participant in enumerate(CONTEXT['participants'])
                      if participant['connection_id'] == payload['connection_id']), None)
        check(index is not None, 'Conexão do aviso não veio da claim autenticada')
        check(payload['storage_key'] == storage_key(payload['evidence_id'], index),
              'Conexão fora da sessão ou participação da chave')
        properties = message['properties']
        check(properties['delivery_mode'] == 2, 'Mensagem não persistente')
        check(properties['message_id'] == payload['evidence_id'], 'Idempotência AMQP incompatível')
        check(properties['content_type'] == 'application/json', 'Tipo AMQP incompatível')
        evidence_id = payload['evidence_id']
        counts[evidence_id] = counts.get(evidence_id, 0) + 1
        CONTEXT.setdefault('messages', {})[evidence_id] = payload
    save()
    return messages


def expect_no_effect(evidence_id):
    check(not versions(evidence_id), 'Pedido recusado gravou objeto')
    drain()
    check(CONTEXT.get('message_counts', {}).get(str(evidence_id), 0) == 0, 'Pedido recusado publicou aviso')


def setup():
    teacher = login('professor-a')
    presets = api('GET', '/presets', teacher).json()
    if isinstance(presets, dict):
        presets = presets.get('content', presets.get('items', []))
    check(bool(presets), 'Presets reais não encontrados')
    session = api('POST', '/sessions', teacher, {
        'title': 'T22 sintética', 'class_group': 'T22',
        'deadline': (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
        'preset_id': presets[0]['id'],
    }, expected=201).json()
    CONTEXT['session_id'] = session['id']
    CONTEXT['participants'] = []
    for number in range(1, 4):
        access = login(f'participante-{number}')
        enrollment = api('POST', '/enrollments', access, {
            'code': session['code'], 'notice_accepted_at': datetime.now(timezone.utc).isoformat(),
            'computer_id_hash': secrets.token_hex(32), 'hostname': f'T22-PC{number}',
            'windows_user': f'9000000{number+3}', 'os': 'Windows 11 sintético',
            'initial_state': {'programs': [], 'browser_extensions': [], 'vscode_extensions': [],
                              'monitors': [], 'network': {'interfaces': []}, 'proxy': {'enabled': False}},
        }, expected=201).json()
        api('POST', '/participations/' + enrollment['participation_id'] + '/approve', teacher)
        CONTEXT['participants'].append({**enrollment, 'access': access})
    api('POST', '/sessions/' + session['id'] + '/start', teacher)
    for participant in CONTEXT['participants']:
        heartbeat = api('POST', '/connections/' + participant['connection_id'] + '/heartbeat', participant['access'],
            {'last_sequence': 0, 'blacklist_version': 0, 'has_credentials': False}).json()
        participant['proof'] = heartbeat['proof_token']
        claims = decode_claims(participant['proof'])
        check(claims['connection_id'] == participant['connection_id'], 'Token emitido para outra conexão')
    save()


def initial():
    wait(API + '/actuator/health')
    wait(EVIDENCE + '/health')
    case('T15-T22-token-do-heartbeat-real-OIDC-PKCE', setup)
    case('sistema-proxy-dashboard', lambda: req('GET', PROXY + '/', expected=200))
    valid_id = str(uuid4())
    CONTEXT['valid_id'] = valid_id

    def happy():
        upload(valid_id, expected=201)
        found = versions(valid_id)
        check(len(found) == 1, 'Mais de uma versão inicial')
        stored = s3().get_object(Bucket=BUCKET, Key=storage_key(valid_id))
        check(stored['Body'].read() == JPEG, 'Bytes gravados diferentes')
        check(stored['ObjectLockMode'] == 'GOVERNANCE', 'Retenção ausente')
        days = (stored['ObjectLockRetainUntilDate'] - datetime.now(timezone.utc)).total_seconds()/86400
        check(179.9 <= days <= 180.1, 'Prazo de retenção diferente de 180 dias')
        drain()
        message = CONTEXT['messages'][valid_id]
        check(message['storage_key'] == storage_key(valid_id) and message['sha256'] == hashlib.sha256(JPEG).hexdigest(), 'Referência ou hash divergente')
        check(message['size_bytes'] == len(JPEG), 'Tamanho divergente')
        check(CONTEXT['message_counts'][valid_id] == 1, 'Mais de um aviso inicial')
    case('MQ-008-produtor-JPEG-MinIO-Governance-180-dias-aviso-confirmado', happy)

    def repeat():
        for _ in range(3):
            upload(valid_id, expected=200)
        check(len(versions(valid_id)) == 1, 'Reenvio criou versão')
        drain()
        check(CONTEXT['message_counts'][valid_id] == 1, 'Reenvio publicou aviso extra')
    case('EVD-021-reenvio-idempotente', repeat)

    def conflict():
        upload(valid_id, JPEG + b'changed', expected=409)
        check(len(versions(valid_id)) == 1, 'Conflito sobrescreveu objeto')
    case('EVD-021-id-igual-hash-diferente-409', conflict)

    def scope():
        upload(valid_id, token=CONTEXT['participants'][1]['proof'], expected=403)
        check(len(versions(valid_id)) == 1, 'Outra conexão alterou objeto')
    case('EVD-013-id-ja-vinculado-outra-conexao', scope)

    def negative(body, expected, **kwargs):
        evidence_id = str(uuid4())
        upload(evidence_id, body, expected=expected, **kwargs)
        expect_no_effect(evidence_id)

    case('EVD-012-NFR-22-hash-divergente-sem-efeitos', lambda: negative(JPEG, 422, hash_value='0'*64))
    case('EVD-011-assinatura-nao-JPEG', lambda: negative(b'not-jpeg', 415))
    case('EVD-011-content-type-invalido', lambda: negative(JPEG, 415, content_type='application/octet-stream'))
    case('EVD-010-acima-2MB', lambda: negative(JPEG + b'\0'*(2_000_001-len(JPEG)), 413))
    case('hash-malformado', lambda: negative(JPEG, 400, hash_value='bad-hash'))
    case('EVD-013-sem-token', lambda: negative(JPEG, 401, token=''))
    case('EVD-013-access-token-nao-autoriza-upload', lambda: negative(JPEG, 401, token=CONTEXT['participants'][0]['access']))

    def token_negatives():
        original = decode_claims(CONTEXT['participants'][0]['proof'])
        variants = [dict(original, exp=int(time.time())-1), dict(original, iss='other'),
                    dict(original, aud='other'), dict(original, iat=int(time.time())+120),
                    dict(original, session_id=str(uuid4()).replace('-', '')+'x')]
        for claims in variants:
            negative(JPEG, 401, token=sign(claims))
        without_jti = dict(original)
        without_jti.pop('jti')
        negative(JPEG, 401, token=sign(without_jti))
        negative(JPEG, 401, token=sign(original, kid='untrusted-key'))
        negative(JPEG, 401, token=sign(original, crit=['unknown']))
        token = CONTEXT['participants'][0]['proof']
        parts = token.split('.')
        parts[1] = b64(json.dumps(dict(original, connection_id=str(uuid4()))).encode())
        negative(JPEG, 401, token='.'.join(parts))
    case('EVD-013-exp-assinatura-issuer-audience-iat-claims-kid-crit', token_negatives)

    # Os próximos uploads usam outra conexão para não confundir a cota de 30/min.
    token = CONTEXT['participants'][1]['proof']
    exact_id = str(uuid4())
    exact = JPEG + b'\0'*(2_000_000-len(JPEG))
    case('EVD-010-limite-exato-2MB', lambda: upload(exact_id, exact, token=token, expected=201))

    def chunked():
        evidence_id = str(uuid4())
        body = JPEG + b'\0'*(2_000_001-len(JPEG))
        headers = {**bearer(token), 'Content-Type': 'image/jpeg', 'X-Argos-Sha256': hashlib.sha256(body).hexdigest()}
        response = req('POST', EVIDENCE + '/evidence/' + evidence_id, headers=headers,
            data=(body[index:index+8192] for index in range(0, len(body), 8192)))
        check(response.status_code == 413, 'Transferência sem Content-Length contornou limite')
        expect_no_effect(evidence_id)
    case('EVD-010-streaming-sem-content-length', chunked)

    def concurrent():
        evidence_id = str(uuid4())
        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(lambda _: upload(evidence_id, token=token).status_code, range(4)))
        check(sorted(statuses) == [200, 200, 200, 201], 'Respostas concorrentes incorretas')
        check(len(versions(evidence_id, 1)) == 1, 'Concorrência criou versões')
        drain()
        check(CONTEXT['message_counts'][evidence_id] == 1, 'Concorrência publicou avisos extras')
    case('EVD-021-concorrencia-mesmo-hash', concurrent)

    def concurrent_conflict():
        evidence_id = str(uuid4())
        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(lambda body: upload(evidence_id, body, token=token).status_code, [JPEG, JPEG+b'other']))
        check(sorted(statuses) == [201, 409], 'Hashes concorrentes não conflitaram')
        check(len(versions(evidence_id, 1)) == 1, 'Hashes concorrentes criaram versões')
    case('EVD-021-concorrencia-hash-diferente', concurrent_conflict)

    def existing_object():
        evidence_id = str(uuid4())
        s3().put_object(Bucket=BUCKET, Key=storage_key(evidence_id, 1), Body=JPEG+b'existing')
        upload(evidence_id, token=token, expected=409)
        found = versions(evidence_id, 1)
        check(len(found) == 1, 'PUT condicional sobrescreveu objeto desconhecido')
    case('PUT-condicional-objeto-preexistente-sem-registro', existing_object)

    def restricted():
        client = s3(True)
        check(client.get_bucket_location(Bucket=BUCKET)['ResponseMetadata']['HTTPStatusCode'] == 200, 'Saúde não autorizada')
        for action in (
            lambda: client.get_object(Bucket=BUCKET, Key=storage_key(valid_id)),
            lambda: client.delete_object(Bucket=BUCKET, Key=storage_key(valid_id)),
            lambda: client.list_objects_v2(Bucket=BUCKET),
            lambda: client.put_object(Bucket=BUCKET, Key='outside/test.jpg', Body=JPEG),
        ):
            try:
                action()
            except ClientError as error:
                check(error.response['ResponseMetadata']['HTTPStatusCode'] == 403, 'Negação diferente de 403')
            else:
                raise AssertionError('Credencial do serviço tem privilégio indevido')
    case('MQ-RT-22-permissoes-reais-restritas', restricted)

    def missing_route():
        source = 'bindings/%2F/e/argos.evidencias/q/' + QUEUE
        bindings = rabbit('GET', source).json()
        check(len(bindings) == 1, 'Binding inesperado no ambiente isolado')
        binding = bindings[0]
        rabbit('DELETE', source + '/' + binding['properties_key'], expected=204)
        evidence_id = str(uuid4())
        CONTEXT['missing_route_id'] = evidence_id
        try:
            response = upload(evidence_id, token=token, expected=503)
            check(int(response.headers['Retry-After']) > 0, '503 sem Retry-After')
            check(len(versions(evidence_id, 1)) == 1, 'Falha da fila perdeu objeto')
        finally:
            rabbit('POST', source, expected=201, json={'routing_key': binding['routing_key'], 'arguments': binding['arguments']})
        upload(evidence_id, token=token, expected=200)
        check(len(versions(evidence_id, 1)) == 1, 'Recuperação regravou objeto')
    case('RabbitMQ-mandatory-sem-rota-nao-retorna-sucesso', missing_route)

    def rate():
        rate_token = CONTEXT['participants'][2]['proof']
        claims = decode_claims(rate_token)
        for index in range(30):
            # Outro jti, mesma conexão: a cota não pode ser renovada pelo token.
            claims['jti'] = str(uuid4())
            response = upload(uuid4(), b'not-jpeg', token=sign(claims))
            check(response.status_code == 415, f'Cota adiantada no pedido {index+1}: {response.status_code}')
        response = upload(uuid4(), token=rate_token, expected=429)
        check(1 <= int(response.headers['Retry-After']) <= 60, 'Retry-After inválido')
    case('limite-30-por-conexao-inclui-invalidos-nao-renova-por-jti', rate)
    drain()
    save()


def broker_down():
    token = CONTEXT['participants'][1]['proof']
    evidence_id = str(uuid4())
    CONTEXT['broker_down_id'] = evidence_id
    response = upload(evidence_id, token=token, expected=503)
    check(int(response.headers['Retry-After']) > 0, 'Broker fora sem Retry-After')
    check(len(versions(evidence_id, 1)) == 1, 'Broker fora perdeu objeto')
    req('GET', EVIDENCE + '/health', expected=503)
    save()
    emit('RabbitMQ-fora-503-objeto-preservado-saude-DOWN')


def broker_recovered():
    wait(EVIDENCE + '/health')
    evidence_id = CONTEXT['broker_down_id']
    # O broker caiu antes da recriação do serviço. Nenhum novo upload deve ser
    # necessário para recuperar o aviso que ficou persistido no volume.
    until = time.monotonic() + 30
    while time.monotonic() < until:
        drain()
        if CONTEXT.get('message_counts', {}).get(evidence_id, 0):
            break
        time.sleep(1)
    check(CONTEXT.get('message_counts', {}).get(evidence_id, 0) == 1, 'Aviso pendente não recuperado autonomamente após recriação')
    wire = CONTEXT['messages'][evidence_id]
    check(wire == {**CONTEXT['legacy_pending_payload'], 'connection_id': CONTEXT['legacy_pending_connection']},
          'Recuperação alterou o recibo original ou perdeu a conexão persistida')
    upload(evidence_id, token=CONTEXT['participants'][1]['proof'], expected=200)
    check(len(versions(evidence_id, 1)) == 1, 'Broker recuperado regravou objeto')
    drain()
    check(CONTEXT['message_counts'][evidence_id] == 1, 'Aviso não recuperado exatamente uma vez no cenário normal')
    emit('RabbitMQ-recuperado-recibo-legado-com-origem-e-metadados-preservados')


def prepare_restart():
    with sqlite3.connect('/evidence-state/receipts.sqlite3') as db:
        payload, connection_id, state = db.execute(
            'SELECT payload, connection_id, state FROM receipts WHERE evidence_id = ?',
            (CONTEXT['broker_down_id'],),
        ).fetchone()
    legacy = json.loads(payload)
    check(state == 2 and 'connection_id' not in legacy,
          'O fixture de recuperação deve conter recibo legado pendente')
    CONTEXT['legacy_pending_payload'] = legacy
    CONTEXT['legacy_pending_connection'] = connection_id

    evidence_id = str(uuid4())
    participant = CONTEXT['participants'][1]
    payload = dict(evidence_id=evidence_id, storage_key=storage_key(evidence_id, 1),
        sha256=hashlib.sha256(JPEG).hexdigest(), size_bytes=len(JPEG), received_at=datetime.now(timezone.utc).isoformat())
    # Serviço parado pelo executor: simula queda entre PUT e persistência do resultado.
    s3().put_object(Bucket=BUCKET, Key=payload['storage_key'], Body=JPEG)
    with sqlite3.connect('/evidence-state/receipts.sqlite3') as db:
        db.execute('INSERT INTO receipts VALUES (?, ?, ?, ?, ?, 1)', (
            evidence_id, CONTEXT['session_id'], participant['participation_id'], participant['connection_id'], json.dumps(payload)))
    CONTEXT['uncertain_id'] = evidence_id
    save()
    emit('preparacao-queda-entre-PUT-e-registro-local')


def restarted():
    wait(EVIDENCE + '/health')
    upload(CONTEXT['valid_id'], expected=200)
    check(len(versions(CONTEXT['valid_id'])) == 1, 'Reinício perdeu idempotência')
    response = upload(CONTEXT['uncertain_id'], token=CONTEXT['participants'][1]['proof'], expected=503)
    check(response.json()['code'] == 'storage_reconciliation_required', 'Gravação incerta foi assumida recebida')
    check(len(versions(CONTEXT['uncertain_id'], 1)) == 1, 'Gravação incerta sobrescreveu objeto')
    drain()
    check(CONTEXT['message_counts'][CONTEXT['valid_id']] == 1, 'Reinício duplicou aviso')
    check(CONTEXT['message_counts'].get(CONTEXT['uncertain_id'], 0) == 0, 'Reinício avisou sem comprovação')
    emit('reinicio-idempotencia-duravel-e-gravacao-incerta-sem-sucesso-falso')


def minio_down():
    evidence_id = str(uuid4())
    CONTEXT['minio_down_id'] = evidence_id
    response = upload(evidence_id, token=CONTEXT['participants'][1]['proof'], expected=503)
    check(int(response.headers['Retry-After']) > 0, 'MinIO fora sem Retry-After')
    drain()
    check(CONTEXT['message_counts'].get(evidence_id, 0) == 0, 'MinIO fora publicou aviso')
    req('GET', EVIDENCE + '/health', expected=503)
    save()
    emit('MinIO-fora-503-sem-aviso')


def final():
    wait(EVIDENCE + '/health')
    upload(CONTEXT['minio_down_id'], token=CONTEXT['participants'][1]['proof'], expected=200)
    check(len(versions(CONTEXT['minio_down_id'], 1)) == 1, 'Recuperação MinIO não criou um objeto')
    emit('MinIO-recuperado-envio-concluido')
    response = req('GET', EVIDENCE + '/metrics', expected=200)
    check('argos_evidence_http_requests_total' in response.text and 'status_class="4xx"' in response.text, 'Métricas ausentes')
    check(all(participant['connection_id'] not in response.text for participant in CONTEXT['participants']), 'Métrica com id de alta cardinalidade')
    emit('health-metrics-sem-ids-ou-segredos')
    emit('MQ-008-completo-EVD-014-NFR-22B', 'BLOCKED', reason='T23-ainda-sem-consumidor-real')
    emit('CT-073-completo', 'BLOCKED', reason='T25-ainda-sem-envio-no-cliente-real')
    emit('ambiente-completo-com-relatorios', 'BLOCKED', reason='argos-report-develop-ainda-sem-aplicacao-executavel')
    emit('EVD-013-autorizar-novo-id-pendente-pelo-evento', 'BLOCKED', reason='token-autoriza-conexao-validacao-do-evento-na-T23')
    drain()
    save()


if __name__ == '__main__':
    if STATE.exists():
        CONTEXT.update(json.loads(STATE.read_text(encoding='utf-8')))
    phases = {'initial': initial, 'broker-down': broker_down, 'broker-recovered': broker_recovered,
              'prepare-restart': prepare_restart, 'restarted': restarted, 'minio-down': minio_down, 'final': final}
    phases[sys.argv[1]]()
