"""Ambiente real isolado da T22. Requer Docker, Python 3 e cryptography.

Credenciais sintéticas são geradas em memória. Nunca lê .env, não altera outros
repositórios e não remove volumes. Resultado JSONL sem tokens/segredos em stdout.
As imagens/base, jobs, realm e topologia vêm do checkout da infra.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--infra-root', type=Path, default=ROOT.parent)
    parser.add_argument('--keep-running', action='store_true')
    args = parser.parse_args()
    infra = args.infra_root.resolve()
    if not (infra / 'compose.yaml').is_file():
        raise SystemExit('Infra não encontrada; informe --infra-root.')
    project = 'argos-t22-' + secrets.token_hex(4)
    env = os.environ.copy()
    env.pop('COMPOSE_FILE', None)
    env.pop('COMPOSE_PROFILES', None)
    # Nomes e variáveis da própria infra, com senhas sintéticas novas para este projeto.
    for line in (infra / '.env.example').read_text(encoding='utf-8').splitlines():
        if line.strip() and not line.lstrip().startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            env[key] = value
    for key in list(env):
        if key in {'ARGOS_DEV_PASSWORD', 'RABBITMQ_DEFAULT_PASS'} or (
            key.startswith(('POSTGRES_', 'KEYCLOAK_', 'RABBITMQ_', 'MINIO_'))
            and (key.endswith('PASSWORD') or key.endswith('SECRET_KEY'))
        ):
            env[key] = secrets.token_urlsafe(24)
    env['T22_INFRA_ROOT'] = infra.as_posix()
    env['T22_EVIDENCE_ROOT'] = ROOT.as_posix()
    assets = ROOT / 'target' / project / 'assets'
    assets.mkdir(parents=True)
    for source, target in (
        ('postgres/init-keycloak-db.sh', 'init-keycloak-db.sh'),
        ('rabbitmq/provision.sh', 'rabbitmq-provision.sh'),
        ('minio/provision.sh', 'minio-provision.sh'),
    ):
        # O checkout Windows pode ter CRLF: copiar a lógica sem alterar a infra.
        (assets / target).write_bytes((infra / source).read_bytes().replace(b'\r\n', b'\n'))
    env['T22_ASSETS'] = assets.as_posix()
    env['T22_SIGNING_KEY'] = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    command = ['docker', 'compose', '--project-name', project, '--project-directory', str(infra),
               '--env-file', str(infra / '.env.example'), '-f', str(infra / 'compose.yaml'),
               '-f', str(ROOT / 'tests/compose.integration.yaml')]

    def compose(*arguments, capture=False, check=True):
        return subprocess.run(command + list(arguments), env=env, check=check, text=True,
                              encoding='utf-8', errors='replace', capture_output=capture)

    def phase(name):
        result = compose('run', '--rm', '--no-deps', '-T', 'test-runner', name, capture=True, check=False)
        # O runner imprime apenas casos e códigos, nunca corpos de respostas/tokens.
        for line in result.stdout.splitlines():
            if line.startswith('{'):
                print(line, flush=True)
                with (assets.parent / 'results.jsonl').open('a', encoding='utf-8') as output:
                    output.write(line + '\n')
        if result.returncode:
            print(json.dumps({'phase': name, 'status': 'FAIL', 'runner_exit': result.returncode}), flush=True)
            # Tracebacks podem conter dados de fixtures; mantê-los fora da evidência pública.
            diagnostics = ROOT / 'target' / (project + '-runner-error.txt')
            diagnostics.parent.mkdir(exist_ok=True)
            diagnostics.write_text(result.stderr, encoding='utf-8')
            raise RuntimeError(f'Fase {name} falhou; diagnóstico local em target/.')

    print(json.dumps({'project': project, 'status': 'STARTED'}), flush=True)
    try:
        compose('config', '--quiet')
        compose('build', 'test-runner', 'api', 'evidence', 'dashboard', 'minio', 'minio-init', 'rabbitmq-init')
        compose('up', '-d', 'postgres', 'rabbitmq', 'rabbitmq-init', 'minio', 'minio-init', 'keycloak', 'api', 'evidence', 'dashboard', 'proxy')
        phase('initial')
        compose('stop', 'rabbitmq')
        phase('broker-down')
        compose('stop', 'evidence')
        phase('prepare-restart')
        compose('up', '-d', '--no-deps', '--force-recreate', 'evidence')
        compose('start', 'rabbitmq')
        phase('broker-recovered')
        phase('restarted')
        compose('stop', 'minio')
        phase('minio-down')
        compose('start', 'minio')
        phase('final')
        compose('ps', '-a')
    finally:
        if not args.keep_running:
            # Só este projeto, sem -v: volumes preservados para revisão.
            compose('stop', check=False)
        print(json.dumps({'project': project, 'volumes': 'preserved', 'credentials': 'ephemeral'}), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        print(json.dumps({'status': 'FAIL', 'error': str(error)}), flush=True)
        sys.exit(1)
