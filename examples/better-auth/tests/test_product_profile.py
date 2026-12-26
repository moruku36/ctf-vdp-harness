"""Product-profile acceptance, never an anomaly or vulnerability verdict."""
import datetime
import json
import os
from pathlib import Path
import socket
import subprocess

ROOT = Path('/opt/better-auth-profile')
SOURCE_COMMIT = '5ee18a9c2e01f481a444436ad7d6eee6181df87a'


def test_environment():
    provenance = json.loads((ROOT / 'provenance.json').read_text())
    assert provenance['version'] == '1.7.32'
    assert provenance['source_commit'] == SOURCE_COMMIT
    assert provenance['distribution'] == 'official npm release'
    assert os.geteuid() == 1000
    assert os.environ['NODE_ENV'] == 'production'
    assert {name for _, name in socket.if_nameindex()} == {'lo'}
    assert datetime.datetime.now(datetime.timezone.utc) < datetime.datetime.fromisoformat(provenance['deadline'].replace('Z', '+00:00'))


def _case(name):
    deadline = datetime.datetime.fromisoformat(os.environ['BA_PROFILE_DEADLINE_UTC'].replace('Z', '+00:00'))
    remaining = (deadline - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    assert remaining > 15, 'Insufficient authorized time to start a product control'
    result = subprocess.run(
        ['/usr/local/bin/node', str(ROOT / 'run_case.mjs'), name],
        cwd=ROOT, capture_output=True, text=True, timeout=min(90, remaining),
    )
    lines = [line for line in result.stdout.splitlines() if line.startswith('{')]
    assert lines, 'Product fixture did not emit a sanitized result'
    summary = json.loads(lines[-1])
    # Print only sanitized facts; cookies, passwords and verification URLs stay in memory.
    print(json.dumps(summary, sort_keys=True))
    assert result.returncode == 0, summary.get('failed_stage', 'fixture process failed')
    assert summary['completed'] and all(item['passed'] for item in summary['checks'])
    assert summary['server_closed'] and summary['database_closed'] and summary['database_removed']
    assert summary['confirmed_vulnerabilities'] == 0


def test_owner_update():
    _case('owner_update')


def test_member_update_denied():
    _case('member_update_denied')


def test_cross_org_read_denied():
    _case('cross_org_read_denied')
