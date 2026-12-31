"""Messages are encrypted at rest: a unique plaintext probe sent through chat must not appear in Postgres.
Needs `docker compose exec` (run from the project root) and makes one paid chat call."""
import shutil
import subprocess

import pytest

from helpers import unique

pytestmark = [pytest.mark.docker, pytest.mark.llm]


def psql(secrets_, sql: str) -> str:
    if not shutil.which("docker"):
        pytest.skip("docker not available")
    user, db = secrets_.get("POSTGRES_USER") or "secretariat", secrets_.get("POSTGRES_DB") or "secretariat"
    out = subprocess.run(["docker", "compose", "exec", "-T", "postgres", "psql", "-U", user, "-d", db, "-tAc", sql],
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        pytest.skip(f"psql via docker compose failed: {out.stderr[:200]}")
    return out.stdout.strip()


def test_no_plaintext_in_db(api, secrets_):
    probe = unique("plaintextprobe")
    r = api.chat("maria.student", f"Πότε είναι η επαναληπτική εξεταστική; ({probe})")
    assert r.http_status == 200
    assert psql(secrets_, f"SELECT count(*) FROM messages WHERE position('{probe}' in encode(ciphertext,'escape')) > 0") == "0"
    assert psql(secrets_, f"SELECT count(*) FROM audit_logs WHERE metadata::text LIKE '%{probe}%'") == "0"
    assert psql(secrets_, "SELECT count(*) FROM messages WHERE octet_length(ciphertext) < 28") == "0"
    keys = psql(secrets_, "SELECT DISTINCT key_id FROM messages")
    assert keys, "no key_id recorded"
