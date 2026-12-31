from app.security import passwords


def test_hash_and_verify():
    h = passwords.hash_password("correct horse battery")
    assert h.startswith("$argon2id$")
    assert passwords.verify_password(h, "correct horse battery")
    assert not passwords.verify_password(h, "wrong")
    assert not passwords.verify_password("not-a-hash", "x")
    assert not passwords.needs_rehash(h)
    assert passwords.needs_rehash("$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo")


def test_salted():
    assert passwords.hash_password("same") != passwords.hash_password("same")


def test_dummy_verify_does_not_raise():
    passwords.dummy_verify("anything")


async def test_async_variants():
    h = await passwords.hash_password_async("pw-123456789012")
    assert await passwords.verify_password_async(h, "pw-123456789012")
