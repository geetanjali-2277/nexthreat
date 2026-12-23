from pwdlib import PasswordHash

_hasher = PasswordHash.recommended()      # Argon2id with safe default settings

# Used when the username does not exist, so a wrong username takes as long as a wrong password
DUMMY_HASH = _hasher.hash("not-a-real-password-just-for-timing")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password, password_hash)
    except Exception:            # a malformed hash must never crash the login
        return False