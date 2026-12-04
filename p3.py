import hashlib, hmac, secrets, string

pool = string.ascii_letters + string.digits + string.punctuation
p = ''.join(secrets.choice(pool) for _ in range(16))

checks = [
    len(p) >= 12,
    any(c.isupper() for c in p),
    any(c.islower() for c in p),
    any(c.isdigit() for c in p),
    any(c in string.punctuation for c in p)
]

s = sum(checks)
strength = "STRONG" if s == 5 else "MEDIUM" if s >= 3 else "WEAK"

salt = secrets.token_hex(16)
hash_pwd = lambda x: hashlib.sha256((salt+x).encode()).hexdigest()
h = hash_pwd(p)

print("Password:", p)
print("Strength:", strength, s, "/5")
print("Salt:", salt)
print("SHA-256:", h)
print("Verify Correct:", hmac.compare_digest(hash_pwd(p), h))
print("Verify Incorrect:", hmac.compare_digest(hash_pwd("WrongPass123!"), h))
