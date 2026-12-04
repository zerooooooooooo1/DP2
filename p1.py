import os

f = "app.conf"
open(f, "w").write("password=admin123\ndebug=True\nssl=False\n")
os.chmod(f, 0o777)

text = open(f).read()

if "password=" in text:
    print("[CRITICAL] Plaintext password found")
    print(" -> Remediation: Use environment variables.")

if os.stat(f).st_mode & 0o077:
    print("[HIGH] Insecure file permissions")
    print(" -> Remediation: Use chmod 600.")

if "ssl=False" in text:
    print("[HIGH] SSL/TLS is disabled")
    print(" -> Remediation: Set ssl=True.")

if "debug=True" in text:
    print("[MEDIUM] Debug mode enabled")
    print(" -> Remediation: Set debug=False.")
