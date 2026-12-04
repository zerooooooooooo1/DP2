code = [
    'url = "http://api.example.com/login"',
    'password = "super_secret_password"',
    'print("Starting app...")',
    'result = eval(input("Enter expression: "))',
    'os.system("ls -la")'
]

rules = [
    ("CRITICAL", "Dangerous function call", ["eval(", "exec(", "os.system("]),
    ("HIGH", "Hardcoded credential", ["password", "api_key", "secret"]),
    ("MEDIUM", "Insecure HTTP URL", ["http://"])
]

for sev, issue, patterns in rules:
    for i, line in enumerate(code, 1):
        if any(p in line for p in patterns):
            print(f"[{sev}] Line {i}: {issue} -> {line}")
