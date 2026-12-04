from collections import defaultdict

logs = [
    ("10.0.0.5", "LOGIN_FAIL", 22, 120)
] * 4 + [
    ("10.0.0.8", "CONNECT", 21, 64),
    ("10.0.0.8", "CONNECT", 22, 64),
    ("10.0.0.8", "CONNECT", 80, 64),
    ("10.0.0.8", "CONNECT", 443, 64),
    ("10.0.0.9", "TRANSFER", 443, 150000000),
    ("10.0.0.2", "LOGIN_OK", 443, 500)
]

fails = defaultdict(int)
ports = defaultdict(set)

for ip, event, port, size in logs:
    if event == "LOGIN_FAIL":
        fails[ip] += 1
    ports[ip].add(port)
    if size > 100000000:
        print("ALERT: Large Data Transfer", ip, size/1e6, "MB")

for ip in fails:
    if fails[ip] > 3:
        print("ALERT: Brute Force", ip, fails[ip])

for ip in ports:
    if len(ports[ip]) > 3:
        print("ALERT: Port Scan", ip, sorted(ports[ip]))
