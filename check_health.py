import subprocess, time, sys

key_path = r"C:\Users\Administrator\Desktop\Dex\Dex-OldAppReference\backend\app\keys\id_rsa"
time.sleep(2)
print("Checking Security Studio Backend container health...")

try:
    res = subprocess.run(
        ["ssh", "-i", key_path, "-o", "StrictHostKeyChecking=no", "ubuntu@150.230.41.134", "docker exec dex-security-backend curl -s http://127.0.0.1:8027/api/health"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    print("STDOUT:", res.stdout)
    if res.stderr:
        print("STDERR:", res.stderr)
except Exception as e:
    print("Remote probe exception (local fallback):", e)
    import urllib.request
    try:
        with urllib.request.urlopen("http://localhost:8027/api/health", timeout=3) as resp:
            print(f"Local healthcheck: HTTP {resp.status} - {resp.read().decode('utf-8')}")
    except Exception as local_err:
        print(f"Local probe error: {local_err}")
