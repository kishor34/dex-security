import subprocess

key_path = r"C:\Users\Administrator\Desktop\Dex\Dex-OldAppReference\backend\app\keys\id_rsa"
commands = [
    "sudo chown -R ubuntu:ubuntu /mnt/data/dex/dex-security/services 2>/dev/null || true",
    "cd /mnt/data/dex/dex-security/services && git fetch origin && git reset --hard origin/main",
    "docker restart dex-security-backend",
]

remote_cmd = " && ".join(commands)

print("Deploying Security Studio to remote VM (150.230.41.134)...")
try:
    res = subprocess.run(
        ["ssh", "-i", key_path, "-o", "StrictHostKeyChecking=no", "ubuntu@150.230.41.134", remote_cmd],
        capture_output=True,
        text=True,
    )
    print("STDOUT:")
    print(res.stdout)
    if res.stderr:
        print("STDERR:")
        print(res.stderr)
except Exception as e:
    print(f"Remote deployment execution error: {e}")
