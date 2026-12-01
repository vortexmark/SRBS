from modules.sandbox import SandboxManager
from modules.validator import PathValidator, SecurityException

# 1. Initialize and generate sandbox dummy files
manager = SandboxManager()
manager.create_dummy_files()

# 2. Check detected files
files = manager.list_files()
print(f"[+] Discovered {len(files)} files within sandbox:")
for f in files:
    print(f"  - {f.name}")

# 3. Test safety guardrail against an out-of-bounds path traversal
validator = PathValidator()
print("\n[*] Testing safety validation against path traversal attack...")

try:
    validator.validate("../outside_file.txt")
except SecurityException as e:
    print(f"[SUCCESS] Guardrail blocked traversal: {e}")