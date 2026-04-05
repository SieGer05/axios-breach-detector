#!/usr/bin/env python3
"""
axios-breach-detector -- Cross-Platform Detection Script
github.com/SieGer05/axios-breach-detector

Checks all indicators of compromise from the axios supply chain attack
(March 31, 2026) that affected axios@1.14.1 and axios@0.30.4.

Usage:
    python -m venv venv
    source venv/bin/activate      # macOS / Linux
    venv\\Scripts\\activate         # Windows
    pip install -r requirements.txt
    python check.py
"""

import os
import sys
import platform
import subprocess
import hashlib
import re
import socket
from pathlib import Path
from datetime import datetime

try:
    from colorama import init, Fore, Style, Back
    init(autoreset=True)
    MAG   = Fore.MAGENTA
    DMAG  = Fore.MAGENTA + Style.DIM
    WHT   = Fore.WHITE + Style.BRIGHT
    GRY   = Style.DIM + Fore.WHITE
    GRN   = Fore.GREEN
    RED   = Fore.RED
    YLW   = Fore.YELLOW
    RST   = Style.RESET_ALL
except ImportError:
    print("[ERROR] colorama not found. Run: pip install -r requirements.txt")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BAD_VERSIONS   = {"1.14.1", "0.30.4"}
BAD_PACKAGES   = {"plain-crypto-js"}
C2_IP          = "142.11.206.73"
C2_DOMAIN      = "sfrclak.com"
C2_PORT        = 8000
XOR_KEY        = "OrDeR_7077"
CAMPAIGN_ID    = "6202033"

KNOWN_HASHES = {
    "axios@1.14.1":         "2553649f2322049666871cea80a5d0d6adc700ca",
    "axios@0.30.4":         "d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71",
    "plain-crypto-js@4.2.1":"07d889e2dadce6f3910dcbc253317d28ca61c766",
}

ATTACKER_EMAILS = {"ifstap@proton.me", "nrwise@proton.me"}

OS_NAME = platform.system()   # "Darwin", "Windows", "Linux"

found = False

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------

def ok(msg):
    print(f"       {MAG}[{RST}{GRN}+{RST}{MAG}]{RST} {GRY}{msg}{RST}")

def hit(msg):
    global found
    found = True
    print(f"       {MAG}[{RST}{RED}!{RST}{MAG}]{RST} {RED}{msg}{RST}")

def warn(msg):
    print(f"       {MAG}[{RST}{YLW}*{RST}{MAG}]{RST} {YLW}{msg}{RST}")

def info(msg):
    print(f"       {MAG}[{RST}{GRY}>{RST}{MAG}]{RST} {GRY}{msg}{RST}")

def detail(msg):
    print(f"           {RED}{msg}{RST}")

def section(index, label):
    print()
    print(f"  {MAG}--[ {index} ]--  {label}{RST}")
    print(f"  {DMAG}{'--' * 25}{RST}")

def run(cmd, shell=True, timeout=10):
    """Run a shell command, return stdout or empty string on failure."""
    try:
        result = subprocess.run(
            cmd, shell=shell, capture_output=True, text=True, timeout=timeout
        )
        return result.stdout.strip()
    except Exception:
        return ""

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

def banner():
    w = 50
    border = "=" * w
    print()
    print(f"  {MAG}##{border}##{RST}")
    print(f"  {MAG}##{'':^{w}}##{RST}")
    print(f"  {MAG}##{'axios-breach-detector  v1.0':^{w}}##{RST}")
    print(f"  {MAG}##{'Axios Supply Chain Attack -- All Platforms':^{w}}##{RST}")
    print(f"  {MAG}##{'':^{w}}##{RST}")
    label = "by "
    name  = "SieGer"
    pad   = w - len(label) - len(name)
    lpad  = pad // 2
    rpad  = pad - lpad
    print(f"  {MAG}##{ ' ' * lpad}{label}{RST}{WHT}{name}{RST}{MAG}{ ' ' * rpad}##{RST}")
    print(f"  {MAG}##{border}##{RST}")
    print()
    print(f"  {GRY}Platform     : {OS_NAME} {platform.release()}{RST}")
    print(f"  {GRY}Scan started : {datetime.now().strftime('%Y-%m-%d  %H:%M:%S')}{RST}")
    print()

# ---------------------------------------------------------------------------
# Check 1 — npm axios version
# ---------------------------------------------------------------------------

def check_npm_version():
    section("1/8", "Installed axios version (npm)")
    if not _cmd_exists("npm"):
        info("npm not found -- skipped")
        return

    for flag in ["", "-g"]:
        output = run(f"npm list {flag} axios 2>/dev/null" if OS_NAME != "Windows"
                     else f"npm list {flag} axios 2>nul")
        for ver in BAD_VERSIONS:
            if ver in output:
                hit(f"Compromised axios@{ver} found" + (" (global)" if flag == "-g" else ""))
                for line in output.splitlines():
                    if ver in line:
                        detail(line.strip())

    # Check if we got any bad hit — if not, ok
    output_local  = run("npm list axios 2>/dev/null" if OS_NAME != "Windows" else "npm list axios 2>nul")
    output_global = run("npm list -g axios 2>/dev/null" if OS_NAME != "Windows" else "npm list -g axios 2>nul")
    if not any(v in (output_local + output_global) for v in BAD_VERSIONS):
        ok("No compromised axios version in npm (local or global)")

# ---------------------------------------------------------------------------
# Check 2 — Lockfile integrity
# ---------------------------------------------------------------------------

def check_lockfile():
    section("2/8", "Lockfile integrity")
    pattern = re.compile(r"1\.14\.1|0\.30\.4|plain-crypto-js")
    checked = False

    for lockfile in ["package-lock.json", "yarn.lock"]:
        p = Path(lockfile)
        if p.exists():
            checked = True
            matches = [l.strip() for l in p.read_text(errors="ignore").splitlines()
                       if pattern.search(l)]
            if matches:
                hit(f"Compromised reference found in {lockfile}")
                for m in matches[:5]:
                    detail(m)
            else:
                ok(f"{lockfile} is clean")

    if not checked:
        info("No lockfile found in current directory -- skipped")

# ---------------------------------------------------------------------------
# Check 3 — Git history
# ---------------------------------------------------------------------------

def check_git_history():
    section("3/8", "Lockfile git history (forensic source of truth)")
    if not Path(".git").is_dir():
        info("Not a git repository -- skipped")
        return

    output = run(
        "git log -p -- package-lock.json yarn.lock 2>/dev/null",
        timeout=30
    )
    hits = [l.strip() for l in output.splitlines() if "plain-crypto-js" in l]
    if hits:
        warn("plain-crypto-js appeared in lockfile git history")
        for h in hits[:5]:
            detail(h)
        info("System may have been exposed even if node_modules is now clean")
    else:
        ok("No trace of plain-crypto-js in git history")

# ---------------------------------------------------------------------------
# Check 4 — Malicious package in node_modules
# ---------------------------------------------------------------------------

def check_node_modules():
    section("4/8", "Malicious package in node_modules")
    bad_path = Path("node_modules") / "plain-crypto-js"
    if bad_path.exists():
        hit("node_modules/plain-crypto-js EXISTS -- malicious package present")
        setup = bad_path / "setup.js"
        if setup.exists():
            hit(f"setup.js (dropper) still present ({setup.stat().st_size} bytes)")
    else:
        ok("plain-crypto-js not found in node_modules")
        info("Note: malware self-destructs -- absence alone is not proof of safety")

# ---------------------------------------------------------------------------
# Check 5 — SHA-1 hash verification of installed axios
# ---------------------------------------------------------------------------

def check_hashes():
    section("5/8", "Axios package SHA-1 integrity")

    def sha1_file(path):
        h = hashlib.sha1()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return None

    candidates = list(Path(".").rglob("node_modules/axios/package.json"))
    if not candidates:
        info("No axios installation found in current directory")
        return

    flagged = False
    for pkg_json in candidates:
        digest = sha1_file(pkg_json)
        if digest in KNOWN_HASHES.values():
            label = next(k for k, v in KNOWN_HASHES.items() if v == digest)
            hit(f"SHA-1 matches known malicious package: {label}")
            detail(f"File : {pkg_json}")
            detail(f"SHA-1: {digest}")
            flagged = True

    if not flagged:
        ok("axios package.json SHA-1 does not match known malicious hashes")

# ---------------------------------------------------------------------------
# Check 6 — RAT artifacts on disk
# ---------------------------------------------------------------------------

def check_rat_artifacts():
    section("6/8", "RAT artifacts on disk")
    any_hit = False

    if OS_NAME == "Darwin":
        rat = Path("/Library/Caches/com.apple.act.mond")
        if rat.exists():
            hit(f"macOS RAT found  ->  {rat}")
            detail(f"Size : {rat.stat().st_size} bytes")
            detail(f"Modified : {datetime.fromtimestamp(rat.stat().st_mtime)}")
            any_hit = True
        else:
            ok("macOS RAT artifact not found  (/Library/Caches/com.apple.act.mond)")

    if OS_NAME == "Windows":
        programdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
        temp        = os.environ.get("TEMP", os.environ.get("TMP", "C:\\Temp"))
        targets = {
            "wt.exe (Windows RAT)":    Path(programdata) / "wt.exe",
            "6202033.vbs (VBScript)":  Path(temp) / "6202033.vbs",
            "6202033.ps1 (PowerShell)":Path(temp) / "6202033.ps1",
        }
        for label, path in targets.items():
            if path.exists():
                hit(f"{label}  ->  {path}")
                detail(f"Size: {path.stat().st_size} bytes")
                any_hit = True
            else:
                ok(f"{label} not found")

    if OS_NAME == "Linux":
        rat = Path("/tmp/ld.py")
        if rat.exists():
            hit(f"Linux RAT found  ->  {rat}")
            detail(f"Size : {rat.stat().st_size} bytes")
            detail(f"Modified : {datetime.fromtimestamp(rat.stat().st_mtime)}")
            any_hit = True
        else:
            ok("Linux RAT artifact not found  (/tmp/ld.py)")

    tmpdir = os.environ.get("TMPDIR", "/tmp")
    campaign_tmp = Path(tmpdir) / CAMPAIGN_ID
    if campaign_tmp.exists():
        hit(f"Campaign temp directory found  ->  {campaign_tmp}")
        any_hit = True

    if not any_hit and OS_NAME not in ("Darwin", "Windows", "Linux"):
        info(f"Unknown OS ({OS_NAME}) -- skipped RAT artifact check")

# ---------------------------------------------------------------------------
# Check 7 — C2 network connections
# ---------------------------------------------------------------------------

def check_c2():
    section("7/8", "C2 network connections")
    any_hit = False

    if OS_NAME == "Windows":
        output = run("netstat -an")
    else:
        output = run("netstat -an 2>/dev/null || ss -tn 2>/dev/null")

    for line in output.splitlines():
        if C2_IP in line:
            hit(f"Active connection to C2 IP  ->  {C2_IP}")
            detail(line.strip())
            any_hit = True
            break

    if not any_hit:
        ok(f"No active connections to {C2_IP}")

    # DNS resolution check
    try:
        resolved = socket.gethostbyname(C2_DOMAIN)
        if resolved == C2_IP:
            warn(f"{C2_DOMAIN} resolves to {resolved} (C2 domain still live)")
        else:
            info(f"{C2_DOMAIN} resolves to {resolved} (different IP -- may be sinkholed)")
    except socket.gaierror:
        ok(f"{C2_DOMAIN} does not resolve (domain likely taken down)")

    # DNS log check (Linux/macOS only)
    if OS_NAME in ("Darwin", "Linux"):
        dns_out = run(f"grep -r '{C2_DOMAIN}' /var/log/ 2>/dev/null | head -5")
        if dns_out:
            warn(f"DNS queries to {C2_DOMAIN} found in system logs")
            for line in dns_out.splitlines()[:3]:
                detail(line.strip())
        else:
            ok(f"No {C2_DOMAIN} queries found in /var/log/")

# ---------------------------------------------------------------------------
# Check 8 — System-wide axios scan
# ---------------------------------------------------------------------------

def check_system_wide():
    section("8/8", "System-wide axios scan")
    info("Scanning for axios installations across the filesystem (may take a moment)...")

    if OS_NAME == "Windows":
        search_roots = [Path("C:\\")]
    elif OS_NAME == "Darwin":
        search_roots = [Path("/Users"), Path("/usr/local"), Path("/opt")]
    else:
        search_roots = [Path("/home"), Path("/usr"), Path("/opt"), Path("/root")]

    pattern = re.compile(r'"version"\s*:\s*"(1\.14\.1|0\.30\.4)"')
    flagged = []

    for root in search_roots:
        if not root.exists():
            continue
        try:
            for pkg in root.rglob("node_modules/axios/package.json"):
                try:
                    content = pkg.read_text(errors="ignore")
                    m = pattern.search(content)
                    if m:
                        flagged.append((str(pkg), m.group(1)))
                except (PermissionError, OSError):
                    pass
        except (PermissionError, OSError):
            pass

    if flagged:
        hit(f"Found {len(flagged)} compromised axios installation(s) on this system:")
        for path, ver in flagged:
            detail(f"axios@{ver}  ->  {path}")
    else:
        ok("No compromised axios installations found system-wide")

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

def summary():
    global found
    w = 50
    border = "=" * w

    print("\n")
    if found:
        print(f"  {RED}!!{border}!!{RST}")
        print(f"  {RED}!!{'POTENTIAL COMPROMISE DETECTED':^{w}}!!{RST}")
        print(f"  {RED}!!{border}!!{RST}")
        print()
        print(f"  {WHT}Immediate steps:{RST}")
        steps = [
            ("Pin axios:      ", "npm install axios@1.14.0 --save-exact", YLW),
            ("Reinstall deps: ", "rm -rf node_modules && npm ci", YLW),
            ("Rotate ALL credentials (npm tokens, SSH, API keys, cloud creds)", "", GRY),
            ("Block at firewall: ", f"{C2_DOMAIN}  /  {C2_IP}", YLW),
            ("RAT found?  ->  Full system rebuild required", "", RED),
        ]
        for i, (label, cmd, color) in enumerate(steps, 1):
            if cmd:
                print(f"  {MAG}  {i}  {RST}{GRY}{label}{RST}{color}{cmd}{RST}")
            else:
                print(f"  {MAG}  {i}  {RST}{color}{label}{RST}")
    else:
        print(f"  {GRN}++{border}++{RST}")
        print(f"  {GRN}++{'ALL CLEAR':^{w}}++{RST}")
        print(f"  {GRN}++{border}++{RST}")
        print()
        print(f"  {WHT}Recommended hardening:{RST}")
        tips = [
            "npm install axios@1.14.0 --save-exact",
            "npm config set min-release-age 3",
            "Add ignore-scripts=true to your .npmrc",
            "Use npm ci instead of npm install in CI/CD",
        ]
        for tip in tips:
            print(f"  {GRY}    >  {tip}{RST}")

    print()
    print(f"  {GRY}Scan finished: {datetime.now().strftime('%Y-%m-%d  %H:%M:%S')}{RST}")
    print()
    print(f"  {DMAG}github.com/SieGer05/axios-breach-detector{RST}")
    print()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _cmd_exists(cmd):
    """Check whether a CLI command is available on PATH."""
    check = "where" if OS_NAME == "Windows" else "which"
    return bool(run(f"{check} {cmd}"))

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    banner()
    check_npm_version()
    check_lockfile()
    check_git_history()
    check_node_modules()
    check_hashes()
    check_rat_artifacts()
    check_c2()
    check_system_wide()
    summary()
