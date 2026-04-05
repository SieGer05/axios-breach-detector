# axios-breach-detector

> Detect and defend against the Axios npm supply chain attack — scripts, IOCs, and step-by-step remediation.

---

## What Happened

On **March 31, 2026**, the npm package **axios** — one of the most downloaded JavaScript libraries in existence (~100M weekly downloads) — was compromised in a sophisticated supply chain attack.

An attacker gained access to the lead maintainer's npm account, injected a phantom dependency that silently deploys a cross-platform Remote Access Trojan (RAT), and then **self-destructed all evidence** — leaving the installed package looking completely clean.

Two versions were poisoned within a **39-minute window**:

| Compromised | Safe Replacement |
|-------------|-----------------|
| `axios@1.14.1` | `axios@1.14.0` |
| `axios@0.30.4` | `axios@0.30.3` |

---

## Am I Affected?

**Quick check:**

```bash
npm list axios
npm list -g axios
```

If the output shows `1.14.1` or `0.30.4` — you are in the affected range.

### Run the Detection Script

**macOS / Linux:**
```bash
curl -sL https://raw.githubusercontent.com/SieGer05/axios-breach-detector/main/check.sh | bash
```

Or locally:
```bash
git clone https://github.com/SieGer05/axios-breach-detector.git
cd axios-breach-detector
bash check.sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/SieGer05/axios-breach-detector/main/check.ps1 | iex
```

Or locally:
```powershell
git clone https://github.com/SieGer05/axios-breach-detector.git
cd axios-breach-detector
.\check.ps1
```

The scripts check **6 indicators**: axios version, lockfile, git history, malicious dependency, RAT artifacts, and C2 connections.

### Python Script — All Platforms (Recommended)

The Python script runs on **Windows, macOS, and Linux** with no platform-specific setup and covers **8 checks** including SHA-1 hash verification and a full system-wide scan.

**Requirements:** Python 3.8+

```bash
git clone https://github.com/SieGer05/axios-breach-detector.git
cd axios-breach-detector

# Create and activate virtual environment
python -m venv venv

# macOS / Linux:
source venv/bin/activate

# Windows (PowerShell):
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run
python check.py
```

**What it checks (8 indicators):**

| # | Check |
|---|-------|
| 1 | npm axios version (local + global) |
| 2 | Lockfile integrity (`package-lock.json`, `yarn.lock`) |
| 3 | Git history for `plain-crypto-js` traces |
| 4 | `node_modules/plain-crypto-js` presence |
| 5 | SHA-1 hash of installed axios against known malicious hashes |
| 6 | RAT artifacts on disk (platform-specific paths) |
| 7 | Active C2 connections + DNS resolution + system logs |
| 8 | System-wide axios scan across the filesystem |

---

## Attack Timeline

| Time (UTC) | Event |
|------------|-------|
| ~18h before | Clean decoy `plain-crypto-js@4.2.0` published by `nrwise@proton.me` to avoid suspicion |
| Mar 31 — 23:59:12 | `plain-crypto-js@4.2.1` (the malicious version) published to npm |
| Mar 31 — 00:05:41 | Socket's automated detection flagged it — **6 minutes later** |
| +39 min window | Both `axios@1.14.1` (1.x branch) and `axios@0.30.4` (0.x branch) poisoned and pushed directly to registry |
| Shortly after | Huntress confirmed 100+ compromised hosts |

> **Key detail:** The malicious releases were published via the npm CLI directly, **bypassing GitHub Actions OIDC Trusted Publishing** entirely. No GitHub tags exist for the compromised versions — v1.14.0 remains the latest visible tag on GitHub.

---

## How It Worked — The Full Attack Chain

```
Attacker obtains long-lived npm token for jasonsaayman's account
          |
          v
Changes account email to ifstap@proton.me
          |
          v
Adds one line to axios package.json:
  "plain-crypto-js": "^4.2.1"   <-- never imported, just a hook
          |
          v
npm install runs postinstall hook in plain-crypto-js
          |
          v
setup.js (4209 bytes) executes — detects OS via os.platform()
          |
     .----|----.
     |         |
  macOS      Windows      Linux
  Mach-O     wt.exe       ld.py
  binary     (PowerShell) (Python)
     |         |           |
     '-----.---'           |
           |               |
           v               v
      RAT beacons to C2 every 60s
      sfrclak.com:8000/6202033
           |
           v
   setup.js self-destructs:
   - deletes itself
   - deletes malicious package.json
   - renames clean package.md -> package.json
   Result: installed directory looks completely normal
```

### Why Any Project Was Vulnerable

If your `package.json` used a caret range like `^1.14.0` or `^0.30.0`, **npm would automatically upgrade** to the compromised version on the next `npm install`. No action required from you — the version bump happened silently.

---

## Malware Deep Dive

### Obfuscation

The dropper used a custom two-layer encoding to hide all 18 sensitive strings (C2 URL, shell commands, file paths, module names):

- **Layer 1** — Reversed Base64 with underscore-to-padding substitution
- **Layer 2** — XOR cipher with key `OrDeR_7077`, indexed character selection, constant 333

This was designed specifically to evade signature-based detection tools.

### C2 Infrastructure

| Property | Value |
|----------|-------|
| Domain | `sfrclak.com` |
| IP | `142.11.206.73` |
| Port | `8000` |
| Path | `/6202033` |
| User-Agent (spoof) | `mozilla/4.0 (compatible; msie 8.0; windows nt 5.1; trident/4.0)` |

> The POST body used `packages.npm.org` — which belongs to the **National Association of Pastoral Musicians** (since 1997), not the npm registry (`registry.npmjs.org`). This domain mimicry was designed to fool network monitoring tools.

### Platform Payloads

**macOS**
- Downloads a Mach-O binary to `/Library/Caches/com.apple.act.mond`
- Name mimics an Apple system daemon
- Beacons every 60 seconds with Base64-encoded system fingerprint
- Capabilities (reverse-engineered by Joe Desimone, Elastic Security):
  - `peinject` — deploy additional payloads with ad-hoc code signing
  - `runscript` — execute shell or AppleScript commands
  - `rundir` — enumerate filesystem hierarchies
  - `kill` — terminate the RAT
  - Full system fingerprint: hostname, username, macOS version, timezone, CPU type, OS install date, boot time, running processes

**Windows**
- Locates PowerShell via `where powershell`
- Copies it to `%PROGRAMDATA%\wt.exe` — disguised as Windows Terminal to evade EDR
- A hidden VBScript wrapper (`window style 0`) downloads and runs a `.ps1` payload
- PowerShell launched with `-w hidden -ep bypass`

**Linux**
- Downloads a Python script to `/tmp/ld.py`
- Executes detached with `nohup python3`

---

## Manual Detection

### Step 1 — Scan Your Entire System for Axios

**macOS / Linux:**
```bash
find / -path "*/node_modules/axios/package.json" 2>/dev/null | while read f; do
  version=$(grep '"version"' "$f" | head -1)
  echo "$f -> $version"
done
```

**Windows (PowerShell):**
```powershell
Get-ChildItem -Path C:\ -Recurse -Filter "package.json" -ErrorAction SilentlyContinue |
  Where-Object { $_.DirectoryName -like "*node_modules\axios" } |
  ForEach-Object {
    $version = (Get-Content $_.FullName | Select-String '"version"').Line
    Write-Output "$($_.FullName) -> $version"
  }
```

If any result shows `1.14.1` or `0.30.4` — you are affected.

### Step 2 — Check Lockfile History (Forensic Source of Truth)

```bash
git log -p -- package-lock.json | grep "plain-crypto-js"
```

If `plain-crypto-js` shows up **anywhere** in your lockfile history, investigate immediately. Legitimate axios has exactly **3 dependencies**: `follow-redirects`, `form-data`, `proxy-from-env`. Any addition is a red flag.

> The malware self-destructs after execution — so a clean `node_modules` does **not** mean you were never infected. Git history does not lie.

### Step 3 — Check for RAT Artifacts

**macOS:**
```bash
ls -la /Library/Caches/com.apple.act.mond 2>/dev/null
```

**Linux:**
```bash
ls -la /tmp/ld.py 2>/dev/null
```

**Windows (PowerShell):**
```powershell
Test-Path "$env:PROGRAMDATA\wt.exe"
Test-Path "$env:TEMP\6202033.vbs"
Test-Path "$env:TEMP\6202033.ps1"
```

### Step 4 — Check for Active C2 Connections

```bash
netstat -an | grep "142.11.206.73"
```

### Step 5 — Check DNS Logs (Linux/macOS)

```bash
grep -r "sfrclak.com" /var/log/ 2>/dev/null
```

---

## IOCs — Indicators of Compromise

### Malicious Packages

| Package | Version |
|---------|---------|
| `axios` | `1.14.1` |
| `axios` | `0.30.4` |
| `plain-crypto-js` | `4.2.1` |
| `plain-crypto-js` | `4.2.0` (clean decoy) |
| `@shadanai/openclaw` | `2026.3.31-1`, `2026.3.31-2` |
| `@qqbrowser/openclaw-qbot` | `0.0.130` |

### Network

| Type | Value |
|------|-------|
| C2 Domain | `sfrclak.com` |
| C2 IP | `142.11.206.73` |
| C2 Port | `8000` |
| C2 Path | `/6202033` |
| Spoofed User-Agent | `mozilla/4.0 (compatible; msie 8.0; windows nt 5.1; trident/4.0)` |

### File System

| OS | Path | Disguised As |
|----|------|-------------|
| macOS | `/Library/Caches/com.apple.act.mond` | Apple system daemon |
| Windows | `%PROGRAMDATA%\wt.exe` | Windows Terminal |
| Windows | `%TEMP%\6202033.vbs` | Temp file |
| Windows | `%TEMP%\6202033.ps1` | Temp file |
| Linux | `/tmp/ld.py` | Generic temp file |

### Cryptographic Hashes (SHA-1)

| Package | SHA-1 |
|---------|-------|
| `axios@1.14.1` | `2553649f2322049666871cea80a5d0d6adc700ca` |
| `axios@0.30.4` | `d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71` |
| `plain-crypto-js@4.2.1` | `07d889e2dadce6f3910dcbc253317d28ca61c766` |

### Attacker Accounts

| Type | Value |
|------|-------|
| Email | `ifstap@proton.me` |
| Email | `nrwise@proton.me` |
| npm account (compromised) | `jasonsaayman` |
| XOR key | `OrDeR_7077` |

---

## If You Are Compromised

If you found **any** indicators above — treat your machine as **fully compromised**. The RAT had full command execution, payload injection, and filesystem access.

```
1.  STOP  — do not just delete files and move on
2.  Rotate ALL credentials immediately:
      - npm access tokens
      - SSH keys
      - API keys (AWS, GCP, Azure, GitHub, etc.)
      - Database passwords
3.  Check CI/CD pipelines for affected npm install runs
4.  Block at firewall: sfrclak.com and 142.11.206.73
5.  Audit git history for unauthorized commits or changes
6.  Review running processes for unexpected beaconing activity
7.  If RAT artifacts were found: full system rebuild from clean image
```

---

## Protect Yourself Going Forward

### 1. Refuse newly published packages
```bash
npm config set min-release-age 3
```
This tells npm to reject any package published less than 3 days ago. **This single command would have blocked this attack.**

### 2. Disable postinstall scripts
Add to your `.npmrc`:
```
ignore-scripts=true
```
The entire attack depended on a `postinstall` hook running automatically. No scripts = no attack.

### 3. Pin exact versions
Add to your `.npmrc`:
```
save-exact=true
```
The `^` caret in version ranges is what let npm silently upgrade to the poisoned version.

### 4. Use `npm ci` in CI/CD
```bash
npm ci   # NOT npm install
```
Installs exactly what is in your lockfile. No surprises.

### 5. Consider pnpm or bun
Both package managers do **not** run lifecycle scripts by default. This attack would have completely failed against either.

### 6. Monitor your network
Set alerts for outbound connections to unknown hosts on non-standard ports. A beacon every 60 seconds to an IP you don't recognize is a significant red flag.

---

## Sources

- [Socket.dev — First automated detection & full malware analysis](https://socket.dev/blog/axios-npm-package-compromised) — flagged within 6 minutes
- [StepSecurity — Runtime telemetry deep dive](https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan)
- [GitHub Issue #10604 — Axios maintainer confirms compromise](https://github.com/axios/axios/issues/10604)
- [Huntress — 100+ confirmed compromised hosts](https://www.huntress.com/blog/supply-chain-compromise-axios-npm-package)
- [Elastic Security — RAT reverse engineering by Joe Desimone](https://www.elastic.co/security-labs)
- [John Hammond — Technical breakdown video](https://youtu.be/A58cV17avpM)
- [John Hammond — Livestream analysis](https://www.youtube.com/watch?v=A-KpP-6Dt8E)

---

Made by [DJILI Mohamed Amine](https://github.com/SieGer05) — SieGer
