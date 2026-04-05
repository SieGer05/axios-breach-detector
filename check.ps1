# ============================================================
# axios-breach-detector -- Windows Detection Script
# github.com/SieGer05/axios-breach-detector
# ============================================================
# Run in PowerShell: .\check.ps1
# ============================================================

function Write-Banner {
    Write-Host ""
    Write-Host "  ##==================================================##" -ForegroundColor Magenta
    Write-Host "  ##                                                  ##" -ForegroundColor Magenta
    Write-Host "  ##         axios-breach-detector  v1.0              ##" -ForegroundColor Magenta
    Write-Host "  ##      Axios Supply Chain Attack -- Windows        ##" -ForegroundColor Magenta
    Write-Host "  ##                                                  ##" -ForegroundColor Magenta
    Write-Host "  ##                    by " -NoNewline -ForegroundColor Magenta
    Write-Host "SieGer" -NoNewline -ForegroundColor White
    Write-Host "                     ##" -ForegroundColor Magenta
    Write-Host "  ##==================================================##" -ForegroundColor Magenta
    Write-Host ""
    Write-Host "  Scan started : " -NoNewline -ForegroundColor DarkGray
    Write-Host (Get-Date -Format "yyyy-MM-dd  HH:mm:ss") -ForegroundColor Gray
    Write-Host ""
}

function Write-SectionHeader {
    param([string]$Index, [string]$Label)
    Write-Host ""
    Write-Host "  --[ $Index ]--  $Label" -ForegroundColor Magenta
    Write-Host "  --------------------------------------------------" -ForegroundColor DarkMagenta
}

function Write-Ok   { param([string]$msg) Write-Host "       [" -NoNewline; Write-Host "+" -ForegroundColor Green -NoNewline; Write-Host "] $msg" -ForegroundColor Gray }
function Write-Hit  { param([string]$msg) Write-Host "       [" -NoNewline; Write-Host "!" -ForegroundColor Red -NoNewline; Write-Host "] $msg" -ForegroundColor Red }
function Write-Warn { param([string]$msg) Write-Host "       [" -NoNewline; Write-Host "*" -ForegroundColor Yellow -NoNewline; Write-Host "] $msg" -ForegroundColor Yellow }
function Write-Info { param([string]$msg) Write-Host "       [" -NoNewline; Write-Host ">" -ForegroundColor DarkGray -NoNewline; Write-Host "] $msg" -ForegroundColor DarkGray }

# -- Banner ---------------------------------------------------
Write-Banner

$found = $false

# -- Check 1: Installed axios version -------------------------
Write-SectionHeader "1/5" "Installed axios version"
$axiosCheck = npm list axios 2>$null | Select-String "1\.14\.1|0\.30\.4"
if ($axiosCheck) {
    Write-Hit "Compromised axios version detected"
    Write-Host "           $axiosCheck" -ForegroundColor DarkRed
    $found = $true
} else {
    Write-Ok "No compromised axios version installed"
}

# -- Check 2: Lockfile ----------------------------------------
Write-SectionHeader "2/5" "Lockfile integrity"
if (Test-Path "package-lock.json") {
    $lockHit = Select-String -Path "package-lock.json" -Pattern "1\.14\.1|0\.30\.4|plain-crypto-js"
    if ($lockHit) {
        Write-Hit "Compromised reference found in package-lock.json"
        $found = $true
    } else {
        Write-Ok "Lockfile is clean"
    }
} else {
    Write-Info "No package-lock.json found -- skipped"
}

# -- Check 3: Malicious dependency ----------------------------
Write-SectionHeader "3/5" "Malicious package presence"
if (Test-Path "node_modules\plain-crypto-js") {
    Write-Hit "node_modules\plain-crypto-js exists -- malicious package present"
    $found = $true
} else {
    Write-Ok "plain-crypto-js not found in node_modules"
    Write-Info "Note: malware self-destructs -- absence alone is not proof of safety"
}

# -- Check 4: RAT artifacts -----------------------------------
Write-SectionHeader "4/5" "RAT artifacts"

$wtPath  = "$env:PROGRAMDATA\wt.exe"
$vbsPath = "$env:TEMP\6202033.vbs"
$ps1Path = "$env:TEMP\6202033.ps1"

if (Test-Path $wtPath) {
    Write-Hit "Windows RAT found  ->  $wtPath"
    Get-Item $wtPath | Format-List Name, Length, LastWriteTime | Out-String | ForEach-Object {
        Write-Host "           $_" -ForegroundColor DarkRed
    }
    $found = $true
} else {
    Write-Ok "wt.exe not found in ProgramData"
}

if ((Test-Path $vbsPath) -or (Test-Path $ps1Path)) {
    Write-Hit "Temp payload file(s) detected in $env:TEMP"
    $found = $true
} else {
    Write-Ok "No temp payload files found"
}

# -- Check 5: C2 connections ----------------------------------
Write-SectionHeader "5/5" "C2 network connections"
$c2Check = netstat -an | Select-String "142\.11\.206\.73"
if ($c2Check) {
    Write-Hit "Active C2 connection detected  ->  142.11.206.73"
    Write-Host "           $c2Check" -ForegroundColor DarkRed
    $found = $true
} else {
    Write-Ok "No active C2 connections"
}

# -- Summary --------------------------------------------------
Write-Host ""
Write-Host ""

if ($found) {
    Write-Host "  !!==================================================!!" -ForegroundColor Red
    Write-Host "  !!       POTENTIAL COMPROMISE DETECTED              !!" -ForegroundColor Red
    Write-Host "  !!==================================================!!" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Immediate steps:" -ForegroundColor White
    Write-Host "    1  " -NoNewline -ForegroundColor DarkMagenta
    Write-Host "Pin axios:        " -NoNewline -ForegroundColor Gray
    Write-Host "npm install axios@1.14.0 --save-exact" -ForegroundColor Yellow
    Write-Host "    2  " -NoNewline -ForegroundColor DarkMagenta
    Write-Host "Reinstall deps:   " -NoNewline -ForegroundColor Gray
    Write-Host "Remove-Item node_modules -Recurse; npm ci" -ForegroundColor Yellow
    Write-Host "    3  " -NoNewline -ForegroundColor DarkMagenta
    Write-Host "Rotate ALL credentials" -ForegroundColor Gray
    Write-Host "    4  " -NoNewline -ForegroundColor DarkMagenta
    Write-Host "Block at firewall:" -NoNewline -ForegroundColor Gray
    Write-Host " sfrclak.com  /  142.11.206.73" -ForegroundColor Yellow
    Write-Host "    5  " -NoNewline -ForegroundColor DarkMagenta
    Write-Host "RAT found?  ->  Full system rebuild required" -ForegroundColor Red
} else {
    Write-Host "  ++==================================================++" -ForegroundColor Green
    Write-Host "  ++                  ALL CLEAR                       ++" -ForegroundColor Green
    Write-Host "  ++==================================================++" -ForegroundColor Green
    Write-Host ""
    Write-Host "  Recommended hardening:" -ForegroundColor White
    Write-Host "    >  " -NoNewline -ForegroundColor DarkGray
    Write-Host "npm install axios@1.14.0 --save-exact" -ForegroundColor Gray
    Write-Host "    >  " -NoNewline -ForegroundColor DarkGray
    Write-Host "npm config set min-release-age 3" -ForegroundColor Gray
    Write-Host "    >  " -NoNewline -ForegroundColor DarkGray
    Write-Host "Add ignore-scripts=true to your .npmrc" -ForegroundColor Gray
}

Write-Host ""
Write-Host "  Scan finished: " -NoNewline -ForegroundColor DarkGray
Write-Host (Get-Date -Format "yyyy-MM-dd  HH:mm:ss") -ForegroundColor Gray
Write-Host ""
Write-Host "  github.com/SieGer05/axios-breach-detector" -ForegroundColor DarkMagenta
Write-Host ""
