#!/bin/bash
# ============================================================
# axios-breach-detector -- macOS/Linux Detection Script
# github.com/SieGer05/axios-breach-detector
# ============================================================
# Run: bash check.sh
# ============================================================

# -- Colors --------------------------------------------------
MAG='\033[35m'
DMAG='\033[2;35m'
WHT='\033[97m'
GRY='\033[90m'
GRN='\033[32m'
RED='\033[31m'
YLW='\033[33m'
RST='\033[0m'

# -- Helpers -------------------------------------------------
ok()   { printf "       ${MAG}[${RST}${GRN}+${RST}${MAG}]${RST} ${GRY}%s${RST}\n" "$1"; }
hit()  { printf "       ${MAG}[${RST}${RED}!${RST}${MAG}]${RST} ${RED}%s${RST}\n" "$1"; }
warn() { printf "       ${MAG}[${RST}${YLW}*${RST}${MAG}]${RST} ${YLW}%s${RST}\n" "$1"; }
info() { printf "       ${MAG}[${RST}${GRY}>${RST}${MAG}]${RST} ${GRY}%s${RST}\n" "$1"; }

section() {
    printf "\n"
    printf "  ${MAG}--[ %s ]--  %s${RST}\n" "$1" "$2"
    printf "  ${DMAG}--------------------------------------------------%s${RST}\n"
}

# -- Banner --------------------------------------------------
printf "\n"
printf "  ${MAG}##==================================================%s##${RST}\n"
printf "  ${MAG}##                                                  ##${RST}\n"
printf "  ${MAG}##         axios-breach-detector  v1.0             ##${RST}\n"
printf "  ${MAG}##      Axios Supply Chain Attack -- Mac/Linux      ##${RST}\n"
printf "  ${MAG}##                                                  ##${RST}\n"
printf "  ${MAG}##                    by ${RST}${WHT}SieGer${RST}${MAG}                     ##${RST}\n"
printf "  ${MAG}##==================================================%s##${RST}\n"
printf "\n"
printf "  ${GRY}Scan started : %s${RST}\n" "$(date '+%Y-%m-%d  %H:%M:%S')"
printf "\n"

FOUND=0

# -- Check 1: Installed axios version ------------------------
section "1/6" "Installed axios version"
if command -v npm &>/dev/null; then
    AXIOS_VER=$(npm list axios 2>/dev/null | grep -oE "1\.14\.1|0\.30\.4")
    if [ -n "$AXIOS_VER" ]; then
        hit "Compromised axios@${AXIOS_VER} found in node_modules"
        FOUND=1
    else
        ok "No compromised axios version installed"
    fi
else
    info "npm not found -- skipped"
fi

# -- Check 2: Lockfile ---------------------------------------
section "2/6" "Lockfile integrity"
if [ -f "package-lock.json" ]; then
    LOCK_HIT=$(grep -E "1\.14\.1|0\.30\.4|plain-crypto-js" package-lock.json | head -3)
    if [ -n "$LOCK_HIT" ]; then
        hit "Compromised reference found in package-lock.json"
        printf "           ${RED}%s${RST}\n" "$LOCK_HIT"
        FOUND=1
    else
        ok "package-lock.json is clean"
    fi
elif [ -f "yarn.lock" ]; then
    LOCK_HIT=$(grep -E "1\.14\.1|0\.30\.4|plain-crypto-js" yarn.lock | head -3)
    if [ -n "$LOCK_HIT" ]; then
        hit "Compromised reference found in yarn.lock"
        FOUND=1
    else
        ok "yarn.lock is clean"
    fi
else
    info "No lockfile found in current directory -- skipped"
fi

# -- Check 3: Git history ------------------------------------
section "3/6" "Lockfile git history"
if [ -d ".git" ]; then
    GIT_HIT=$(git log -p -- package-lock.json yarn.lock 2>/dev/null | grep -E "plain-crypto-js" | head -3)
    if [ -n "$GIT_HIT" ]; then
        warn "plain-crypto-js appeared in lockfile git history"
        printf "           ${YLW}%s${RST}\n" "$GIT_HIT"
        info "System may have been exposed even if node_modules is clean"
        FOUND=1
    else
        ok "No trace of plain-crypto-js in git history"
    fi
else
    info "Not a git repository -- skipped"
fi

# -- Check 4: Malicious dependency ---------------------------
section "4/6" "Malicious package presence"
if [ -d "node_modules/plain-crypto-js" ]; then
    hit "node_modules/plain-crypto-js exists -- malicious package present"
    FOUND=1
else
    ok "plain-crypto-js not found in node_modules"
    info "Note: malware self-destructs -- absence alone is not proof of safety"
fi

# -- Check 5: RAT artifacts ----------------------------------
section "5/6" "RAT artifacts"

if [ "$(uname)" = "Darwin" ]; then
    if [ -f "/Library/Caches/com.apple.act.mond" ]; then
        hit "macOS RAT found  ->  /Library/Caches/com.apple.act.mond"
        printf "           ${RED}%s${RST}\n" "$(ls -la /Library/Caches/com.apple.act.mond)"
        FOUND=1
    else
        ok "macOS RAT artifact not found"
    fi
fi

if [ -f "/tmp/ld.py" ]; then
    hit "Linux RAT found  ->  /tmp/ld.py"
    printf "           ${RED}%s${RST}\n" "$(ls -la /tmp/ld.py)"
    FOUND=1
else
    ok "Linux RAT artifact not found"
fi

# -- Check 6: C2 connections ---------------------------------
section "6/6" "C2 network connections"

C2_CHECK=$(netstat -an 2>/dev/null | grep "142\.11\.206\.73" || ss -tn 2>/dev/null | grep "142\.11\.206\.73")
if [ -n "$C2_CHECK" ]; then
    hit "Active C2 connection detected  ->  142.11.206.73"
    printf "           ${RED}%s${RST}\n" "$C2_CHECK"
    FOUND=1
else
    ok "No active C2 connections"
fi

DNS_CHECK=$(grep -r "sfrclak.com" /var/log/ 2>/dev/null | head -3)
if [ -n "$DNS_CHECK" ]; then
    warn "DNS queries to sfrclak.com found in system logs"
    FOUND=1
else
    ok "No sfrclak.com DNS queries in logs"
fi

# -- Summary -------------------------------------------------
printf "\n\n"

if [ $FOUND -eq 1 ]; then
    printf "  ${RED}!!==================================================!!${RST}\n"
    printf "  ${RED}!!       POTENTIAL COMPROMISE DETECTED              !!${RST}\n"
    printf "  ${RED}!!==================================================!!${RST}\n"
    printf "\n"
    printf "  ${WHT}Immediate steps:${RST}\n"
    printf "  ${MAG}  1  ${RST}${GRY}Pin axios:       ${RST}${YLW}npm install axios@1.14.0 --save-exact${RST}\n"
    printf "  ${MAG}  2  ${RST}${GRY}Reinstall deps:  ${RST}${YLW}rm -rf node_modules && npm ci${RST}\n"
    printf "  ${MAG}  3  ${RST}${GRY}Rotate ALL credentials (npm tokens, SSH, API keys, cloud)${RST}\n"
    printf "  ${MAG}  4  ${RST}${GRY}Block at firewall: ${RST}${YLW}sfrclak.com  /  142.11.206.73${RST}\n"
    printf "  ${MAG}  5  ${RST}${RED}RAT found?  ->  Full system rebuild required${RST}\n"
else
    printf "  ${GRN}++==================================================++${RST}\n"
    printf "  ${GRN}++                  ALL CLEAR                       ++${RST}\n"
    printf "  ${GRN}++==================================================++${RST}\n"
    printf "\n"
    printf "  ${WHT}Recommended hardening:${RST}\n"
    printf "  ${GRY}    >  npm install axios@1.14.0 --save-exact${RST}\n"
    printf "  ${GRY}    >  npm config set min-release-age 3${RST}\n"
    printf "  ${GRY}    >  Add ignore-scripts=true to your .npmrc${RST}\n"
    printf "  ${GRY}    >  Use npm ci instead of npm install in CI/CD${RST}\n"
fi

printf "\n"
printf "  ${GRY}Scan finished: %s${RST}\n" "$(date '+%Y-%m-%d  %H:%M:%S')"
printf "\n"
printf "  ${DMAG}github.com/SieGer05/axios-breach-detector${RST}\n"
printf "\n"
