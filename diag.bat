@echo off
title Jeton AX3000 diag
cd /d "%~dp0"

rem fast call with argument: diag.bat dns / dnsmatrix / nodes / status / udp / discord / all
if not "%~1"=="" (
    python diag-ax3000.py %*
    echo.
    pause
    exit /b %errorlevel%
)

:menu
cls
echo ==========================================
echo   Jeton AX3000 (192.168.1.1) diagnostics
echo   run when connected to its Wi-Fi/LAN
echo   (SSH works even without internet)
echo ==========================================
echo.
echo   1  status   - VPN alive: sing-box/nft/watchdog/errors
echo   2  dns      - DoH chain (for DNS_PROBE in browser)
echo   7  dnsmatrix - who of plain DNS resolvers is alive (new local-direct, ~2 min)
echo   3  nodes    - node latency + speed test (2-10 min) + registry update
echo   8  registry - node alive/dead history (out/nodes-registry.json)
echo   9  outages  - outage analysis: before/after v4.6 (journal archive + verdict)
echo   A  health   - one screen: what is alive
echo   M  mem      - RAM/flash inventory, what else can be freed
echo   4  udp      - UDP (XUDP) through nodes
echo   5  discord  - Discord voice: DNS/conntrack/nft
echo   6  all      - status + dns in one run
echo.
echo   0  exit
echo.
set "mode="
set /p "choice=Choice: "
if "%choice%"=="1" set "mode=status"
if "%choice%"=="2" set "mode=dns"
if "%choice%"=="7" set "mode=dnsmatrix"
if "%choice%"=="3" set "mode=nodes"
if "%choice%"=="8" set "mode=registry"
if "%choice%"=="9" set "mode=outages"
if /i "%choice%"=="A" set "mode=health"
if /i "%choice%"=="M" set "mode=mem"
if "%choice%"=="4" set "mode=udp"
if "%choice%"=="5" set "mode=discord"
if "%choice%"=="6" set "mode=all"
if "%choice%"=="0" exit /b 0
if not defined mode goto menu

python diag-ax3000.py %mode%
echo.
pause
goto menu
