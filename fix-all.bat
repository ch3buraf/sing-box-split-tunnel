@echo off
title Jeton AX3000 - full fix (scripts + config + governor + verify)
cd /d "%~dp0"

echo === [1/4] Push router scripts (governor subhub-pool + watchdog subhub) ===
python push-router-scripts.py
if errorlevel 1 goto fail

echo.
echo === [2/4] Deploy FINAL config (check-first; urltest-pool COХРАНЯЕТСЯ) ===
python deploy-ax3000.py out\FINAL\ax3000-config.json --governor
if errorlevel 1 goto fail

echo.
echo === [3/4] Verify: VPN status + DNS chain ===
python diag-ax3000.py all

echo.
echo === [4/4] Node health (2-6 min, по желанию):  python diag-ax3000.py nodes ===
echo DONE. Состав пула и смена нод - в логе роутера: /opt/var/log/subhub/subhub.log
pause
exit /b 0

:fail
echo.
echo !! STEP FAILED - see messages above.
echo    check-fail = router config NOT touched, safe to retry.
pause
exit /b 1
