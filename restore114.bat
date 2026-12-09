@echo off
title Jeton AX3000 - restore sing-box 1.14 kernel (manual PC push)
cd /d "%~dp0"
echo === Ruchnaya zalivka yadra sing-box 1.14.4 (armv5) na router ===
echo (posle reboota, esli avto-restore ne spravilsya; set dolzhna byt zhiva)
python restore114-upload.py
pause
