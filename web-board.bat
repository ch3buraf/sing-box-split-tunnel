@echo off
rem web-board.bat - запуск панели диагностики "матрёшки" (http://<IP-ноута>:8123)
cd /d %~dp0
python web-board.py %*
pause
