# web-board-task.ps1 - register the JetonWebBoard scheduled task (web diagnostics panel, port 8123).
# Обёртка над общей библиотекой tools/sched-task.ps1 (вынесена 12.12).
# Run from a normal (interactive) PowerShell window:
#   powershell -ExecutionPolicy Bypass -File web-board-task.ps1            # (re)register
#   powershell -ExecutionPolicy Bypass -File web-board-task.ps1 -Remove    # remove
#   powershell -ExecutionPolicy Bypass -File web-board-task.ps1 -Status    # show state
# NOTE: ASCII only on purpose - Windows PowerShell 5.1 misreads UTF-8 without BOM.
param([switch]$Remove, [switch]$Status)

$proj = Split-Path -Parent $MyInvocation.MyCommand.Path   # repo root (script lives in repo root)
$name = 'JetonWebBoard'
$script = Join-Path $proj 'web-board.py'

. (Join-Path $proj 'tools\sched-task.ps1')

if ($Status) {
    Show-JetonTask -Name $name -WithNext
    exit 0
}
if ($Remove) {
    Remove-JetonTask -Name $name
    exit 0
}

Register-JetonTask -Name $name -Script $script -Trigger 'AtLogOn' `
    -TimeLimit ([TimeSpan]::FromDays(3650)) -RestartCount 3 `
    -Description 'Jeton AX3000 web diagnostics panel (http://<pc-ip>:8123), SSH to router; start at logon.' | Out-Null
