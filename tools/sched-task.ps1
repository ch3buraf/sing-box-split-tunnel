# sched-task.ps1 - ОБЩАЯ библиотека регистрации задач планировщика Windows.
# Вынесена 12.12: три регистратора (web-board-task.ps1, monitor/monitor-task.ps1,
# monitor/watch-task.ps1) дублировали одну и ту же структуру Register-ScheduledTask —
# правки приходилось вносить в трёх местах, а дежурный однажды молчал 8 часов.
#
# Использование (точечный вызов из обёртки):
#   . (Join-Path $PSScriptRoot '..\tools\sched-task.ps1')
#   Register-JetonTask -Name 'RouterNightWatch' -Script $script -Description '...' `
#                       -Trigger AtLogOn -Args '--interval 300' -TimeLimit ([TimeSpan]::Zero)
#
# NOTE: ASCII only on purpose - Windows PowerShell 5.1 misreads UTF-8 without BOM.

# $ProjRoot - корень репозитория (задаётся вызывающей обёрткой через $PSScriptRoot)
function Get-JetonTaskState {
    param([string]$Name, [switch]$WithNext)
    $t = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if (-not $t) { return $null }
    $i = $t | Get-ScheduledTaskInfo
    $o = [ordered]@{ State = $t.State; LastRunTime = $i.LastRunTime; LastTaskResult = $i.LastTaskResult }
    if ($WithNext) { $o['NextRunTime'] = $i.NextRunTime }
    return [PSCustomObject]$o
}

function Remove-JetonTask {
    param([string]$Name)
    Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction SilentlyContinue
    Write-Output "task $Name removed"
}

function Register-JetonTask {
    <#
      .Name        имя задачи
      .Script      полный путь к .py (обязателен, проверяется на диске)
      .Args        аргументы командной строки (строка, добавляется к пути)
      .Description описание задачи
      .Trigger     'AtLogOn' | 'Every' (каждую минуту) | 'Daily'
      .EveryMinutes интервал для 'Every' (по умолчанию 1)
      .TimeLimit   предел выполнения ([TimeSpan]::Zero = без предела)
      .RestartCount  перезапусков при сбое (0 = не перезапускать)
      .Run         после регистрации - стартовать задачу
      .WithNext    показывать NextRunTime в выводе состояния
    #>
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Script,
        [string]$Args = '',
        [string]$Description = '',
        [ValidateSet('AtLogOn', 'Every', 'Daily')][string]$Trigger = 'AtLogOn',
        [int]$EveryMinutes = 1,
        [TimeSpan]$TimeLimit = [TimeSpan]::FromDays(3650),
        [int]$RestartCount = 0,
        [switch]$Run,
        [switch]$WithNext
    )
    $py = 'C:\Python314\pythonw.exe'
    if (-not (Test-Path $py)) { Write-Output "!! no pythonw: $py"; return $false }
    if (-not (Test-Path $Script)) { Write-Output "!! no script: $Script"; return $false }

    $arg = '"' + $Script + '"'
    if ($Args) { $arg += ' ' + $Args }
    $action = New-ScheduledTaskAction -Execute $py -Argument $arg -WorkingDirectory (Split-Path -Parent $Script)

    switch ($Trigger) {
        'AtLogOn' { $trigger = New-ScheduledTaskTrigger -AtLogOn }
        'Every'   { $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($EveryMinutes) `
                                    -RepetitionInterval (New-TimeSpan -Minutes $EveryMinutes) }
        'Daily'   { $trigger = New-ScheduledTaskTrigger -Daily -At '04:23' }
    }

    $setArgs = @{
        AllowStartIfOnBatteries    = $true
        DontStopIfGoingOnBatteries = $true
        ExecutionTimeLimit         = $TimeLimit
        StartWhenAvailable         = $true
        MultipleInstances          = 'IgnoreNew'
    }
    if ($RestartCount -gt 0) {
        $setArgs['RestartCount'] = $RestartCount
        $setArgs['RestartInterval'] = (New-TimeSpan -Minutes 5)
    }
    $settings = New-ScheduledTaskSettingsSet @setArgs

    try {
        Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger -Settings $settings `
            -Description $Description -Force -ErrorAction Stop | Out-Null
    } catch {
        Write-Output ("!! registration failed: " + $_.Exception.Message)
        Write-Output "   Registering a scheduled task needs elevation. Run from an ADMIN PowerShell:"
        Write-Output ("   powershell -ExecutionPolicy Bypass -File " + $Script + " -Run")
        return $false
    }

    $t = Get-ScheduledTask -TaskName $Name -ErrorAction Stop
    Write-Output ("REGISTERED {0}: state={1} action={2} {3}" -f $Name, $t.State, $t.Actions[0].Execute, $t.Actions[0].Arguments)

    if ($Run) {
        Start-ScheduledTask -TaskName $Name
        Start-Sleep -Seconds 5
        $st = Get-JetonTaskState -Name $Name -WithNext:$WithNext
        Write-Output ("STARTED: state={0} last={1} result={2}" -f $st.State, $st.LastRunTime, $st.LastTaskResult)
    }
    return $true
}

function Show-JetonTask {
    param([string]$Name, [switch]$WithNext)
    $st = Get-JetonTaskState -Name $Name -WithNext:$WithNext
    if (-not $st) { Write-Output "task $Name not found"; return $false }
    if ($WithNext) {
        Write-Output ("state={0} last={1} result={2} next={3}" -f $st.State, $st.LastRunTime, $st.LastTaskResult, $st.NextRunTime)
    } else {
        Write-Output ("state={0} last={1} result={2}" -f $st.State, $st.LastRunTime, $st.LastTaskResult)
    }
    return $true
}
