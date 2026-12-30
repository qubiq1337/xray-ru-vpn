#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding  = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

function Get-WslDistro {
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
        return $null
    }
    try {
        $env:WSL_UTF8 = '1'
        $raw = & wsl.exe -l -q 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        foreach ($line in $raw) {
            $clean = ($line -replace "`0", '').Trim()
            if ([string]::IsNullOrWhiteSpace($clean)) { continue }
            if ($clean -match '^docker-desktop') { continue }
            return $clean
        }
    } catch {
        return $null
    }
    return $null
}

function Test-DockerReady {
    if (-not (Get-Command docker.exe -ErrorAction SilentlyContinue)) {
        return $false
    }
    try {
        & docker.exe info 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Read-PlainPassword {
    param([string]$Prompt)
    while ($true) {
        $sec = Read-Host -Prompt $Prompt -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
        if (-not [string]::IsNullOrEmpty($plain)) {
            return $plain
        }
        Write-Host "Пароль не может быть пустым." -ForegroundColor Yellow
    }
}

function Read-ServerParams {
    param([string]$Title)
    Write-Host ""
    Write-Host "=== $Title ===" -ForegroundColor Cyan

    while ($true) {
        $rawIp = (Read-Host "IP (или IP:PORT, по умолчанию порт 22)").Trim()
        $hostIp = $rawIp
        $port = "22"
        if ($rawIp -match '^([^:]+):(\d+)$') {
            $hostIp = $Matches[1]
            $port = $Matches[2]
        }
        $portInt = 0
        if (($hostIp -match '^(\d{1,3}\.){3}\d{1,3}$') -and [int]::TryParse($port, [ref]$portInt) -and $portInt -ge 1 -and $portInt -le 65535) {
            break
        }
        Write-Host "Некорректный IP. Пример: 1.2.3.4 или 1.2.3.4:2222" -ForegroundColor Yellow
    }

    $user = (Read-Host "User [root]").Trim()
    if ([string]::IsNullOrWhiteSpace($user)) { $user = "root" }

    $pass = Read-PlainPassword -Prompt "Password"

    return @{
        Host = $hostIp
        Port = $port
        User = $user
        Pass = $pass
    }
}

Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Xray Reality RU Geo-Split VPN — установка (Windows)" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green

# 1. Detect WSL (preferred) or Docker
$wslDistro = Get-WslDistro
$useBackend = $null

if ($wslDistro) {
    $useBackend = "wsl"
    Write-Host "[OK] Найден WSL ($wslDistro) — Ansible запустится через него." -ForegroundColor Green
} elseif (Test-DockerReady) {
    $useBackend = "docker"
    Write-Host "[OK] Найден запущенный Docker — Ansible запустится в контейнере." -ForegroundColor Green
} else {
    Write-Host ""
    Write-Host "Для запуска Ansible на Windows нужен встроенный WSL (Ubuntu) или Docker Desktop." -ForegroundColor Yellow
    Write-Host "WSL бесплатный и встроен в Windows 10/11." -ForegroundColor Yellow
    $install = (Read-Host "Установить WSL Ubuntu автоматически прямо сейчас? [Y/n]").Trim()
    if ([string]::IsNullOrWhiteSpace($install) -or $install -match '^[YyДд]$') {
        Write-Host "Запускаю установку WSL Ubuntu (может появиться окно UAC)..." -ForegroundColor Cyan
        Start-Process -FilePath "wsl.exe" -ArgumentList "--install -d Ubuntu" -Verb RunAs -Wait
        Write-Host ""
        Write-Host "Перезагрузите компьютер, один раз откройте 'Ubuntu' из меню Пуск (задайте имя и пароль), и снова запустите deploy.bat." -ForegroundColor Green
    } else {
        Write-Host "Установите WSL командой: wsl --install -d Ubuntu (или запустите Docker Desktop) и повторите запуск." -ForegroundColor Yellow
    }
    exit 1
}

# 2. Ask 3 questions x 2 servers
$ru = Read-ServerParams -Title "1/2. Российский сервер (RU relay)"
$eu = Read-ServerParams -Title "2/2. Зарубежный сервер (EU egress)"

if ($ru.Host -eq $eu.Host) {
    Write-Host "[ERROR] IP российского и зарубежного серверов совпадают. Нужны два разных VPS." -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "Проверьте параметры:" -ForegroundColor Cyan
Write-Host ("  RU relay:  {0}@{1}:{2}" -f $ru.User, $ru.Host, $ru.Port)
Write-Host ("  EU egress: {0}@{1}:{2}" -f $eu.User, $eu.Host, $eu.Port)
Write-Host ""
Write-Host "Скрипт настроит SSH на порт 55 (только по ключу), UFW, fail2ban, BBR, Xray Reality и проверит туннель."
$confirm = (Read-Host "Начать установку? [y/N]").Trim()
if ($confirm -notmatch '^[YyДд]$') {
    Write-Host "Отменено."
    exit 0
}

# Pass credentials via environment variables (never command-line arguments)
$env:RU_HOST = $ru.Host
$env:RU_PORT = $ru.Port
$env:RU_USER = $ru.User
$env:RU_PASS = $ru.Pass
$env:EU_HOST = $eu.Host
$env:EU_PORT = $eu.Port
$env:EU_USER = $eu.User
$env:EU_PASS = $eu.Pass

$exitCode = 1
try {
    if ($useBackend -eq "wsl") {
        $env:WSLENV = "RU_HOST:RU_PORT:RU_USER:RU_PASS:EU_HOST:EU_PORT:EU_USER:EU_PASS"
        $escapedWinPath = $ScriptDir.Replace("\", "\\").Replace("'", "'\\''")
        $wslCmd = "cd `"`$(wslpath -a '$escapedWinPath')`" && bash scripts/deploy.sh"
        & wsl.exe -d $wslDistro -- bash -lc $wslCmd
        $exitCode = $LASTEXITCODE
    } else {
        $imageName = "xray-ru-vpn-deployer:latest"
        Write-Host ""
        Write-Host "==> Сборка локального Docker-образа ($imageName)..." -ForegroundColor Cyan
        & docker.exe build -t $imageName -f (Join-Path $ScriptDir "docker\Dockerfile") $ScriptDir
        if ($LASTEXITCODE -ne 0) { throw "Не удалось собрать Docker-образ." }

        & docker.exe run --rm -it `
            -v "${ScriptDir}:/work" `
            -e RU_HOST -e RU_PORT -e RU_USER -e RU_PASS `
            -e EU_HOST -e EU_PORT -e EU_USER -e EU_PASS `
            $imageName
        $exitCode = $LASTEXITCODE
    }
} finally {
    Remove-Item Env:RU_PASS, Env:EU_PASS -ErrorAction SilentlyContinue
}

if ($exitCode -eq 0) {
    $outDir = Join-Path $ScriptDir "output"
    if (Test-Path $outDir) {
        Start-Process explorer.exe $outDir
    }
} else {
    Write-Host ""
    Write-Host "[ERROR] Установка завершилась с ошибкой (код $exitCode). См. вывод выше." -ForegroundColor Red
    exit $exitCode
}
