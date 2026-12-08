# PZ Dashboard v2 - login, roles, readable activity. Run with start_dashboard.bat
$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Web
Add-Type -AssemblyName System.Net.Http

# ---------- configuration (config.json next to this script; see config.example.json) ----------
$Root = $PSScriptRoot
function Stop-Startup([string]$why) {
    $m = "PZ Dashboard could not start: $why"
    Write-Host $m
    try { Set-Content (Join-Path $Root 'startup-error.log') ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m) -Encoding UTF8 } catch { }
    exit 1
}
$ConfigFile = Join-Path $Root 'config.json'
if (-not (Test-Path -LiteralPath $ConfigFile)) { Stop-Startup 'config.json is missing. Copy config.example.json to config.json and fill it in.' }
try { $Cfg = Get-Content -LiteralPath $ConfigFile -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Stop-Startup "config.json is not valid JSON (check commas, and write paths with double backslashes). $($_.Exception.Message)" }
function Get-Cfg([string]$name, $default) { $v = $Cfg.$name; if ($null -eq $v -or [string]$v -eq '') { return $default }; return $v }
function Resolve-In([string]$base, [string]$p) { if (-not $p) { return '' }; if ([IO.Path]::IsPathRooted($p)) { return $p }; return (Join-Path $base $p) }

$ServerName = [string](Get-Cfg 'serverName' 'servertest')
if ($ServerName -notmatch '^[A-Za-z0-9_\- ]{1,64}$') { Stop-Startup 'serverName must be the name of your server settings file (letters, numbers, space, dash or underscore).' }
$Srv = ([string](Get-Cfg 'serverInstallDir' '')).TrimEnd('\')
$Zom = ([string](Get-Cfg 'zomboidDir' (Join-Path $env:USERPROFILE 'Zomboid'))).TrimEnd('\')
if (-not $Srv -or -not (Test-Path -LiteralPath $Srv -PathType Container)) { Stop-Startup "serverInstallDir does not exist: '$Srv'" }
if (-not (Test-Path -LiteralPath $Zom -PathType Container)) { Stop-Startup "zomboidDir does not exist: '$Zom'" }
$Ini     = "$Zom\Server\$ServerName.ini"
if (-not (Test-Path -LiteralPath $Ini)) { Stop-Startup "Server settings file not found: $Ini (check serverName and zomboidDir, and start the server once so it is created)." }
$LogDir  = "$Zom\Logs"
$SaveDir = "$Zom\Saves\Multiplayer\$ServerName"
$DbFile  = "$Zom\db\$ServerName.db"
$Backups = Resolve-In $Root ([string](Get-Cfg 'backupDir' 'PZ_Backups'))
$Port    = [int](Get-Cfg 'port' 8088)
$StartScript  = Resolve-In $Srv ([string](Get-Cfg 'startScript' 'StartServer64.bat'))
$StartArgs    = [string](Get-Cfg 'startArgs' '')
$UpdateScript = Resolve-In $Srv ([string](Get-Cfg 'updateModsScript' ''))
$Title    = [string](Get-Cfg 'title' "$ServerName server")
$HostName = [string](Get-Cfg 'hostName' $env:COMPUTERNAME)
$KeepBackupsSetting = [Math]::Max(1, [int](Get-Cfg 'keepBackups' 2))
$UsersFile = Join-Path $Root 'users.json'
# Test mode: PZ_DRYRUN=1 makes every server-affecting step (RCON, start, backup, mod update) log-only.
$DryRun = ([string]$env:PZ_DRYRUN -match '^(?i)(1|true|yes)$')

New-Item -ItemType Directory -Force $Root, $Backups | Out-Null
$Utf8NoBom = New-Object Text.UTF8Encoding($false)
$script:VersionCache = @{}
$script:Sessions = @{}
$script:Fails = @{}
$Rng = New-Object Security.Cryptography.RNGCryptoServiceProvider

# ---------- accounts ----------
function Get-Users { if (Test-Path $UsersFile) { return , @((Get-Content $UsersFile -Raw | ConvertFrom-Json)) } else { return , @() } }
function Save-Users($list) { [IO.File]::WriteAllText($UsersFile, (ConvertTo-Json -InputObject @($list) -Depth 4), $Utf8NoBom) }
function New-PwRecord([string]$pw) {
    $salt = New-Object byte[] 16; $Rng.GetBytes($salt)
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes($pw, $salt, 100000)
    return @{ salt = [Convert]::ToBase64String($salt); hash = [Convert]::ToBase64String($kdf.GetBytes(32)); iter = 100000 }
}
function Test-Pw([string]$pw, $u) {
    $salt = [Convert]::FromBase64String($u.salt)
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes($pw, $salt, [int]$u.iter)
    $a = $kdf.GetBytes(32); $b = [Convert]::FromBase64String($u.hash)
    if ($a.Length -ne $b.Length) { return $false }
    $diff = 0; for ($i = 0; $i -lt $a.Length; $i++) { $diff = $diff -bor ($a[$i] -bxor $b[$i]) }
    return ($diff -eq 0)
}
function Write-Audit([string]$text) {
    try { Add-Content -Path (Join-Path $Root 'audit.log') -Value ("{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), ($text -replace '[\r\n]', ' ')) -Encoding UTF8 } catch { }
}
function Test-PwRules([string]$pw) {
    if ($pw.Length -lt 10) { return 'Password must be at least 10 characters.' }
    if ($pw.Length -gt 200) { return 'Password is too long (200 characters max).' }
    return $null
}
function Test-Host($req) {
    # blocks DNS rebinding: Host must be localhost or an IP address, and Origin (if sent) must match it
    $h = [string]$req.headers['host']
    if ($h -notmatch '^(localhost|\[::1\]|\d{1,3}(\.\d{1,3}){3})(:\d+)?$') { return $false }
    $o = [string]$req.headers['origin']
    if ($o -and $o -ne ('http://' + $h)) { return $false }
    return $true
}
function Test-Username([string]$n) { return ($n -match '^[A-Za-z0-9_.-]{3,32}$') }
function New-Sid { $b = New-Object byte[] 32; $Rng.GetBytes($b); return ([Convert]::ToBase64String($b) -replace '[^A-Za-z0-9]', 'x') }

# ---------- helpers ----------
function Test-AllowedIP([string]$ip) {
    $ip = $ip -replace '^::ffff:', ''
    if ($ip -eq '127.0.0.1' -or $ip -eq '::1') { return $true }
    if ($ip -match '^192\.168\.' -or $ip -match '^10\.' -or $ip -match '^172\.(1[6-9]|2\d|3[01])\.') { return $true }
    if ($ip -match '^100\.(\d+)\.') { $o = [int]$matches[1]; if ($o -ge 64 -and $o -le 127) { return $true } }
    return $false
}
function Test-Loopback([string]$ip) { $ip = $ip -replace '^::ffff:', ''; return ($ip -eq '127.0.0.1' -or $ip -eq '::1') }
function Get-ServerProc {
    Get-CimInstance Win32_Process -Filter "Name='java.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match 'GameServer' } | Select-Object -First 1
}
function Get-LatestLog([string]$pattern) {
    Get-ChildItem $LogDir -Filter $pattern -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
}
function Read-TailLines([string]$path, [int]$bytes) {
    $fs = New-Object IO.FileStream($path, 'Open', 'Read', 'ReadWrite')
    try {
        $len = $fs.Length; $start = [Math]::Max(0, $len - $bytes)
        [void]$fs.Seek($start, 'Begin')
        $buf = New-Object byte[] ($len - $start); $read = 0
        while ($read -lt $buf.Length) { $n = $fs.Read($buf, $read, $buf.Length - $read); if ($n -le 0) { break }; $read += $n }
        $lines = [Text.Encoding]::UTF8.GetString($buf, 0, $read) -split "`r?`n"
        if ($start -gt 0 -and $lines.Count -gt 1) { $lines = $lines[1..($lines.Count - 1)] }
        return , @($lines | Where-Object { $_ -ne '' })
    } finally { $fs.Close() }
}
function Hide-Ids([string]$s) { $s -replace '\d{17}', '<id>' }

function Get-GamePorts {
    # the two UDP ports from the server settings file (defaults when not set)
    $a = 0; $b = 0; [void][int]::TryParse([string](Get-IniValue 'DefaultPort'), [ref]$a); [void][int]::TryParse([string](Get-IniValue 'UDPPort'), [ref]$b)
    if ($a -le 0) { $a = 16261 }; if ($b -le 0) { $b = $a + 1 }
    return @($a, $b)
}
function Get-IniItems {
    $items = @(); $desc = @()
    foreach ($l in [IO.File]::ReadAllLines($Ini)) {
        if ($l -match '^\s*#') { $desc += ($l -replace '^\s*#\s?', '') }
        elseif ($l -match '^([A-Za-z0-9_]+)=(.*)$') {
            $k = $matches[1]; $v = $matches[2]
            $secret = ($k -match '(?i)password|token|secret')
            $items += [pscustomobject]@{ key = $k; value = $(if ($secret) { '' } else { $v }); secret = $secret; hasValue = ($v.Length -gt 0); desc = ($desc -join ' ') }
            $desc = @()
        } else { $desc = @() }
    }
    return , $items
}
function Get-IniValue([string]$key) {
    foreach ($l in [IO.File]::ReadAllLines($Ini)) { if ($l -match ('^' + [regex]::Escape($key) + '=(.*)$')) { return $matches[1] } }
    return $null
}
function Set-IniValues([hashtable]$changes, [bool]$allowSecrets) {
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($l in [IO.File]::ReadAllLines($Ini)) { [void]$lines.Add($l) }
    $done = 0; $seen = @{}
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^([A-Za-z0-9_]+)=(.*)$') {
            $k = $matches[1]
            if ($changes.ContainsKey($k)) {
                $seen[$k] = $true
                if (-not $allowSecrets -and $k -match '(?i)password|token|secret') { continue }
                $v = [string]$changes[$k]
                if ($v -match "[\r\n]") { throw "Value for $k contains a line break" }
                if ($v.Length -gt 30000) { throw "Value for $k is too long" }
                if ($lines[$i] -ne ($k + '=' + $v)) { $lines[$i] = $k + '=' + $v; $done++ }
            }
        }
    }
    if ($allowSecrets) {
        foreach ($k in $changes.Keys) {
            if ($seen.ContainsKey($k)) { continue }
            $v = [string]$changes[$k]
            if ($v -match "[\r\n]") { throw "Value for $k contains a line break" }
            if ($v.Length -gt 30000) { throw "Value for $k is too long" }
            [void]$lines.Add($k + '=' + $v); $done++
        }
    }
    if ($done -gt 0) {
        Copy-Item $Ini ($Ini + '.bak-dashboard-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
        [IO.File]::WriteAllLines($Ini, $lines.ToArray(), $Utf8NoBom)
    }
    return $done
}

# ---------- RCON ----------
function Read-Exact($stream, [int]$n) {
    $buf = New-Object byte[] $n; $got = 0
    while ($got -lt $n) { $r = $stream.Read($buf, $got, $n - $got); if ($r -le 0) { throw 'RCON connection closed' }; $got += $r }
    return , $buf
}
function New-RconPacket([int]$id, [int]$type, [string]$body) {
    $b = [Text.Encoding]::UTF8.GetBytes($body)
    $ms = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter($ms)
    $w.Write([int](10 + $b.Length)); $w.Write([int]$id); $w.Write([int]$type); $w.Write($b); $w.Write([byte]0); $w.Write([byte]0); $w.Flush()
    return , $ms.ToArray()
}
function Read-RconPacket($stream) {
    $len = [BitConverter]::ToInt32((Read-Exact $stream 4), 0)
    if ($len -lt 10 -or $len -gt 70000) { throw 'Bad RCON packet' }
    $rest = Read-Exact $stream $len
    return @{ id = [BitConverter]::ToInt32($rest, 0); type = [BitConverter]::ToInt32($rest, 4); body = [Text.Encoding]::UTF8.GetString($rest, 8, $len - 10) }
}
function Send-Rcon([string]$cmd) {
    if ($DryRun) { Write-Audit "DRYRUN rcon: $cmd"; return '' }
    $pw = Get-IniValue 'RCONPassword'
    if (-not $pw) { throw 'RCON is not set up yet. Use "Enable RCON" while the server is stopped, then start the server.' }
    $port = [int](Get-IniValue 'RCONPort'); if ($port -le 0) { $port = 27015 }
    $c = New-Object Net.Sockets.TcpClient; $c.ReceiveTimeout = 8000; $c.SendTimeout = 8000
    try {
        $c.Connect('127.0.0.1', $port); $s = $c.GetStream()
        $p = New-RconPacket 1 3 $pw; $s.Write($p, 0, $p.Length)
        $ok = $false
        for ($i = 0; $i -lt 3; $i++) { $r = Read-RconPacket $s; if ($r.type -eq 2) { if ($r.id -eq -1) { throw 'RCON password was rejected' }; $ok = $true; break } }
        if (-not $ok) { throw 'RCON login failed' }
        $p = New-RconPacket 2 2 $cmd; $s.Write($p, 0, $p.Length)
        try { return (Read-RconPacket $s).body } catch { return '' }
    } finally { $c.Close() }
}

# ---------- status ----------
$ReasonText = @{
    'NonAsciiCharacters' = 'the username has non-English characters'
    'WrongPassword'      = 'wrong password'
    'InvalidUsername'    = 'invalid username'
}
function Convert-LogTime([string]$stamp) {
    # log stamp looks like 23-11-26 19:39:37.216 (dd-MM-yy)
    try {
        $d = [datetime]::ParseExact(($stamp -replace '\.\d+$', ''), 'dd-MM-yy HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        $label = $(if ($d.Date -eq (Get-Date).Date) { $d.ToString('HH:mm') } else { $d.ToString('dd/MM HH:mm') })
        return @{ label = $label; key = $d.ToString('yyyyMMddHHmmss'); dt = $d }
    } catch { return @{ label = ''; key = '0'; dt = $null } }
}
# Player ping: players.json maps a player name to a home-network/Tailscale IP, e.g. { "PlayerName": "100.64.0.1" }.
# Returns $null (not mapped / still measuring), -1 (no reply) or milliseconds. Never blocks: pings run async.
$PlayersFile = Join-Path $Root 'players.json'
$script:PlayerMap = @{}; $script:PlayerMapAt = [datetime]::MinValue; $script:PingCache = @{}; $script:PingTask = @{}
function Get-PlayerPing([string]$name) {
    if (((Get-Date) - $script:PlayerMapAt).TotalSeconds -gt 30) {
        $script:PlayerMapAt = Get-Date; $map = @{}
        if (Test-Path $PlayersFile) {
            try {
                $o = Get-Content $PlayersFile -Raw | ConvertFrom-Json
                foreach ($pp in $o.PSObject.Properties) { $ip = [string]$pp.Value; if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$' -and (Test-AllowedIP $ip)) { $map[$pp.Name.ToLower()] = $ip } }
            } catch { }
        }
        $script:PlayerMap = $map
    }
    $key = $name.ToLower(); $ip = $script:PlayerMap[$key]
    if (-not $ip) { return $null }
    $t = $script:PingTask[$key]
    if ($t -and $t.IsCompleted) {
        $ms = -1
        if (-not $t.IsFaulted -and -not $t.IsCanceled -and $t.Result.Status -eq 'Success') { $ms = [int]$t.Result.RoundtripTime }
        $script:PingCache[$key] = @{ ms = $ms; at = Get-Date }; $script:PingTask.Remove($key); $t = $null
    }
    $c = $script:PingCache[$key]
    if (-not $t -and (-not $c -or ((Get-Date) - $c.at).TotalSeconds -gt 4)) {
        $script:PingTask[$key] = (New-Object Net.NetworkInformation.Ping).SendPingAsync($ip, 2000)
    }
    if ($c) { return $c.ms }
    return $null
}
function Get-Status([bool]$full) {
    $p = Get-ServerProc
    $running = [bool]$p
    $uptime = $null; $mem = $null; $procStart = $null
    if ($p) {
        $pr = Get-Process -Id $p.ProcessId -ErrorAction SilentlyContinue
        if ($pr) { $procStart = $pr.StartTime; $uptime = [int]((Get-Date) - $procStart).TotalSeconds; $mem = [int]($pr.WorkingSet64 / 1MB) }
    }
    $ports = @()
    foreach ($pt in (Get-GamePorts)) { $e = Get-NetUDPEndpoint -LocalPort $pt -ErrorAction SilentlyContinue; $ports += @{ port = $pt; listening = [bool]$e } }
    $allListening = (@($ports | Where-Object { -not $_.listening }).Count -eq 0)
    $state = 'offline'
    if ($running) { $state = $(if ($allListening) { 'online' } else { 'starting' }) }

    $dbg = Get-LatestLog '*DebugLog-server.txt'; $version = ''
    if ($dbg) {
        if (-not $script:VersionCache.ContainsKey($dbg.FullName)) {
            $m = Select-String $dbg.FullName -Pattern 'version=(\d+\.\d+\.\d+)' -List -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($m) { $script:VersionCache[$dbg.FullName] = $m.Matches[0].Groups[1].Value }
        }
        $version = $script:VersionCache[$dbg.FullName]
    }

    $online = @{}; $events = @()
    $ul = Get-LatestLog '*_user.txt'
    if ($ul) {
        foreach ($l in (Read-TailLines $ul.FullName 1000000)) {
            if ($l -match '^\[(.+?)\].*"(.+?)" fully connected') {
                $t = Convert-LogTime $matches[1]
                if (-not $procStart -or ($t.dt -and $t.dt -ge $procStart.AddSeconds(-5))) { $online[$matches[2]] = $t.label }
                $events += @{ kind = 'join'; text = "$($matches[2]) joined"; time = $t.label; key = $t.key }
            } elseif ($l -match '^\[(.+?)\].*"(.+?)" disconnected player') {
                $t = Convert-LogTime $matches[1]
                if (-not $procStart -or ($t.dt -and $t.dt -ge $procStart.AddSeconds(-5))) { $online.Remove($matches[2]) }
                $events += @{ kind = 'leave'; text = "$($matches[2]) left"; time = $t.label; key = $t.key }
            } elseif ($l -match '^\[(.+?)\] access denied: user "(.*?)" reason "(.*?)"') {
                $t = Convert-LogTime $matches[1]; $why = $matches[3]; if ($ReasonText.ContainsKey($why)) { $why = $ReasonText[$why] }
                $events += @{ kind = 'refused'; text = "$($matches[2]) was refused: $why"; time = $t.label; key = $t.key }
            }
        }
    }
    if (-not $running) { $online = @{} }
    $chat = Get-LatestLog '*_chat.txt'
    if ($chat -and $chat.Length -gt 0) {
        foreach ($l in (Read-TailLines $chat.FullName 40000)) {
            if ($l -match '^\[(.+?)\].*author=''(.*?)''.*?text=''(.*?)''') {
                $t = Convert-LogTime $matches[1]; $events += @{ kind = 'chat'; text = "$($matches[2]): $($matches[3])"; time = $t.label; key = $t.key }
            }
        }
    }
    $events = @($events | Sort-Object { $_.key } -Descending | Select-Object -First 30)

    $addr = @()
    Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { (Test-AllowedIP $_.IPAddress) -and -not (Test-Loopback $_.IPAddress) } | ForEach-Object {
        $addr += @{ label = $(if ($_.IPAddress -match '^100\.') { 'Tailscale' } else { 'Home network' }); ip = $_.IPAddress }
    }
    $lastSave = $null
    $sf = Get-ChildItem $SaveDir -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($sf) { $lastSave = $sf.LastWriteTime.ToString('yyyy-MM-dd HH:mm') }
    $items = Get-IniItems
    $get = { param($k) ($items | Where-Object { $_.key -eq $k } | Select-Object -First 1).value }
    $mods = @(((& $get 'Mods') -split ';') | Where-Object { $_ }).Count

    $res = @{
        state = $state; running = $running; uptimeSeconds = $uptime; memoryMB = $mem; ports = $ports; version = $version
        players = @($online.Keys | Sort-Object | ForEach-Object { @{ name = $_; since = $online[$_]; ping = (Get-PlayerPing $_) } })
        maxPlayers = (& $get 'MaxPlayers'); events = $events; addresses = $addr; mods = $mods; now = (Get-Date).ToString('HH:mm:ss')
        alert = $(if ($script:Alert -and -not $full) { @{ time = $script:Alert.time; date = $script:Alert.date; lines = @(); autoStartAt = $script:Alert.autoStartAt; note = $script:Alert.note } } else { $script:Alert })
    }
    if ($full) {
        $nc = Get-Notify; $nh = ''; try { $nh = ([Uri]$nc.url).Authority } catch { }
        $res.notify = @{ enabled = $nc.enabled; configured = [bool]($nc.url -and $nc.key); host = $nh }
        $ac = Get-AutoStart
        $res.autostart =@{ enabled = $ac.enabled; delaySeconds = $ac.delaySeconds; maxPerHour = $ac.maxPerHour; pending = [bool]$script:Auto.pending }
        $sc = Get-Schedule
        $res.schedule =@{ enabled = $sc.enabled; time = $sc.time; backup = $sc.backup; updatemods = $sc.updatemods; warnMinutes = @($sc.warnMinutes); phase = $script:Sched.phase
            next = $(if ($sc.enabled) { (Get-NextRun $sc).ToString('yyyy-MM-dd HH:mm') } else { $null }); lastRun = (Get-LastRun); dryRun = $DryRun }
        $res.lastSave = $lastSave
        $res.pauseEmpty = (& $get 'PauseEmpty')
        $res.rconSet = [bool](Get-IniValue 'RCONPassword')
        $res.backups = @(Get-ChildItem $Backups -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 8 | ForEach-Object { $_.Name })
        $res.updating = [bool]($script:UpdateProc -and -not $script:UpdateProc.HasExited)
        $res.updateResult = ''
        if ($script:UpdateLog -and (Test-Path $script:UpdateLog)) {
            $last = @(Get-Content $script:UpdateLog -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -ne '' } | Select-Object -Last 1)
            if ($last.Count -gt 0) { $res.updateResult = [string]$last[0] }
        }
    }
    return $res
}
function Get-LogText([string]$which, [int]$lines, [string]$q) {
    $map = @{ server = '*DebugLog-server.txt'; user = '*_user.txt'; chat = '*_chat.txt'; connections = '*_connections.txt'; cmd = '*_cmd.txt'; pvp = '*_pvp.txt'; perk = '*_PerkLog.txt' }
    if (-not $map.ContainsKey($which)) { throw 'Unknown log' }
    $f = Get-LatestLog $map[$which]
    if (-not $f) { return @{ file = ''; lines = @() } }
    if ($lines -lt 10) { $lines = 10 }; if ($lines -gt 2000) { $lines = 2000 }
    $all = Read-TailLines $f.FullName 3000000
    if ($q) { $all = @($all | Where-Object { $_ -like "*$q*" }) }
    $all = @($all | Select-Object -Last $lines | ForEach-Object { Hide-Ids $_ })
    return @{ file = $f.Name; lines = $all; size = $f.Length; modified = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss') }
}
function Start-ServerProc { if ($DryRun) { Write-Audit 'DRYRUN start server'; return }; $a = @{ FilePath = $StartScript; WorkingDirectory = $Srv }; if ($StartArgs) { $a.ArgumentList = $StartArgs }; Start-Process @a }
function Start-Backup {
    # returns @{ dest; proc } - proc is the hidden robocopy chain; the server must already be stopped
    $dest = Join-Path $Backups (Get-Date -Format 'yyyy-MM-dd_HH-mm')
    if ($DryRun) { Write-Audit "DRYRUN backup to $dest"; return @{ dest = $dest; proc = $null } }
    New-Item -ItemType Directory -Force $dest | Out-Null
    $cmd = "robocopy `"$SaveDir`" `"$dest\world`" /E /NFL /NDL /NJH /NJS /NP & robocopy `"$Zom\db`" `"$dest\db`" /E /NFL /NDL /NJH /NJS /NP & robocopy `"$Zom\Server`" `"$dest\Server`" /E /NFL /NDL /NJH /NJS /NP"
    $p = Start-Process cmd.exe -ArgumentList '/c', $cmd -WindowStyle Hidden -PassThru
    $script:LastBackup = @{ dest = $dest; proc = $p; done = $false }
    return @{ dest = $dest; proc = $p }
}
# Keeps only the newest $KeepBackups backups. Runs only after a NEW backup finished and has world files in it.
# Only folders named like 2026-11-24_04-00 that sit directly inside the backup folder are ever deleted.
$KeepBackups = $KeepBackupsSetting
$script:LastBackup = $null
function Remove-OldBackups {
    $base = $Backups.TrimEnd('\')
    # Only backups that really contain world files count. An empty or failed folder is never counted and never deleted here.
    $dirs = @(Get-ChildItem -LiteralPath $base -Directory -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}$' -and [bool](Get-ChildItem -LiteralPath (Join-Path $_.FullName 'world') -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1)
    } | Sort-Object Name -Descending)
    if ($dirs.Count -le $KeepBackups) { return }
    foreach ($d in ($dirs | Select-Object -Skip $KeepBackups)) {
        if ((Split-Path $d.FullName -Parent) -ne $base) { Write-Audit "BACKUP cleanup skipped an unexpected path: $($d.Name)"; continue }
        # A backup holds tens of thousands of files and takes about 40 s to delete, so it runs in the background (the dashboard stays responsive).
        try {
            Start-Process cmd.exe -ArgumentList '/c', "rmdir /s /q `"$($d.FullName)`"" -WindowStyle Hidden -ErrorAction Stop
            Write-Audit "BACKUP deleting old backup $($d.Name) in the background (keeping the newest $KeepBackups)"
        }
        catch { Write-Audit "BACKUP could not delete $($d.Name): $($_.Exception.Message)" }
    }
}
function Step-Backup {
    $b = $script:LastBackup; if (-not $b -or $b.done) { return }
    if ($b.proc -and -not $b.proc.HasExited) { return }
    $b.done = $true
    $ok = $false
    try { $ok = [bool](Get-ChildItem -LiteralPath (Join-Path $b.dest 'world') -Recurse -File -ErrorAction Stop | Select-Object -First 1) } catch { }
    if (-not $ok) { Write-Audit "BACKUP finished but $($b.dest) has no world files. Old backups were NOT deleted."; return }
    Write-Audit "BACKUP finished: $($b.dest)"
    Remove-OldBackups
}
function Start-ModUpdate {
    if ($DryRun) { Write-Audit 'DRYRUN update mods'; return }
    $script:UpdateLog = Join-Path $Root 'updatemods.log'
    Remove-Item $script:UpdateLog -ErrorAction SilentlyContinue
    $script:UpdateProc = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$UpdateScript`"" -WindowStyle Hidden -PassThru -RedirectStandardOutput $script:UpdateLog
}
function Invoke-Action([string]$name) {
    $running = [bool](Get-ServerProc)
    if ($script:Sched.phase -ne 'idle' -and $name -ne 'save') { return @{ ok = $false; message = 'A scheduled restart is in progress. Wait for it to finish.' } }
    switch ($name) {
        'start' {
            if ($running) { return @{ ok = $false; message = 'The server is already running.' } }
            Start-ServerProc
            return @{ ok = $true; message = 'Starting the server. It takes about 3 minutes to finish loading.' }
        }
        'backup' {
            if ($running) { return @{ ok = $false; message = 'Stop the server first. Backing up a running world can copy half-written files.' } }
            $b = Start-Backup
            return @{ ok = $true; message = "Backup started in $($b.dest). It finishes in a minute or two." }
        }
        'save' { if (-not $running) { return @{ ok = $false; message = 'The server is not running.' } }; [void](Send-Rcon 'save'); return @{ ok = $true; message = 'Save command sent.' } }
        'stop' {
            if (-not $running) { return @{ ok = $false; message = 'The server is already stopped.' } }
            [void](Send-Rcon 'save'); $script:ExpectStop = Get-Date; Start-Sleep 3; [void](Send-Rcon 'quit')
            return @{ ok = $true; message = 'Save and quit sent. The server window closes by itself when it is done.' }
        }
        'updatemods' {
            if ($running) { return @{ ok = $false; message = 'Stop the server first. Mods cannot be updated while the server is running.' } }
            if (-not $UpdateScript) { return @{ ok = $false; message = 'No mod update script is set. Add updateModsScript to config.json.' } }
            if ($script:UpdateProc -and -not $script:UpdateProc.HasExited) { return @{ ok = $false; message = 'An update is already running.' } }
            Start-ModUpdate
            return @{ ok = $true; message = 'Updating all mods from Steam. This takes a few minutes. The status shows here when it is done.' }
        }
        'enablercon' {
            if ($running) { return @{ ok = $false; message = 'Stop the server first, then enable RCON, then start it again.' } }
            if ($DryRun) { return @{ ok = $true; message = 'Dry run: nothing changed.' } }
            if (Get-IniValue 'RCONPassword') { return @{ ok = $false; message = 'RCON is already enabled.' } }
            $b = New-Object byte[] 18; $Rng.GetBytes($b)
            $n = Set-IniValues @{ RCONPassword = ([Convert]::ToBase64String($b) -replace '[^A-Za-z0-9]', 'k'); RCONPort = '27015' } $true
            if ($n -eq 0) { return @{ ok = $false; message = 'Could not write RCON settings to the server .ini file.' } }
            return @{ ok = $true; message = 'RCON enabled. Start the server again to turn it on. The Save and Stop buttons will then work.' }
        }
        default { throw 'Unknown action' }
    }
}

# ---------- scheduled restart, crash alert, audit, mod names ----------
$ScheduleFile = Join-Path $Root 'schedule.json'
$StateFile    = Join-Path $Root 'schedule.state.json'
$script:Sched = @{ phase = 'idle'; key = ''; t0 = $null; proc = $null; warned = @{} }
$script:ExpectStop = $null; $script:WasRunning = $null; $script:Alert = $null; $script:StartedAt = Get-Date; $script:Boot = $null
$script:ModCache = $null; $script:ModCacheAt = [datetime]::MinValue

# ---- Discord notifications (through the bot's notify API on the home network / Tailscale) ----
# notify.json: { "enabled": true, "url": "http://100.64.0.1:8787/api/zomboid/notify", "key": "<bearer key>", "events": { "restart_begin": false } }
# The key lives only in that local file. It is never sent to the browser, never logged, and messages never contain passwords or IPs.
$NotifyFile = Join-Path $Root 'notify.json'
$script:Http = New-Object System.Net.Http.HttpClient; $script:Http.Timeout = [TimeSpan]::FromSeconds(6)
$script:NotifyTasks = @()
function Get-Notify {
    $c = @{ enabled = $true; url = ''; key = ''; events = @{} }
    if (Test-Path $NotifyFile) {
        try {
            $o = Get-Content $NotifyFile -Raw | ConvertFrom-Json
            if ($null -ne $o.enabled) { $c.enabled = [bool]$o.enabled }
            $c.url = [string]$o.url; $c.key = [string]$o.key
            if ($o.events) { foreach ($p in $o.events.PSObject.Properties) { $c.events[$p.Name] = [bool]$p.Value } }
        } catch { }
    }
    return $c
}
function Test-NotifyUrl([string]$u) {
    try { $x = [Uri]$u; return (($x.Scheme -eq 'http' -or $x.Scheme -eq 'https') -and (Test-AllowedIP $x.Host)) } catch { return $false }
}
# The bot only accepts: server_start, server_stop, server_crash, player_join, player_leave, player_death, restart_warning, mod_update, custom.
# Dashboard event name (used for the on/off switches in notify.json) -> event name sent to the bot.
$NotifyWire = @{
    server_crash = 'server_crash'; server_recovered = 'server_start'; restart_begin = 'server_stop'; restart_done = 'server_start'
    restart_warning = 'restart_warning'; mod_update = 'mod_update'; server_stopped = 'server_stop'; server_online = 'server_start'; server_start_slow = 'custom'; player_death = 'player_death'; player_join = 'player_join'
    autostart_attempt = 'custom'; autostart_gave_up = 'custom'; restart_skipped = 'custom'; restart_failed = 'custom'; test = 'custom'
}
function Get-NotifyHint([int]$code) {
    switch ($code) {
        401 { return 'the bot rejected the key. Check "key" in notify.json.' }
        404 { return 'the bot has no channel yet. Run /zomboid #channel in Discord first.' }
        429 { return 'too many messages (the bot allows 30 per minute). Wait a minute.' }
        502 { return 'the bot cannot post in that channel. Check its permissions there.' }
        default { return 'unexpected answer from the bot.' }
    }
}
function Send-Notify([string]$event, [string]$message, [bool]$ping = $false, [bool]$wait = $false) {
    # Never throws. Returns a short status text. Events are sent in the background so the dashboard never freezes.
    try {
        $c = Get-Notify
        if (-not $c.enabled) { return 'Notifications are turned off in notify.json.' }
        if (-not $wait -and $c.events.ContainsKey($event) -and -not $c.events[$event]) { return 'This event is turned off.' }
        if (-not $c.url -or -not $c.key) { return 'Not set up yet: put the key in notify.json.' }
        if (-not (Test-NotifyUrl $c.url)) { Write-Audit 'NOTIFY blocked: the url must be an http address on the home network or Tailscale'; return 'The url must be an IP address on the home network or Tailscale.' }
        if ($DryRun -and -not (Test-Loopback ([Uri]$c.url).Host)) { Write-Audit "DRYRUN notify $event"; return 'Test mode: not sent.' }
        $wire = $NotifyWire[$event]; if (-not $wire) { $wire = 'custom' }
        $json = ConvertTo-Json -InputObject @{ event = $wire; message = $message; ping = $ping } -Compress
        $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $c.url)
        $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue('Bearer', $c.key)
        $req.Content = New-Object System.Net.Http.StringContent($json, [Text.Encoding]::UTF8, 'application/json')
        $t = $script:Http.SendAsync($req)
        if (-not $wait) { $script:NotifyTasks += @{ task = $t; event = $event }; return 'queued' }
        if (-not $t.Wait(7000)) { return 'No answer from the bot within 7 seconds.' }
        $code = [int]$t.Result.StatusCode; $t.Result.Dispose()
        if ($code -ge 200 -and $code -lt 300) { Write-Audit "NOTIFY $event sent (HTTP $code)"; return "Sent (HTTP $code)." }
        $hint = Get-NotifyHint $code
        Write-Audit "NOTIFY $event failed (HTTP $code): $hint"; return "Not sent (HTTP $code): $hint"
    } catch {
        $m = $_.Exception.Message; if ($_.Exception.InnerException) { $m = $_.Exception.InnerException.Message }
        Write-Audit "NOTIFY $event failed: $m"; return "Could not reach the bot: $m"
    }
}
function Step-Notify {
    if ($script:NotifyTasks.Count -eq 0) { return }
    $keep = @()
    foreach ($n in $script:NotifyTasks) {
        if (-not $n.task.IsCompleted) { $keep += $n; continue }
        if ($n.task.IsFaulted -or $n.task.IsCanceled) {
            $m = 'request failed'; if ($n.task.Exception -and $n.task.Exception.InnerException) { $m = $n.task.Exception.InnerException.Message }
            Write-Audit "NOTIFY $($n.event) failed: $m"
        } else {
            $code = [int]$n.task.Result.StatusCode; $n.task.Result.Dispose()
            if ($code -ge 200 -and $code -lt 300) { Write-Audit "NOTIFY $($n.event) sent (HTTP $code)" } else { Write-Audit "NOTIFY $($n.event) failed (HTTP $code): $(Get-NotifyHint $code)" }
        }
    }
    $script:NotifyTasks = $keep
}

function Get-Schedule {
    # Defaults are OFF: nothing restarts until an admin turns the schedule on.
    $c = @{ enabled = $false; time = '03:00'; backup = $true; updatemods = $false; warnMinutes = @(5, 1) }
    if (Test-Path $ScheduleFile) {
        try {
            $o = Get-Content $ScheduleFile -Raw | ConvertFrom-Json
            if ($null -ne $o.enabled) { $c.enabled = [bool]$o.enabled }
            if ([string]$o.time -match '^([01]\d|2[0-3]):[0-5]\d$') { $c.time = [string]$o.time }
            if ($null -ne $o.backup) { $c.backup = [bool]$o.backup }
            if ($null -ne $o.updatemods) { $c.updatemods = [bool]$o.updatemods }
            if ($null -ne $o.warnMinutes) { $w = @(@($o.warnMinutes) | ForEach-Object { [int]$_ } | Where-Object { $_ -ge 1 -and $_ -le 60 } | Sort-Object -Descending -Unique); $c.warnMinutes = $w }
        } catch { }
    }
    return $c
}
function Save-Schedule($c) { [IO.File]::WriteAllText($ScheduleFile, (ConvertTo-Json -InputObject $c -Depth 3), $Utf8NoBom) }
function Get-LastRun { if (Test-Path $StateFile) { try { return [string]((Get-Content $StateFile -Raw | ConvertFrom-Json).lastRun) } catch { } }; return '' }
function Set-LastRun([string]$key) { [IO.File]::WriteAllText($StateFile, (ConvertTo-Json -InputObject @{ lastRun = $key }), $Utf8NoBom) }
function Get-NextTarget($cfg) {
    $now = Get-Date
    $t = [datetime]::ParseExact($now.ToString('yyyy-MM-dd') + ' ' + $cfg.time, 'yyyy-MM-dd HH:mm', $null)
    if ($now -ge $t.AddMinutes(10)) { $t = $t.AddDays(1) }
    return $t
}
function Get-NextRun($cfg) {
    # Like Get-NextTarget, but once today's run is done (or skipped) the next run is tomorrow.
    $t = Get-NextTarget $cfg
    if ((Get-LastRun) -eq $t.ToString('yyyy-MM-dd HH:mm')) { $t = $t.AddDays(1) }
    return $t
}
function Finish-Restart([string]$key, [string]$why, [bool]$clearExpectStop = $true) {
    if ($why) {
        Write-Audit "SCHEDULE $why"
        if ($why -match '^restart done') { }   # the "server stopped" and "server online" messages already cover this
        elseif ($why -match '^skipped') { [void](Send-Notify 'restart_skipped' "The scheduled restart was $why" $false) }
        else { [void](Send-Notify 'restart_failed' "The scheduled restart did not complete: $why" $true) }
    }
    Set-LastRun $key
    if ($clearExpectStop) { $script:ExpectStop = $null }
    $script:Sched.phase = 'idle'; $script:Sched.proc = $null
}
function Step-Schedule([bool]$running) {
    $cfg = Get-Schedule; $st = $script:Sched; $now = Get-Date
    $target = Get-NextTarget $cfg; $key = $target.ToString('yyyy-MM-dd HH:mm')
    switch ($st.phase) {
        'idle' {
            if (-not $cfg.enabled -or (Get-LastRun) -eq $key) { return }
            if ($running) {
                foreach ($m in $cfg.warnMinutes) {
                    $wt = $target.AddMinutes(-$m); $wk = "$key-$m"
                    if ($script:StartedAt -le $wt -and $now -ge $wt -and $now -lt $wt.AddMinutes(1) -and -not $st.warned.ContainsKey($wk)) {
                        $st.warned[$wk] = 1
                        $txt = "Server restart in $m minute$(if ($m -gt 1) { 's' }) for the daily save and backup. Please find a safe spot and log out."
                        try { [void](Send-Rcon "servermsg `"$txt`""); Write-Audit "SCHEDULE warning sent ($m min)" } catch { Write-Audit "SCHEDULE warning failed: $($_.Exception.Message)" }
                        [void](Send-Notify 'restart_warning' $txt $false)
                    }
                }
            }
            if ($now -ge $target -and $now -lt $target.AddMinutes(10)) {
                # Never restart without notice: the dashboard must have been up for the last minute before the restart time.
                if ($script:StartedAt -gt $target.AddMinutes(-1)) { Finish-Restart $key 'skipped: the dashboard started too close to the restart time to warn players'; return }
                if (-not $running) { Finish-Restart $key 'skipped: server was not running at restart time'; return }
                if (-not $DryRun -and -not (Get-IniValue 'RCONPassword')) { Finish-Restart $key 'skipped: RCON is not enabled'; return }
                Write-Audit 'SCHEDULE restart begins (save, quit)'
                $script:ExpectStop = Get-Date
                try { [void](Send-Rcon 'save'); Start-Sleep 3; [void](Send-Rcon 'quit') } catch { Finish-Restart $key "failed to send save/quit: $($_.Exception.Message). Server left running."; return }
                $st.phase = 'stopping'; $st.t0 = $now; $st.key = $key
            }
        }
        'stopping' {
            $stopped = ($DryRun -or -not $running)
            if ($stopped) {
                if ($cfg.backup) { $b = Start-Backup; $st.proc = $b.proc; $st.t0 = $now; $st.phase = 'backup'; Write-Audit "SCHEDULE backup started: $($b.dest)" }
                elseif ($cfg.updatemods -and $UpdateScript) { Start-ModUpdate; $st.proc = $script:UpdateProc; $st.t0 = $now; $st.phase = 'update'; Write-Audit 'SCHEDULE mod update started' }
                else { $st.phase = 'start' }
            } elseif (($now - $st.t0).TotalMinutes -gt 6) { Finish-Restart $st.key 'gave up: the server did not stop within 6 minutes. It was left running.' $false }
        }
        'backup' {
            if (-not $st.proc -or $st.proc.HasExited -or ($now - $st.t0).TotalMinutes -gt 30) {
                Write-Audit 'SCHEDULE backup finished'
                if ($cfg.updatemods -and $UpdateScript) { Start-ModUpdate; $st.proc = $script:UpdateProc; $st.t0 = $now; $st.phase = 'update'; Write-Audit 'SCHEDULE mod update started' } else { $st.phase = 'start' }
            }
        }
        'update' {
            if (-not $st.proc -or $st.proc.HasExited -or ($now - $st.t0).TotalMinutes -gt 30) { Write-Audit 'SCHEDULE mod update finished'; [void](Send-Notify 'mod_update' 'Mods were updated from Steam during the scheduled restart.' $false); $st.phase = 'start' }
        }
        'start' {
            Start-ServerProc; Finish-Restart $st.key 'restart done: server is starting again'
        }
    }
}
# ---- optional auto-start after an unexpected stop (OFF by default) ----
$AutoFile = Join-Path $Root 'autostart.json'
$script:Auto = @{ pending = $false; at = $null; history = @() }
function Get-AutoStart {
    $c = @{ enabled = $false; delaySeconds = 120; maxPerHour = 3 }
    if (Test-Path $AutoFile) {
        try {
            $o = Get-Content $AutoFile -Raw | ConvertFrom-Json
            if ($null -ne $o.enabled) { $c.enabled = [bool]$o.enabled }
            if ($null -ne $o.delaySeconds) { $c.delaySeconds = [Math]::Min(900, [Math]::Max(10, [int]$o.delaySeconds)) }
            if ($null -ne $o.maxPerHour) { $c.maxPerHour = [Math]::Min(10, [Math]::Max(1, [int]$o.maxPerHour)) }
        } catch { }
    }
    return $c
}
function Save-AutoStart($c) { [IO.File]::WriteAllText($AutoFile, (ConvertTo-Json -InputObject $c -Depth 3), $Utf8NoBom) }
function Step-AutoStart([bool]$running) {
    $a = $script:Auto; if (-not $a.pending) { return }
    if ($running) { $a.pending = $false; return }                       # someone already started it
    $ac = Get-AutoStart
    if (-not $ac.enabled) { $a.pending = $false; if ($script:Alert) { $script:Alert.autoStartAt = $null }; return }
    if ((Get-Date) -lt $a.at) { return }
    if ($script:Sched.phase -ne 'idle') { $a.pending = $false; return }  # a scheduled restart owns the server right now
    $a.history = @($a.history | Where-Object { $_ -gt (Get-Date).AddHours(-1) })
    $a.pending = $false
    if ($script:Alert) { $script:Alert.autoStartAt = $null }
    if ($a.history.Count -ge $ac.maxPerHour) {
        Write-Audit "AUTOSTART gave up: already tried $($a.history.Count) times in the last hour. Start the server by hand."
        if ($script:Alert) { $script:Alert.note = "Auto-start gave up after $($a.history.Count) attempts in an hour. Please check the server and start it by hand." }
        [void](Send-Notify 'autostart_gave_up' "Auto-start gave up after $($a.history.Count) attempts in an hour. $Title is DOWN and needs a manual start." $true)
        return
    }
    $a.history += (Get-Date)
    Write-Audit "AUTOSTART starting the server (attempt $($a.history.Count) in the last hour)"
    [void](Send-Notify 'autostart_attempt' "Auto-start: starting $Title again (attempt $($a.history.Count) this hour)." $false)
    if ($script:Alert) { $script:Alert.note = 'Auto-start was attempted at ' + (Get-Date).ToString('HH:mm:ss') + '.' }
    Start-ServerProc
}
function Get-ServerTailLines { $f = Get-LatestLog '*DebugLog-server.txt'; if (-not $f) { return @() }; return @((Read-TailLines $f.FullName 8000) | Select-Object -Last 4 | ForEach-Object { Hide-Ids $_ }) }
# ---- player deaths (read from lines appended to the PerkLog / user log after the dashboard started) ----
$script:DeathPos = @{}; $script:DeathInit = $false; $script:DeathRecent = @{}
function Read-NewLines([string]$path) {
    $pos = $script:DeathPos[$path]
    $fs = New-Object IO.FileStream($path, 'Open', 'Read', 'ReadWrite')
    try {
        $len = $fs.Length
        if ($null -eq $pos) { $pos = $(if ($script:DeathInit) { 0 } else { $len }) }   # files that exist at startup: skip history
        if ($len -lt $pos) { $pos = 0 }
        if ($len -eq $pos) { $script:DeathPos[$path] = $pos; return @() }
        $take = [int][Math]::Min($len - $pos, 1048576)
        [void]$fs.Seek($pos, 'Begin'); $buf = New-Object byte[] $take; $read = 0
        while ($read -lt $take) { $n = $fs.Read($buf, $read, $take - $read); if ($n -le 0) { break }; $read += $n }
        $txt = [Text.Encoding]::UTF8.GetString($buf, 0, $read); $cut = $txt.LastIndexOf("`n")
        if ($cut -lt 0) { $script:DeathPos[$path] = $pos; return @() }        # only complete lines are consumed
        $script:DeathPos[$path] = $pos + [Text.Encoding]::UTF8.GetByteCount($txt.Substring(0, $cut + 1))
        return @($txt.Substring(0, $cut + 1) -split "`r?`n" | Where-Object { $_ })
    } finally { $fs.Close() }
}
function Step-Deaths {
    foreach ($pat in '*_PerkLog.txt', '*_user.txt') {
        $f = Get-LatestLog $pat; if (-not $f) { continue }
        foreach ($l in (Read-NewLines $f.FullName)) {
            $name = $null; $hours = $null
            if ($l -match '"([^"]+)" fully connected') {
                $jn = $matches[1]; $now = Get-Date; $jk = 'join:' + $jn.ToLower()
                if (-not ($script:DeathRecent.ContainsKey($jk) -and (($now - $script:DeathRecent[$jk]).TotalSeconds -lt 60))) {
                    $script:DeathRecent[$jk] = $now
                    Write-Audit "JOIN $jn"
                    [void](Send-Notify 'player_join' "$jn joined the server." $false)
                }
                continue
            }
            if ($l -match '\]\[([^\]]+)\]\[-?\d+,-?\d+,-?\d+\]\[Died\](?:\[Hours Survived: ?([\d.,]+)\])?') { $name = $matches[1]; $hours = $matches[2] }
            elseif ($l -match '"([^"]+)" (?:died|was killed|has died)') { $name = $matches[1] }
            if (-not $name) { continue }
            $now = Get-Date; $k = $name.ToLower()
            if ($script:DeathRecent.ContainsKey($k) -and (($now - $script:DeathRecent[$k]).TotalMinutes -lt 3)) { continue }   # same death seen in two logs
            $script:DeathRecent[$k] = $now
            $m = "$name died."; if ($hours) { $m = "$name died after surviving $hours hours." }
            Write-Audit "DEATH $name"
            [void](Send-Notify 'player_death' $m $false)
        }
    }
    $script:DeathInit = $true
}
function Test-ServerPorts { foreach ($pt in (Get-GamePorts)) { if (-not (Get-NetUDPEndpoint -LocalPort $pt -ErrorAction SilentlyContinue)) { return $false } }; return $true }
$script:MissTicks = 0
function Invoke-Tick {
    # A single failed process lookup must not count as "server stopped": two misses in a row (about 10 s) are needed.
    $raw = [bool](Get-ServerProc)
    if ($raw) { $script:MissTicks = 0; $running = $true }
    else { $script:MissTicks++; $running = [bool]($script:WasRunning -and $script:MissTicks -lt 2) }
    if ($null -ne $script:WasRunning) {
        if ($script:WasRunning -and -not $running) {
            $planned = ($script:ExpectStop -and (((Get-Date) - $script:ExpectStop).TotalMinutes -lt 15))
            if (-not $planned) {
                $script:Alert = @{ time = (Get-Date).ToString('HH:mm'); date = (Get-Date).ToString('yyyy-MM-dd'); lines = @(Get-ServerTailLines) }
                Write-Audit 'ALERT server stopped and the dashboard did not stop it (crash, or quit typed in its window)'
                $ac = Get-AutoStart; $extra = ''
                if ($ac.enabled) {
                    $script:Auto.pending = $true; $script:Auto.at = (Get-Date).AddSeconds($ac.delaySeconds)
                    $script:Alert.autoStartAt = $script:Auto.at.ToString('HH:mm:ss')
                    Write-Audit "AUTOSTART will start the server at $($script:Alert.autoStartAt) unless cancelled"
                    $extra = " Auto-start will try again at $($script:Alert.autoStartAt)."
                }
                [void](Send-Notify 'server_crash' ("$Title stopped unexpectedly at $((Get-Date).ToString('HH:mm')) (crash, or someone typed quit)." + $extra) $true)
            } else {
                $script:ExpectStop = $null   # the planned-stop flag is single use
                [void](Send-Notify 'server_stopped' "$Title has stopped." $false)
            }
        }
        if ($running -and -not $script:WasRunning) {
            # process just appeared: wait until the game ports are open, then announce "online"
            $script:ExpectStop = $null
            $script:Boot = @{ at = Get-Date; afterCrash = [bool]$script:Alert; slowSent = $false }
            $script:Alert = $null
        }
    }
    $script:WasRunning = $running
    if ($script:Boot) {
        if (-not $running) { $script:Boot = $null }   # stopped again while loading; the crash path handles that
        elseif (Test-ServerPorts) {
            $m = "$Title is online and ready to join."; if ($script:Boot.afterCrash) { $m += ' (It recovered after the crash.)' }
            [void](Send-Notify 'server_online' $m $false); $script:Boot = $null
        }
        elseif (-not $script:Boot.slowSent -and (((Get-Date) - $script:Boot.at).TotalMinutes -gt 10)) {
            $script:Boot.slowSent = $true
            [void](Send-Notify 'server_start_slow' "$Title started but is still not accepting players after 10 minutes. It may be stuck while loading." $true)
        }
    }
    Step-Schedule $running
    Step-AutoStart $running
    Step-Backup
    Step-Deaths
    Step-Notify
}
function Get-AuditLines([int]$lines, [string]$q) {
    $f = Join-Path $Root 'audit.log'
    if (-not (Test-Path $f)) { return @{ lines = @(); size = 0 } }
    if ($lines -lt 10) { $lines = 10 }; if ($lines -gt 2000) { $lines = 2000 }
    $all = Read-TailLines $f 2000000
    if ($q) { $all = @($all | Where-Object { $_ -like "*$q*" }) }
    return @{ lines = @($all | Select-Object -Last $lines); size = (Get-Item $f).Length }
}
function Get-ModNames {
    # Reads mod.info from the Steam Workshop folders on this PC. Cached for 10 minutes.
    if ($script:ModCache -and ((Get-Date) - $script:ModCacheAt).TotalMinutes -lt 10) { return $script:ModCache }
    $roots = @(); $srvParent = Split-Path $Srv -Parent; $srvSteamApps = Split-Path $srvParent -Parent; $zomParent = Split-Path $Zom -Parent; $zomSteamApps = Split-Path $zomParent -Parent
    foreach ($r in @(
        (Join-Path $srvSteamApps 'workshop\content\108600'),
        (Join-Path $srvParent 'steamapps\workshop\content\108600'),
        (Join-Path $Srv 'steamapps\workshop\content\108600'),
        (Join-Path $zomSteamApps 'workshop\content\108600'),
        (Join-Path $zomParent 'steamapps\workshop\content\108600')
    )) { if ($r -and (Test-Path $r) -and ($roots -notcontains $r)) { $roots += $r } }
    # Only the few folder levels where mod.info lives are checked (a full recursive scan took 30 s and froze the dashboard):
    #   <id>\mods\<Mod>\mod.info   <id>\mods\<Mod>\<version>\mod.info   <id>\<wrapper>\mods\<Mod>\...
    $mods = @{}; $items = @{}
    foreach ($r in $roots) {
        try { $idDirs = @([IO.Directory]::EnumerateDirectories($r)) } catch { continue }
        foreach ($d in $idDirs) {
            $wid = Split-Path $d -Leaf
            $modsDirs = @(); if (Test-Path (Join-Path $d 'mods')) { $modsDirs += (Join-Path $d 'mods') }
            try { foreach ($w in [IO.Directory]::EnumerateDirectories($d)) { $m2 = Join-Path $w 'mods'; if (Test-Path $m2) { $modsDirs += $m2 } } } catch { }
            foreach ($md in $modsDirs) {
                try { $mdirs = @([IO.Directory]::EnumerateDirectories($md)) } catch { continue }
                foreach ($mdir in $mdirs) {
                    $mi = Join-Path $mdir 'mod.info'
                    if (-not (Test-Path $mi -PathType Leaf)) {
                        $mi = $null
                        try { foreach ($v in [IO.Directory]::EnumerateDirectories($mdir)) { $c = Join-Path $v 'mod.info'; if (Test-Path $c -PathType Leaf) { $mi = $c } } } catch { }
                    }
                    if (-not $mi) { continue }
                    $nm = $null; $id = $null; $n = 0
                    try {
                        foreach ($l in [IO.File]::ReadLines($mi)) {
                            if (++$n -gt 40) { break }
                            if (-not $nm -and $l -match '^\s*name\s*=\s*(.+?)\s*$') { $nm = $matches[1] }
                            if (-not $id -and $l -match '^\s*id\s*=\s*(.+?)\s*$') { $id = $matches[1] }
                            if ($nm -and $id) { break }
                        }
                    } catch { continue }
                    if ($id) { if (-not $nm) { $nm = $id }; if (-not $mods.ContainsKey($id)) { $mods[$id] = $nm } }
                    if ($nm) { if (-not $items.ContainsKey($wid)) { $items[$wid] = @() }; if ($items[$wid] -notcontains $nm) { $items[$wid] += $nm } }
                }
            }
        }
    }
    $script:ModCache = @{ mods = $mods; items = $items }; $script:ModCacheAt = Get-Date
    return $script:ModCache
}

# ---------- ban list (read-only SQLite reader + unban through RCON) ----------
# The server keeps bans in db\<serverName>.db: users with the "banned" role (whitelist), plus bannedid and bannedip.
# The file is only ever READ here. Unbanning is done by asking the running server over RCON, never by editing the file.
function Read-Be([byte[]]$b, [int]$o, [int]$n) { [long]$v = 0; for ($i = 0; $i -lt $n; $i++) { $v = ($v -shl 8) -bor $b[$o + $i] }; return $v }
function Read-Varint([byte[]]$b, [int]$o) {
    [long]$v = 0
    for ($i = 0; $i -lt 8; $i++) { $c = $b[$o + $i]; $v = ($v -shl 7) -bor ($c -band 0x7F); if (($c -band 0x80) -eq 0) { return @($v, ($i + 1)) } }
    $v = ($v -shl 8) -bor $b[$o + 8]; return @($v, 9)
}
function Read-DbBytes([string]$path) {
    $fs = New-Object IO.FileStream($path, 'Open', 'Read', 'ReadWrite')
    try { $buf = New-Object byte[] $fs.Length; $got = 0; while ($got -lt $buf.Length) { $n = $fs.Read($buf, $got, $buf.Length - $got); if ($n -le 0) { break }; $got += $n }; return $buf } finally { $fs.Close() }
}
function Read-Record([byte[]]$p) {
    $h = Read-Varint $p 0; $hdrLen = [int]$h[0]; $pos = [int]$h[1]; $types = @()
    while ($pos -lt $hdrLen) { $t = Read-Varint $p $pos; $types += [long]$t[0]; $pos += [int]$t[1] }
    $off = $hdrLen; $vals = New-Object System.Collections.ArrayList
    foreach ($t in $types) {
        if ($t -eq 0) { [void]$vals.Add($null) }
        elseif ($t -ge 1 -and $t -le 6) {
            $len = @(0, 1, 2, 3, 4, 6, 8)[[int]$t]; [long]$v = Read-Be $p $off $len; $bits = 8 * $len
            if ($bits -lt 64 -and ($v -band ([long]1 -shl ($bits - 1)))) { $v = $v - ([long]1 -shl $bits) }
            [void]$vals.Add($v); $off += $len
        }
        elseif ($t -eq 7) { $fb = [byte[]]$p[$off..($off + 7)]; [Array]::Reverse($fb); [void]$vals.Add([BitConverter]::ToDouble($fb, 0)); $off += 8 }
        elseif ($t -eq 8) { [void]$vals.Add(0) }
        elseif ($t -eq 9) { [void]$vals.Add(1) }
        elseif ($t -ge 12 -and ($t % 2) -eq 0) { $len = [int](($t - 12) / 2); [void]$vals.Add('<blob>'); $off += $len }
        elseif ($t -ge 13) { $len = [int](($t - 13) / 2); [void]$vals.Add([Text.Encoding]::UTF8.GetString($p, $off, $len)); $off += $len }
        else { [void]$vals.Add($null) }
    }
    return , @($vals)
}
function Get-PagePayloads([byte[]]$db, [int]$pageNo, [int]$pageSize, [int]$usable, [int]$depth) {
    if ($depth -gt 12) { throw 'database tree too deep' }
    $base = ($pageNo - 1) * $pageSize; $hdr = $base + $(if ($pageNo -eq 1) { 100 } else { 0 })
    $type = $db[$hdr]; $cells = [int](Read-Be $db ($hdr + 3) 2)
    $out = @()
    if ($type -eq 0x05) {
        $ptr = $hdr + 12
        for ($i = 0; $i -lt $cells; $i++) { $co = [int](Read-Be $db ($ptr + 2 * $i) 2); $child = [int](Read-Be $db ($base + $co) 4); $out += Get-PagePayloads $db $child $pageSize $usable ($depth + 1) }
        $right = [int](Read-Be $db ($hdr + 8) 4); $out += Get-PagePayloads $db $right $pageSize $usable ($depth + 1)
    }
    elseif ($type -eq 0x0D) {
        $ptr = $hdr + 8
        for ($i = 0; $i -lt $cells; $i++) {
            $co = $base + [int](Read-Be $db ($ptr + 2 * $i) 2)
            $ps = Read-Varint $db $co; $P = [int]$ps[0]; $o = $co + [int]$ps[1]
            $rid = Read-Varint $db $o; $o += [int]$rid[1]
            $X = $usable - 35
            if ($P -le $X) { $payload = [byte[]]$db[$o..($o + $P - 1)] }
            else {
                $M = [int][Math]::Floor((($usable - 12) * 32) / 255) - 23; $K = $M + (($P - $M) % ($usable - 4)); $local = $(if ($K -le $X) { $K } else { $M })
                $ms = New-Object IO.MemoryStream; $ms.Write($db, $o, $local); $ov = [int](Read-Be $db ($o + $local) 4)
                while ($ov -ne 0 -and $ms.Length -lt $P) { $ob = ($ov - 1) * $pageSize; $take = [Math]::Min($usable - 4, $P - $ms.Length); $ms.Write($db, $ob + 4, [int]$take); $ov = [int](Read-Be $db $ob 4) }
                $payload = $ms.ToArray()
            }
            $rec = Read-Record $payload; $out += , @{ rowid = [long]$rid[0]; vals = $rec }
        }
    }
    return $out
}
function Get-SqliteTable([byte[]]$db, [string]$table) {
    if ([Text.Encoding]::ASCII.GetString($db, 0, 15) -ne 'SQLite format 3') { throw 'not a SQLite database' }
    $pageSize = [int](Read-Be $db 16 2); if ($pageSize -eq 1) { $pageSize = 65536 }
    $usable = $pageSize - $db[20]
    $enc = [int](Read-Be $db 56 4); if ($enc -gt 1) { throw 'unsupported text encoding' }
    $master = Get-PagePayloads $db 1 $pageSize $usable 0
    $row = $master | Where-Object { $_.vals[0] -eq 'table' -and $_.vals[1] -eq $table } | Select-Object -First 1
    if (-not $row) { return $null }
    $sql = [string]$row.vals[4]; $root = [int]$row.vals[3]
    $open = $sql.IndexOf('('); $close = $sql.LastIndexOf(')'); $body = $sql.Substring($open + 1, $close - $open - 1)
    $cols = @(); $depth = 0; $cur = ''
    foreach ($ch in $body.ToCharArray()) { if ($ch -eq '(') { $depth++ } elseif ($ch -eq ')') { $depth-- }; if ($ch -eq ',' -and $depth -eq 0) { $cols += $cur; $cur = '' } else { $cur += $ch } }
    $cols += $cur
    $names = @(); foreach ($c in $cols) { $t = $c.Trim(); if ($t -match '^(?i)(PRIMARY|UNIQUE|FOREIGN|CHECK|CONSTRAINT)\b') { continue }; $names += (($t -split '\s+')[0] -replace '[`"\[\]'']', '') }
    return @{ columns = $names; rows = @(Get-PagePayloads $db $root $pageSize $usable 0) }
}
function Get-Clip([object]$v, [int]$max = 200) { $s = [string]$v; if ($s.Length -gt $max) { return $s.Substring(0, $max) }; return $s }
function Get-BanEntries([string]$dbPath) {
    # One entry per banned player. Only these columns are ever read: username, steamid, role, lastConnection (whitelist);
    # steamid, reason (bannedid); ip, username, reason (bannedip); username, type, text, issuedBy, lastUpdate (userlog). Never passwords.
    if (-not (Test-Path -LiteralPath $dbPath)) { throw 'The server database was not found.' }
    $db = Read-DbBytes $dbPath
    $map = [ordered]@{}
    $roleT = Get-SqliteTable $db 'role'; $bannedRole = $null
    if ($roleT) { $ni = [array]::IndexOf($roleT.columns, 'name'); $rr = @($roleT.rows | Where-Object { $_.vals[$ni] -eq 'banned' }); if ($rr.Count -gt 0) { $bannedRole = [long]$rr[0].rowid } }
    # newest "Banned" note per user name (reason, who, when)
    $notes = @{}
    $logT = Get-SqliteTable $db 'userlog'
    if ($logT) {
        $c = $logT.columns; $iu = [array]::IndexOf($c, 'username'); $it = [array]::IndexOf($c, 'type'); $ix = [array]::IndexOf($c, 'text'); $ib = [array]::IndexOf($c, 'issuedBy'); $iw = [array]::IndexOf($c, 'lastUpdate')
        foreach ($r in ($logT.rows | Sort-Object { $_.rowid })) { if ($r.vals[$it] -eq 'Banned') { $notes[[string]$r.vals[$iu]] = @{ reason = (Get-Clip $r.vals[$ix]); by = (Get-Clip $r.vals[$ib] 60); when = (Get-Clip $r.vals[$iw] 40) } } }
    }
    $wl = Get-SqliteTable $db 'whitelist'
    if ($wl -and $null -ne $bannedRole) {
        $c = $wl.columns; $iu = [array]::IndexOf($c, 'username'); $ir = [array]::IndexOf($c, 'role'); $is = [array]::IndexOf($c, 'steamid'); $il = [array]::IndexOf($c, 'lastConnection')
        foreach ($r in $wl.rows) {
            if ($null -eq $r.vals[$ir] -or [long]$r.vals[$ir] -ne $bannedRole) { continue }
            $nm = Get-Clip $r.vals[$iu] 80; $sid = Get-Clip $r.vals[$is] 30
            $key = $(if ($sid) { 'steam:' + $sid } else { 'user:' + $nm })
            $n = $notes[$nm]
            if ($map.Contains($key)) {
                # several banned accounts can belong to one Steam ID: keep them all, they are all lifted together
                $m = $map[$key]; if ($m.names -cnotcontains $nm) { $m.names += $nm; $m.name = ($m.names -join ' / ') }
                if (-not $m.reason -and $n) { $m.reason = $n.reason; $m.by = $n.by; $m.when = $n.when }
                $lc = Get-Clip $r.vals[$il] 40; if ($lc -gt $m.last) { $m.last = $lc }
            } else {
                $map[$key] = @{ id = $key; name = $nm; names = @($nm); steamid = $sid; kinds = @('account'); ips = @(); reason = $(if ($n) { $n.reason } else { '' }); by = $(if ($n) { $n.by } else { '' }); when = $(if ($n) { $n.when } else { '' }); last = (Get-Clip $r.vals[$il] 40) }
            }
        }
    }
    $bi = Get-SqliteTable $db 'bannedid'
    if ($bi) {
        $c = $bi.columns; $is = [array]::IndexOf($c, 'steamid'); $ix = [array]::IndexOf($c, 'reason')
        foreach ($r in $bi.rows) {
            $sid = Get-Clip $r.vals[$is] 30; if (-not $sid) { continue }; $key = 'steam:' + $sid
            if ($map.Contains($key)) { $map[$key].kinds += 'steamid'; if (-not $map[$key].reason) { $map[$key].reason = (Get-Clip $r.vals[$ix]) } }
            else { $map[$key] = @{ id = $key; name = ''; names = @(); steamid = $sid; kinds = @('steamid'); ips = @(); reason = (Get-Clip $r.vals[$ix]); by = ''; when = ''; last = '' } }
        }
    }
    $bp = Get-SqliteTable $db 'bannedip'
    if ($bp) {
        $c = $bp.columns; $ii = [array]::IndexOf($c, 'ip'); $iu = [array]::IndexOf($c, 'username'); $ix = [array]::IndexOf($c, 'reason')
        foreach ($r in $bp.rows) {
            $ip = Get-Clip $r.vals[$ii] 60; if (-not $ip) { continue }; $nm = Get-Clip $r.vals[$iu] 80
            $hit = $null; foreach ($e in $map.Values) { if ($nm -and ($e.names -ccontains $nm)) { $hit = $e; break } }
            if ($hit) { $hit.ips += $ip; if ($hit.kinds -notcontains 'ip') { $hit.kinds += 'ip' } }
            else { $key = 'ip:' + $ip; $map[$key] = @{ id = $key; name = $nm; names = $(if ($nm) { @($nm) } else { @() }); steamid = ''; kinds = @('ip'); ips = @($ip); reason = (Get-Clip $r.vals[$ix]); by = ''; when = ''; last = '' } }
        }
    }
    return @($map.Values)
}
function Get-BanEntriesRetry([string]$dbPath) {
    # the server may be writing the file at this very moment: one retry before giving up
    try { return @(Get-BanEntries $dbPath) } catch { Start-Sleep -Milliseconds 400; return @(Get-BanEntries $dbPath) }
}
function Invoke-Unban([string]$id) {
    if ($script:Sched.phase -ne 'idle') { return @{ ok = $false; message = 'A scheduled restart is in progress. Try again when it has finished.' } }
    if (-not (Get-ServerProc) -and -not $DryRun) { return @{ ok = $false; message = 'The server must be running to unban a player (the dashboard asks the server over RCON). Start the server first.' } }
    if (-not $DryRun -and -not (Get-IniValue 'RCONPassword')) { return @{ ok = $false; message = 'RCON is not enabled yet.' } }
    $dbp = $DbFile
    $e = @(Get-BanEntriesRetry $dbp | Where-Object { $_.id -ceq $id }) | Select-Object -First 1
    if (-not $e) { return @{ ok = $false; message = 'That ban is no longer in the list. Refresh the page.' } }
    $cmds = @()
    $needUser = ($e.kinds -contains 'account') -or ($e.kinds -contains 'ip')
    if ($needUser) {
        if (@($e.names).Count -eq 0) { return @{ ok = $false; message = 'This ban has no user name, so it cannot be lifted from here. Use the server console.' } }
        foreach ($nm in @($e.names)) {
            if ($nm -match '["\x00-\x1f]') { return @{ ok = $false; message = 'A name has characters that cannot be sent safely. Use the server console.' } }
            $cmds += "unbanuser `"$nm`""
        }
    }
    if ($e.kinds -contains 'steamid') {
        if ($e.steamid -notmatch '^\d{17}$') { return @{ ok = $false; message = 'Unexpected Steam ID format. Use the server console.' } }
        $cmds += "unbanid $($e.steamid)"
    }
    foreach ($cmd in $cmds) { [void](Send-Rcon $cmd) }
    $label = $(if ($e.name) { $e.name } else { $e.steamid })
    if ($DryRun) { return @{ ok = $true; message = "Test mode: would unban $label." } }
    Start-Sleep -Milliseconds 1500
    $left = @(Get-BanEntriesRetry $dbp | Where-Object { $_.id -ceq $id })
    if ($left.Count -eq 0) { return @{ ok = $true; message = "Unbanned $label." } }
    return @{ ok = $false; message = "The unban command was sent for $label, but the ban is still listed. Refresh in a few seconds; if it stays, lift it from the server console." }
}

# ---------- sandbox and mod settings (Server\<serverName>_SandboxVars.lua) ----------
# Format: SandboxVars = { Key = value, Section = { Key = value, }, } with "--" comments describing choices / Min / Max / Default.
# Only the value part of changed lines is rewritten; everything else stays byte for byte.
$SandboxFile = "$Zom\Server\${ServerName}_SandboxVars.lua"
function Get-SandboxItems([string[]]$lines) {
    $items = New-Object System.Collections.ArrayList; $section = ''; $sectionIndent = ''; $comm = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $l = $lines[$i]
        if ($l -match '^\s*--\s?(.*)$') { [void]$comm.Add($matches[1]); continue }
        if (-not $section -and $l -match '^(\s+)([A-Za-z0-9_]+)\s*=\s*\{\s*$') { $sectionIndent = $matches[1]; $section = $matches[2]; $comm.Clear(); continue }
        if ($section -and $l -match ('^' + [regex]::Escape($sectionIndent) + '\},?\s*$')) { $section = ''; $sectionIndent = ''; $comm.Clear(); continue }
        if ($l -notmatch '^(\s+)([A-Za-z0-9_]+)\s*=\s*(.*?)(,?)\s*$') { $comm.Clear(); continue }
        $indent = $matches[1]; $name = $matches[2]; $raw = $matches[3]; $comma = $matches[4]
        $type = $null; $val = $raw
        if ($raw -match '^(true|false)$') { $type = 'bool' }
        elseif ($raw -match '^-?\d+$') { $type = 'int' }
        elseif ($raw -match '^-?\d+\.\d+$') { $type = 'float' }
        elseif ($raw -match '^"([^"\\]*)"$') { $type = 'string'; $val = $matches[1] }
        if (-not $type -or ($name -eq 'VERSION' -and -not $section)) { $comm.Clear(); continue }
        $choices = @(); $text = New-Object System.Collections.ArrayList
        foreach ($c in $comm) { if ($c -match '^\s*(-?\d+)\s*=\s*(.+?)\s*$') { $choices += @{ v = $matches[1]; label = $matches[2] } } else { [void]$text.Add($c) } }
        $desc = ($text -join ' ') -replace '<[^>]+>', ' '
        $min = $null; $max = $null; $def = $null
        if ($desc -match 'Min:\s*(-?\d+(?:\.\d+)?)') { $min = $matches[1] }
        if ($desc -match 'Max:\s*(-?\d+(?:\.\d+)?)') { $max = $matches[1] }
        if ($desc -match 'Default:\s*(-?\d+(?:\.\d+)?|true|false)(?=[\s.,;]|$)') { $def = $matches[1] }
        if ($desc -match 'Default\s*=\s*(.+?)\s*$') {
            $lab = $matches[1].TrimEnd('.')
            $hit = $choices | Where-Object { $_.label -eq $lab } | Select-Object -First 1
            if ($hit) { $def = $hit.v } elseif ($lab -match '^(true|false|-?\d+(\.\d+)?)$') { $def = $lab }
        }
        $desc = ($desc -replace 'Min:\s*\S+\s+Max:\s*\S+\s+Default:\s*\S+', '' -replace 'Default\s*=\s*.+$', '' -replace '\s+', ' ').Trim()
        # a numbered list only becomes a dropdown if the current value is one of the numbers
        if ($choices.Count -gt 0 -and -not ($choices | Where-Object { $_.v -eq $val })) { $choices = @() }
        $key = $(if ($section) { "$section.$name" } else { $name })
        [void]$items.Add(@{ key = $key; section = $section; name = $name; type = $type; value = $val; desc = $desc; choices = @($choices); min = $min; max = $max; def = $def; line = $i; indent = $indent; comma = $comma })
        $comm.Clear()
    }
    return , $items.ToArray()
}
function Read-Sandbox {
    if (-not (Test-Path -LiteralPath $SandboxFile)) { throw 'The sandbox settings file was not found.' }
    $t = [IO.File]::ReadAllText($SandboxFile)
    $nl = $(if ($t.Contains("`r`n")) { "`r`n" } else { "`n" })
    $lines = [string[]]($t -split "`r?`n")
    return @{ lines = $lines; nl = $nl; items = (Get-SandboxItems $lines) }
}
function ConvertTo-SandboxValue($item, [string]$v) {
    # returns the text to write into the file, or throws a readable message
    $k = $item.key
    switch ($item.type) {
        'bool' { if ($v -cnotmatch '^(true|false)$') { throw "$k must be true or false." }; return $v }
        'string' { if ($v -match '["\\\x00-\x1f]' -or $v.Length -gt 500) { throw "$k cannot contain quotes, backslashes or line breaks." }; return '"' + $v + '"' }
        default {
            $pat = $(if ($item.type -eq 'int') { '^-?\d{1,18}$' } else { '^-?\d{1,18}(\.\d{1,10})?$' })
            if ($v -notmatch $pat) { throw "$k must be a $(if ($item.type -eq 'int') { 'whole number' } else { 'number' })." }
            if (@($item.choices).Count -gt 0 -and -not ($item.choices | Where-Object { $_.v -eq $v })) { throw "$k is not one of the allowed choices." }
            if ($null -ne $item.min -and [double]$v -lt [double]$item.min) { throw "$k must be at least $($item.min)." }
            if ($null -ne $item.max -and [double]$v -gt [double]$item.max) { throw "$k must be at most $($item.max)." }
            if ($item.type -eq 'float' -and $v -notmatch '\.') { return "$v.0" }
            return $v
        }
    }
}
function Set-SandboxValues([hashtable]$changes) {
    $s = Read-Sandbox; $byKey = @{}; foreach ($it in $s.items) { $byKey[$it.key] = $it }
    $lines = [string[]]$s.lines.Clone(); $done = @{}
    foreach ($k in $changes.Keys) {
        $it = $byKey[$k]; if (-not $it) { throw "Unknown setting: $k" }
        $new = ConvertTo-SandboxValue $it ([string]$changes[$k])
        $line = $it.indent + $it.name + ' = ' + $new + $it.comma
        if ($lines[$it.line] -cne $line) { $lines[$it.line] = $line; $done[$k] = $new.Trim('"') }
    }
    if ($done.Count -eq 0) { return 0 }
    $bak = $SandboxFile + '.bak-dashboard-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
    Copy-Item -LiteralPath $SandboxFile $bak
    [IO.File]::WriteAllText($SandboxFile, ($lines -join $s.nl), $Utf8NoBom)
    # verify what is on disk; put the old file back if anything is off
    $ok = $false
    try {
        $after = Read-Sandbox
        if ($after.items.Count -eq $s.items.Count) {
            $ok = $true; foreach ($it in $after.items) { if ($done.ContainsKey($it.key) -and $it.value -cne $done[$it.key]) { $ok = $false } }
        }
    } catch { }
    if (-not $ok) { Copy-Item -LiteralPath $bak $SandboxFile -Force; throw 'The saved file did not check out, so the previous version was restored.' }
    return $done.Count
}

# ---------- HTTP ----------
function Read-Request($cl) {
    $s = $cl.GetStream(); $buf = New-Object byte[] 65536; $ms = New-Object IO.MemoryStream; $hdrEnd = -1; $txt = ''
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($hdrEnd -lt 0) {
        if ($sw.Elapsed.TotalSeconds -gt 8) { return $null }
        $n = $s.Read($buf, 0, $buf.Length); if ($n -le 0) { break }
        $ms.Write($buf, 0, $n)
        $txt = [Text.Encoding]::ASCII.GetString($ms.ToArray()); $hdrEnd = $txt.IndexOf("`r`n`r`n")
        if ($ms.Length -gt 32768 -and $hdrEnd -lt 0) { return $null }
    }
    if ($hdrEnd -lt 0) { return $null }
    $head = $txt.Substring(0, $hdrEnd) -split "`r`n"
    $rl = $head[0] -split ' '
    $hdr = @{}; $len = 0
    foreach ($h in $head | Select-Object -Skip 1) { $i = $h.IndexOf(':'); if ($i -gt 0) { $hdr[$h.Substring(0, $i).Trim().ToLower()] = $h.Substring($i + 1).Trim() } }
    if ($hdr.ContainsKey('content-length')) { if (-not [int]::TryParse($hdr['content-length'], [ref]$len) -or $len -lt 0) { return $null } }
    if ($len -gt 1000000) { return $null }
    $bodyStart = $hdrEnd + 4; $all = $ms.ToArray()
    while (($all.Length - $bodyStart) -lt $len) { if ($sw.Elapsed.TotalSeconds -gt 15) { return $null }; $n = $s.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $ms.Write($buf, 0, $n); $all = $ms.ToArray() }
    $body = ''
    if ($len -gt 0) { $body = [Text.Encoding]::UTF8.GetString($all, $bodyStart, [Math]::Min($len, $all.Length - $bodyStart)) }
    return @{ method = $rl[0]; target = $rl[1]; body = $body; headers = $hdr }
}
function Send-Resp($stream, [int]$code, [string]$ctype, [byte[]]$body, [string]$extra = '') {
    $names = @{ 200 = 'OK'; 400 = 'Bad Request'; 401 = 'Unauthorized'; 403 = 'Forbidden'; 404 = 'Not Found' }
    $h = "HTTP/1.1 $code $($names[$code])`r`nContent-Type: $ctype`r`nContent-Length: $($body.Length)`r`nCache-Control: no-store`r`nX-Content-Type-Options: nosniff`r`nX-Frame-Options: DENY`r`nReferrer-Policy: no-referrer`r`nCross-Origin-Resource-Policy: same-origin`r`nCross-Origin-Opener-Policy: same-origin`r`nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`r`n$(if ($extra) { $extra + "`r`n" })Connection: close`r`n`r`n"
    $hb = [Text.Encoding]::ASCII.GetBytes($h)
    $stream.Write($hb, 0, $hb.Length); if ($body.Length -gt 0) { $stream.Write($body, 0, $body.Length) }
}
function Send-Json($stream, [int]$code, $obj, [string]$extra = '') {
    Send-Resp $stream $code 'application/json; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $obj -Depth 8 -Compress))) $extra
}
function Get-Session($req) {
    $ck = $req.headers['cookie']; if (-not $ck) { return $null }
    if ($ck -match '(?:^|;\s*)pzsid=([A-Za-z0-9]+)') {
        $sid = $matches[1]
        if ($script:Sessions.ContainsKey($sid)) {
            $s = $script:Sessions[$sid]
            if ($s.exp -gt (Get-Date) -and $s.abs -gt (Get-Date)) { $s.exp = (Get-Date).AddHours(12); return $s } else { $script:Sessions.Remove($sid) }
        }
    }
    return $null
}
function Test-Locked([string]$ip) {
    $all = 0; foreach ($k in @($script:Fails.Keys)) { $all += @($script:Fails[$k] | Where-Object { $_ -gt (Get-Date).AddMinutes(-5) }).Count }
    if ($all -ge 40) { return $true }
    if (-not $script:Fails.ContainsKey($ip)) { return $false }
    $recent = @($script:Fails[$ip] | Where-Object { $_ -gt (Get-Date).AddMinutes(-5) })
    $script:Fails[$ip] = $recent
    return ($recent.Count -ge 5)
}
function Add-Fail([string]$ip) { if (-not $script:Fails.ContainsKey($ip)) { $script:Fails[$ip] = @() }; $script:Fails[$ip] += (Get-Date) }

function Handle-Client($cl) {
    $cl.ReceiveTimeout = 4000; $cl.SendTimeout = 8000
    $s = $cl.GetStream()
    $remote = ($cl.Client.RemoteEndPoint.Address).ToString()
    if (-not (Test-AllowedIP $remote)) { Send-Resp $s 403 'text/plain' ([Text.Encoding]::ASCII.GetBytes('Forbidden')); return }
    $req = Read-Request $cl
    if (-not $req) { Send-Resp $s 400 'text/plain' ([Text.Encoding]::ASCII.GetBytes('Bad request')); return }
    if (-not (Test-Host $req)) { Send-Resp $s 403 'text/plain' ([Text.Encoding]::ASCII.GetBytes('Forbidden')); return }
    $sess = $null
    $path = $req.target; $qs = ''
    if ($path.Contains('?')) { $qs = $path.Substring($path.IndexOf('?') + 1); $path = $path.Substring(0, $path.IndexOf('?')) }
    $q = [Web.HttpUtility]::ParseQueryString($qs)
    $isPost = ($req.method -eq 'POST')
    if ($isPost -and $req.headers['x-pz'] -ne '1') { Send-Json $s 403 @{ ok = $false; message = 'Blocked request' }; return }
    try {
        if ($req.method -eq 'GET' -and $path -eq '/') {
            $html = [IO.File]::ReadAllText((Join-Path $Root 'page.html'), [Text.Encoding]::UTF8)
            $html = $html.Replace('__SERVER_TITLE__', [Web.HttpUtility]::HtmlEncode($Title)).Replace('__HOST_NAME__', [Web.HttpUtility]::HtmlEncode($HostName)).Replace('__SERVER_NAME__', [Web.HttpUtility]::HtmlEncode($ServerName)).Replace('__GAME_PORT__', [string](Get-GamePorts)[0]).Replace('__KEEP_BACKUPS__', [string]$KeepBackups)
            Send-Resp $s 200 'text/html; charset=utf-8' ([Text.Encoding]::UTF8.GetBytes($html)); return
        }
        $users = Get-Users
        $sess = Get-Session $req

        if ($req.method -eq 'GET' -and $path -eq '/api/session') {
            Send-Json $s 200 @{ setupNeeded = (@($users).Count -eq 0); canSetup = (Test-Loopback $remote); loggedIn = [bool]$sess; user = $(if ($sess) { $sess.user } else { $null }); role = $(if ($sess) { $sess.role } else { $null }) }; return
        }
        if ($isPost -and $path -eq '/api/setup') {
            if (@($users).Count -gt 0) { Send-Json $s 200 @{ ok = $false; message = 'Setup is already done.' }; return }
            if (-not (Test-Loopback $remote)) { Send-Json $s 200 @{ ok = $false; message = "First-time setup can only be done on the server PC ($HostName) itself." }; return }
            $o = $req.body | ConvertFrom-Json
            if (-not (Test-Username $o.username)) { Send-Json $s 200 @{ ok = $false; message = 'Username must be 3-32 letters, numbers, dot, dash or underscore.' }; return }
            $pwErr = Test-PwRules ([string]$o.password); if ($pwErr) { Send-Json $s 200 @{ ok = $false; message = $pwErr }; return }
            $rec = New-PwRecord ([string]$o.password)
            Write-Audit "SETUP admin account '$($o.username)' created from $remote"
            Save-Users @(@{ username = $o.username; role = 'admin'; salt = $rec.salt; hash = $rec.hash; iter = $rec.iter; created = (Get-Date).ToString('s') })
            Send-Json $s 200 @{ ok = $true; message = 'Admin account created. Now log in.' }; return
        }
        if ($isPost -and $path -eq '/api/login') {
            if (Test-Locked $remote) { Send-Json $s 200 @{ ok = $false; message = 'Too many failed attempts. Wait 5 minutes and try again.' }; return }
            $o = $req.body | ConvertFrom-Json
            $u = @($users) | Where-Object { $_.username -ieq $o.username } | Select-Object -First 1
            $good = $false
            if ($u) { $good = Test-Pw ([string]$o.password) $u } else { [void](New-PwRecord 'x') }
            if (-not $good) { Add-Fail $remote; Write-Audit "LOGIN FAILED user='$([string]$o.username)' from $remote"; Start-Sleep -Milliseconds 700; Send-Json $s 200 @{ ok = $false; message = 'Wrong username or password.' }; return }
            $sid = New-Sid
            Write-Audit "LOGIN ok user='$($u.username)' role=$($u.role) from $remote"
            $script:Sessions[$sid] = @{ sid = $sid; user = $u.username; role = $u.role; exp = (Get-Date).AddHours(12); abs = (Get-Date).AddHours(24) }
            Send-Json $s 200 @{ ok = $true; role = $u.role } "Set-Cookie: pzsid=$sid; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200"; return
        }
        if ($isPost -and $path -eq '/api/logout') {
            if ($req.headers['cookie'] -match 'pzsid=([A-Za-z0-9]+)') { $script:Sessions.Remove($matches[1]) }
            Send-Json $s 200 @{ ok = $true } 'Set-Cookie: pzsid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0'; return
        }

        if (-not $sess) { Send-Json $s 401 @{ ok = $false; message = 'Please log in.' }; return }
        $admin = ($sess.role -eq 'admin')

        if ($req.method -eq 'GET' -and $path -eq '/api/status') { Send-Json $s 200 (Get-Status $admin); return }
        if (-not $admin) { Send-Json $s 403 @{ ok = $false; message = 'This needs an admin account.' }; return }

        if ($req.method -eq 'GET' -and $path -eq '/api/logs') {
            $n = 300; [void][int]::TryParse($q['lines'], [ref]$n)
            Send-Json $s 200 (Get-LogText $q['file'] $n $q['q']); return
        }
        if ($req.method -eq 'GET' -and $path -eq '/api/ini') { Send-Json $s 200 @{ running = [bool](Get-ServerProc); items = (Get-IniItems) }; return }
        if ($isPost -and $path -eq '/api/ini') {
            if ($DryRun) { Send-Json $s 200 @{ ok = $false; message = 'Test mode: settings are not saved.' }; return }
            if (Get-ServerProc) { Send-Json $s 200 @{ ok = $false; message = 'Stop the server first. A running server overwrites the settings file when it shuts down.' }; return }
            $o = $req.body | ConvertFrom-Json
            $ch = @{}; foreach ($pp in $o.changes.PSObject.Properties) { $ch[$pp.Name] = [string]$pp.Value }
            $n = Set-IniValues $ch $false
            Write-Audit "INI saved $n setting(s) [$($ch.Keys -join ',')] by $($sess.user) from $remote"
            Send-Json $s 200 @{ ok = $true; message = "Saved $n setting(s). A backup of the old file was kept next to it." }; return
        }
        if ($isPost -and $path -eq '/api/action') { Write-Audit "ACTION $($q['name']) by $($sess.user) from $remote"; Send-Json $s 200 (Invoke-Action $q['name']); return }

        if ($req.method -eq 'GET' -and $path -eq '/api/sandbox') {
            try {
                $items = @((Read-Sandbox).items | ForEach-Object { @{ key = $_.key; section = $_.section; name = $_.name; type = $_.type; value = $_.value; desc = $_.desc; choices = @($_.choices); min = $_.min; max = $_.max; def = $_.def } })
                Send-Json $s 200 @{ ok = $true; running = [bool](Get-ServerProc); items = $items }
            } catch { Send-Json $s 200 @{ ok = $false; message = "Could not read the sandbox settings: $($_.Exception.Message)" } }
            return
        }
        if ($isPost -and $path -eq '/api/sandbox') {
            if ($DryRun -and $SandboxFile.StartsWith($Zom)) { Send-Json $s 200 @{ ok = $false; message = 'Test mode: the real file is not saved.' }; return }
            if (Get-ServerProc) { Send-Json $s 200 @{ ok = $false; message = 'Stop the server first. Sandbox settings are only changed while the server is stopped.' }; return }
            if ($script:Sched.phase -ne 'idle') { Send-Json $s 200 @{ ok = $false; message = 'A scheduled restart is in progress. Try again when it has finished.' }; return }
            $o = $req.body | ConvertFrom-Json
            $ch = @{}; foreach ($pp in $o.changes.PSObject.Properties) { $ch[$pp.Name] = [string]$pp.Value }
            $n = Set-SandboxValues $ch
            Write-Audit "SANDBOX saved $n setting(s) [$($ch.Keys -join ',')] by $($sess.user) from $remote"
            Send-Json $s 200 @{ ok = $true; message = "Saved $n setting(s). A backup of the old file was kept next to it. It takes effect when the server starts." }; return
        }
        if ($req.method -eq 'GET' -and $path -eq '/api/audit') {
            $n = 300; [void][int]::TryParse($q['lines'], [ref]$n)
            Send-Json $s 200 (Get-AuditLines $n $q['q']); return
        }
        if ($req.method -eq 'GET' -and $path -eq '/api/bans') {
            try { $ent = @(Get-BanEntriesRetry $DbFile); Send-Json $s 200 @{ ok = $true; running = [bool](Get-ServerProc); rconSet = [bool](Get-IniValue 'RCONPassword'); entries = $ent } }
            catch { Send-Json $s 200 @{ ok = $false; message = "Could not read the ban list: $($_.Exception.Message)" } }
            return
        }
        if ($isPost -and $path -eq '/api/unban') {
            $o = $req.body | ConvertFrom-Json
            $r = Invoke-Unban ([string]$o.id)
            Write-Audit "BAN unban requested for '$([string]$o.id)' by $($sess.user) from $remote -> $(if ($r.ok) { 'done' } else { 'not done' }): $($r.message)"
            Send-Json $s 200 $r; return
        }
        if ($req.method -eq 'GET' -and $path -eq '/api/modnames') { Send-Json $s 200 (Get-ModNames); return }
        if ($req.method -eq 'GET' -and $path -eq '/api/schedule') { Send-Json $s 200 (Get-Schedule); return }
        if ($isPost -and $path -eq '/api/schedule') {
            $o = $req.body | ConvertFrom-Json
            if ([string]$o.time -notmatch '^([01]\d|2[0-3]):[0-5]\d$') { Send-Json $s 200 @{ ok = $false; message = 'Time must look like 03:00 (24 hour).' }; return }
            $warn = @(@($o.warnMinutes) | ForEach-Object { [int]$_ } | Where-Object { $_ -ge 1 -and $_ -le 60 } | Sort-Object -Descending -Unique)
            $c = @{ enabled = [bool]$o.enabled; time = [string]$o.time; backup = [bool]$o.backup; updatemods = [bool]$o.updatemods; warnMinutes = $warn }
            Save-Schedule $c
            # If the new time is already inside today's restart window, treat today as done so saving never triggers an instant restart.
            $nt = Get-NextTarget $c; if ($c.enabled -and (Get-Date) -ge $nt) { Set-LastRun $nt.ToString('yyyy-MM-dd HH:mm') }
            Write-Audit "SCHEDULE saved enabled=$($c.enabled) time=$($c.time) backup=$($c.backup) updatemods=$($c.updatemods) warn=[$($warn -join ',')] by $($sess.user) from $remote"
            $msg = $(if ($c.enabled) { 'Schedule saved. Next restart: ' + (Get-NextRun $c).ToString('yyyy-MM-dd HH:mm') + '.' } else { 'Schedule saved and turned off. Nothing will restart on its own.' })
            Send-Json $s 200 @{ ok = $true; message = $msg }; return
        }
        if ($isPost -and $path -eq '/api/notify/test') {
            Write-Audit "NOTIFY test requested by $($sess.user) from $remote"
            $r = Send-Notify 'test' "Test message from the $Title dashboard, sent by $($sess.user)." $false $true
            Send-Json $s 200 @{ ok = ($r -like 'Sent*' -or $r -like 'Test mode*'); message = $r }; return
        }
        if ($isPost -and $path -eq '/api/autostart') {
            $o = $req.body | ConvertFrom-Json; $c = Get-AutoStart; $c.enabled = [bool]$o.enabled
            Save-AutoStart $c
            if (-not $c.enabled) { $script:Auto.pending = $false; if ($script:Alert) { $script:Alert.autoStartAt = $null } }
            Write-Audit "AUTOSTART setting changed: enabled=$($c.enabled) by $($sess.user) from $remote"
            Send-Json $s 200 @{ ok = $true; message = $(if ($c.enabled) { "Auto-start is ON. After an unexpected stop the server starts again after $($c.delaySeconds) seconds (max $($c.maxPerHour) tries per hour)." } else { 'Auto-start is OFF. The server stays stopped after a crash until you start it.' }) }; return
        }
        if ($isPost -and $path -eq '/api/autostart/cancel') {
            $script:Auto.pending = $false; if ($script:Alert) { $script:Alert.autoStartAt = $null; $script:Alert.note = 'Auto-start was cancelled by ' + $sess.user + '.' }
            Write-Audit "AUTOSTART cancelled by $($sess.user) from $remote"
            Send-Json $s 200 @{ ok = $true; message = 'Auto-start cancelled for this stop.' }; return
        }
        if ($isPost -and $path -eq '/api/alert/dismiss') { $script:Alert = $null; Write-Audit "ALERT dismissed by $($sess.user)"; Send-Json $s 200 @{ ok = $true }; return }

        if ($req.method -eq 'GET' -and $path -eq '/api/users') {
            Send-Json $s 200 @{ me = $sess.user; users = @(@($users) | ForEach-Object { @{ username = $_.username; role = $_.role; created = $_.created } }) }; return
        }
        if ($isPost -and $path -eq '/api/users') {
            $o = $req.body | ConvertFrom-Json; $list = @($users)
            switch ($o.action) {
                'add' {
                    if (-not (Test-Username $o.username)) { Send-Json $s 200 @{ ok = $false; message = 'Username must be 3-32 letters, numbers, dot, dash or underscore.' }; return }
                    if ($o.role -ne 'admin' -and $o.role -ne 'viewer') { Send-Json $s 200 @{ ok = $false; message = 'Role must be admin or viewer.' }; return }
                    $pwErr = Test-PwRules ([string]$o.password); if ($pwErr) { Send-Json $s 200 @{ ok = $false; message = $pwErr }; return }
                    if ($list | Where-Object { $_.username -ieq $o.username }) { Send-Json $s 200 @{ ok = $false; message = 'That username already exists.' }; return }
                    Write-Audit "USER added '$($o.username)' role=$($o.role) by $($sess.user)"
                    $rec = New-PwRecord ([string]$o.password)
                    $list += [pscustomobject]@{ username = $o.username; role = $o.role; salt = $rec.salt; hash = $rec.hash; iter = $rec.iter; created = (Get-Date).ToString('s') }
                    Save-Users $list; Send-Json $s 200 @{ ok = $true; message = "Account $($o.username) created." }; return
                }
                'delete' {
                    if ($o.username -ieq $sess.user) { Send-Json $s 200 @{ ok = $false; message = 'You cannot delete the account you are using.' }; return }
                    $list = @($list | Where-Object { $_.username -ine $o.username })
                    if (@($list | Where-Object { $_.role -eq 'admin' }).Count -eq 0) { Send-Json $s 200 @{ ok = $false; message = 'There must be at least one admin.' }; return }
                    Write-Audit "USER deleted '$($o.username)' by $($sess.user)"
                    Save-Users $list
                    foreach ($k in @($script:Sessions.Keys)) { if ($script:Sessions[$k].user -ieq $o.username) { $script:Sessions.Remove($k) } }
                    Send-Json $s 200 @{ ok = $true; message = 'Account deleted.' }; return
                }
                'password' {
                    $pwErr = Test-PwRules ([string]$o.password); if ($pwErr) { Send-Json $s 200 @{ ok = $false; message = $pwErr }; return }
                    $u = $list | Where-Object { $_.username -ieq $o.username } | Select-Object -First 1
                    if (-not $u) { Send-Json $s 200 @{ ok = $false; message = 'No such account.' }; return }
                    if ($u.role -eq 'admin' -and $u.username -ine $sess.user) {
                        Write-Audit "USER password change BLOCKED for admin '$($u.username)' by $($sess.user) from $remote"
                        Send-Json $s 200 @{ ok = $false; message = 'An admin can only change their own password.' }; return
                    }
                    $rec = New-PwRecord ([string]$o.password); $u.salt = $rec.salt; $u.hash = $rec.hash; $u.iter = $rec.iter
                    Write-Audit "USER password changed for '$($o.username)' by $($sess.user)"
                    Save-Users $list
                    foreach ($k in @($script:Sessions.Keys)) { if ($script:Sessions[$k].user -ieq $o.username -and $k -ne $sess.sid) { $script:Sessions.Remove($k) } }
                    Send-Json $s 200 @{ ok = $true; message = 'Password changed.' }; return
                }
                default { Send-Json $s 200 @{ ok = $false; message = 'Unknown action.' }; return }
            }
        }
        Send-Resp $s 404 'text/plain' ([Text.Encoding]::ASCII.GetBytes('Not found'))
    } catch {
        $em = $(if ($sess) { $_.Exception.Message } else { 'Bad request' })
        try { Send-Json $s 200 @{ ok = $false; message = $em } } catch { }
    }
}

try {
    $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::IPv6Any, $Port)
    $listener.Server.DualMode = $true
    $listener.Start()
} catch {
    $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any, $Port)
    $listener.Start()
}
$ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { (Test-AllowedIP $_.IPAddress) -and -not (Test-Loopback $_.IPAddress) } | ForEach-Object { $_.IPAddress })
$urls = @("http://localhost:$Port/") + @($ips | ForEach-Object { "http://${_}:$Port/" })
Set-Content (Join-Path $Root 'URL.txt') $urls -Encoding ASCII
Write-Host "PZ Dashboard running on port $Port. Links are saved in $Root\URL.txt"
$lastTick = Get-Date
while ($true) {
    if ($listener.Pending()) {
        $cl = $listener.AcceptTcpClient()
        try { Handle-Client $cl } catch { } finally { try { $cl.Close() } catch { } }
    } else { Start-Sleep -Milliseconds 40 }
    if (((Get-Date) - $lastTick).TotalSeconds -ge 5) {
        $lastTick = Get-Date
        try { Invoke-Tick } catch { Write-Audit "TICK error: $($_.Exception.Message)" }
    }
}
