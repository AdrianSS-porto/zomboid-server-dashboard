# Project Zomboid Server Dashboard

A web dashboard for a **Project Zomboid Build 42 dedicated server on Windows**.
Start, stop, back up and configure your server from a browser, including from your phone.

It is one PowerShell script and one HTML page. There is nothing to install: no Node, no Python, no database.

> Unofficial community tool. Not made or endorsed by The Indie Stone.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Access from other devices](#access-from-other-devices)
- [Using the dashboard](#using-the-dashboard)
- [Discord messages](#discord-messages-optional)
- [Security](#security)
- [Updating](#updating)
- [Troubleshooting](#troubleshooting)
- [Files](#files)
- [Known limits](#known-limits)

## Features

| Area | What you get |
|---|---|
| Overview | Server status, players online, activity feed, connection addresses |
| Controls | Start, Save, Save and stop, Backup, Update mods, Enable RCON |
| Scheduled restart | Daily restart with in-game warnings, backup and optional mod update |
| Crash recovery | Alert when the server stops unexpectedly, optional automatic start |
| Settings | Editor for `<serverName>.ini`, grouped, with switches and defaults |
| Sandbox & mods | Editor for `<serverName>_SandboxVars.lua`, including mod options |
| Bans | See banned players and unban them |
| Logs | Server, player, chat, connection and other logs with filtering |
| Accounts | Admin and viewer logins |
| Audit log | Who logged in and who did what |
| Discord | Optional messages through your own bot |

## Requirements

- Windows 10 or 11 (Windows PowerShell 5.1 is built in)
- Project Zomboid **Dedicated Server** installed on the **same PC** as the dashboard
- The server started **at least once**, so its settings files exist
- One Project Zomboid server per PC

## Quick start

### 1. Download

Press the green **Code** button on GitHub, choose **Download ZIP**, and extract it to a folder you can write to, for example `D:\pz-dashboard`.
Do not put it inside `Program Files`.

Or with Git:

```powershell
git clone https://github.com/mochrinaldy31/zomboid-server-dashboard.git
```

### 2. Create your config

Copy `config.example.json` to `config.json`, open it in Notepad and fill it in.

In JSON, every `\` in a path must be written as `\\`.

```json
{
    "serverName": "servertest",
    "serverInstallDir": "C:\\steamcmd\\steamapps\\common\\Project Zomboid Dedicated Server",
    "zomboidDir": "C:\\Users\\YOUR_WINDOWS_USER\\Zomboid",
    "startScript": "StartServer64.bat",
    "startArgs": "-servername servertest",
    "updateModsScript": "",
    "backupDir": "PZ_Backups",
    "keepBackups": 2,
    "port": 8088,
    "title": "My Zomboid Server",
    "hostName": ""
}
```

**How to find your values:**

- `zomboidDir` is the folder containing `Server`, `Saves`, `Logs` and `db`. By default it is `C:\Users\<you>\Zomboid`.
- `serverName` is the name of the `.ini` file inside `zomboidDir\Server`. For `servertest.ini` it is `servertest`.
- `serverInstallDir` is the folder containing `StartServer64.bat`.

### 3. Start the dashboard

Double-click **`start_dashboard.bat`**. It runs hidden in the background.

If Windows shows a SmartScreen warning for the downloaded file, read the script first, then choose **More info** and **Run anyway** if you are happy with it.

### 4. Create the admin account

On the server PC itself, open <http://localhost:8088/> and create the first account.
This first step only works from the server PC. Passwords need at least 10 characters.

### 5. Turn on RCON

Save, Save and stop, the scheduled restart and unbanning talk to the server through RCON.

1. Stop the game server.
2. In the dashboard, press **Enable RCON**. It writes a random password to your `.ini`.
3. Start the server again.

Do not port forward the RCON port.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| `serverName` | `servertest` | Name of your settings files |
| `serverInstallDir` | (required) | Dedicated server folder |
| `zomboidDir` | `%USERPROFILE%\Zomboid` | Folder with `Server`, `Saves`, `Logs`, `db` |
| `startScript` | `StartServer64.bat` | Script that starts the server. Relative to `serverInstallDir`, or a full path |
| `startArgs` | empty | Arguments for the start script |
| `updateModsScript` | empty | Your own PowerShell script that updates mods. Empty turns mod updates off |
| `backupDir` | `PZ_Backups` | Backup folder. Relative to the dashboard folder, or a full path |
| `keepBackups` | `2` | Number of backups kept. **Older backups are deleted automatically** |
| `port` | `8088` | Dashboard web port |
| `title` | `<serverName> server` | Name shown on the page and in messages |
| `hostName` | Windows PC name | Shown on the first-time setup screen |

Run `restart_dashboard.bat` after changing `config.json`.

The game ports are read from `DefaultPort` and `UDPPort` in your server `.ini`.

## Access from other devices

The dashboard answers only these addresses:

- the server PC itself
- your home network (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`)
- [Tailscale](https://tailscale.com/) (`100.64.0.0/10`)

Open it **by IP address**, for example `http://192.168.1.20:8088/`. PC names and host names are rejected on purpose.
The addresses of your PC are written to `URL.txt` each time the dashboard starts.

**From outside your home:** install Tailscale on the server PC and on your phone, then use the PC's Tailscale IP.

**If other devices cannot connect**, allow the port in Windows Firewall for your own networks only. In an Administrator PowerShell:

```powershell
New-NetFirewallRule -DisplayName "PZ Dashboard" -Direction Inbound -Protocol TCP -LocalPort 8088 -RemoteAddress LocalSubnet,100.64.0.0/10 -Action Allow
```

## Using the dashboard

### Accounts

- **Admin:** everything.
- **Viewer:** status, players and activity only.
- An admin can change their own password and viewers' passwords, not another admin's. Admins can delete other accounts, so only make people you trust admins.
- Logins expire after 12 hours of inactivity (24 hours at most). Five wrong passwords lock that address for 5 minutes.
- Restarting the dashboard logs everyone out.

### Settings and Sandbox & mods

- Saving works **only while the game server is stopped**. You can browse at any time.
- A backup of the old file is kept next to it on every save.
- Passwords and tokens in the `.ini` are hidden.
- Some sandbox options only affect a new world or areas nobody has visited yet.

### Backups

- Only while the server is stopped, so no half-written files are copied.
- Copies the world, the `db` folder and the `Server` folder.
- **Backups contain your server database and passwords. Keep them private.**
- After a successful backup, only the newest `keepBackups` are kept.

**To restore:** stop the server, move the current world folder aside, and copy the backup's `world` folder back to `Saves\Multiplayer\<serverName>`.

### Scheduled restart

Off until you switch it on. At the chosen time it warns players, saves, quits, backs up, optionally updates mods and starts the server again.

It skips the day if the server is not running, RCON is off, or the dashboard started too close to the restart time to warn players. It never force-kills the server.

### Crash recovery

Off by default. If the server stops and the dashboard did not stop it, it is started again after 2 minutes, at most 3 times an hour. You can cancel from the red banner.

**Typing `quit` in the server window looks the same as a crash.** Use **Save and stop**, or turn auto-start off first.

### Player ping (optional)

Copy `players.example.json` to `players.json` and map player names to their home network or Tailscale IP.
This shows network latency to their device, not the in-game ping.

## Discord messages (optional)

The dashboard does not connect to Discord itself. It sends each event to **your own bot**, which posts it.

1. Copy `notify.example.json` to `notify.json`.
2. Set `url`, `key` and `"enabled": true`. The `url` must be an IP address on your home network or Tailscale.
3. Press **Send test message** on the Overview tab.

Your bot receives:

```
POST <url>
Authorization: Bearer <key>
Content-Type: application/json

{"event": "server_crash", "message": "My Zomboid Server stopped unexpectedly at 20:15 (crash, or someone typed quit).", "ping": true}
```

- `event` is one of `server_start`, `server_stop`, `server_crash`, `player_join`, `player_death`, `restart_warning`, `mod_update`, `custom`.
- `ping` is `true` for things that need attention.
- Answer with a `2xx` status when posted. The dashboard explains `401` (wrong key), `404` (no channel set), `429` (rate limit) and `502` (bot cannot post).

Messages are sent for joins, deaths, server online and stopped, crashes, a server stuck loading, restart warnings, mod updates, auto-start and failed or skipped restarts. Turn any of them off under `events` in `notify.json`.

## Security

- The dashboard uses **plain HTTP**, without encryption. Use it only on your home network or over Tailscale.
- **Never port forward it to the internet.**
- Passwords are stored as salted PBKDF2 hashes in `users.json`.
- Never share or commit `config.json`, `users.json`, `notify.json`, `players.json`, the logs or the backups. The included `.gitignore` blocks everything except the shareable files.
- The Update mods button and the start button run the scripts named in `config.json`. Only point them at scripts you trust.

## Updating

1. Download the new version over the old folder, or run `git pull`.
2. Run **`restart_dashboard.bat`**.

Your config, accounts, logs and backups are not part of the download, so they stay. Restarting the dashboard does not stop the game server.

The dashboard does not start with Windows. After a reboot, run `start_dashboard.bat` again (or create your own Task Scheduler entry for it).

## Troubleshooting

| Problem | What to do |
|---|---|
| Dashboard does not start | Run `start_dashboard_visible.bat` and read the message, or open `startup-error.log` |
| `config.json is not valid JSON` | Check commas and quotes, and write paths with `\\` |
| `Server settings file not found` | Check `serverName` and `zomboidDir`. Start the server once |
| Page says `Forbidden` | Open it by IP address or `localhost`, not by PC name |
| Other devices cannot connect | See [Access from other devices](#access-from-other-devices) |
| Save and stop is greyed out | Enable RCON while the server is stopped, then start the server |
| Start does nothing | Check `startScript` and `startArgs`. Try running that script by hand |
| Mod names are missing | Names come from Steam Workshop files on this PC; unusual mod layouts may not be found |
| Discord messages fail | Check the bot is running, then the `NOTIFY` lines in the audit log |
| Forgot the admin password | Stop the dashboard, delete `users.json`, start it and set up again from `localhost` |

## Files

| File | Purpose |
|---|---|
| `dashboard.ps1` | The server and all logic |
| `page.html` | The web page |
| `start_dashboard.bat` | Start hidden |
| `start_dashboard_visible.bat` | Start in a window, to see errors. Closing the window stops the dashboard |
| `restart_dashboard.bat` | Restart only the dashboard |
| `*.example.json` | Templates for your private settings |

## Known limits

- Scheduled restarts, alerts and messages work only while the dashboard is running.
- One server per PC: the dashboard looks for the Project Zomboid server Java process.
- It handles one request at a time. It is meant for a handful of people.
- Tested on a single server (Build 42.22). Unbanning, IP bans and some mod layouts have had little testing. Keep your own backups.

## License

[MIT](LICENSE). Provided as is, without warranty.
