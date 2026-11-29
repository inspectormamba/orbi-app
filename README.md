# Orbi Control

A local replacement for the Netgear Orbi app. It runs on a Windows PC or a Mac, talks to the Orbi directly over its local admin API (no Netgear cloud), and serves a web app you can use from that machine or install on your phone's home screen. Tested against an RBR750 + two RBS750 satellites on firmware V7.2.8.8.

> **Windows and macOS.** The same code runs on both; the OS-specific parts (secret storage, the tamper-evidence log, auto-start, notifications) live behind `orbi/osdep/`. This README is written for Windows; see **[Running on macOS](#running-on-macos)** for the differences and the Mac install steps.

## What it does

- **Status:** internet up/down with latency, uptime over 24 h / 7 d / 30 d, router and satellite health (backhaul type, signal, device counts), public IP, content-filter DNS detection.
- **Outage log:** checks the internet every 30 s and records each outage with its start, its duration, and the likely cause (WAN/modem link down vs. ISP vs. router not responding). When it ends, it also says whether the router restarted during it or your public IP changed (the modem or provider reset the connection). If only this PC loses the internet while the router is still online, that's reported separately and doesn't count against uptime: "Your VPN dropped; the internet is fine" when this PC's traffic goes through a VPN, otherwise a problem on this PC (adapter, firewall, proxy). You get Windows notifications for outages, satellites going offline, and new devices. A satellite that normally uses a wired (Ethernet) backhaul and falls back to wireless raises an alert (once two device scans in a row agree, so within 2–4 minutes at the default 2-minute scan interval), and Status marks it "Wireless" until the cable link is back.
- **Devices:** every connected device, grouped by router/satellite, with IP, band, signal and link rate. You can rename devices, block or unblock them, and search or filter the list. Tapping a satellite on Home shows its IP, firmware, MAC and backhaul.
- **Family (parental controls):** put each person's devices in a profile, then:
  - pause their internet (15 min to "until I resume");
  - set schedules (Bedtime, School hours, etc.; overnight schedules work);
  - give extra time;
  - move bedtime later for one night ("Later bedtime tonight": evening schedules start 30 min–2 h later, morning times unchanged, back to normal the next day);
  - see a **report** of what each profile's devices tried that got blocked (sites and apps, attempts to get around the content filter, VPN attempts, joining the IoT or Guest Wi-Fi), built from the router log. Each blocked attempt is credited to the device that had that address at the time; a device that set another's address by hand is credited with what it did there, not the device the router gave the address to. A summary goes into History every Sunday evening, along with a check of the devices that had no bedtime or limits that week. Any that joined that week or tried to get around the filter are named, so a kid's device hiding in an adults' profile gets noticed.

  You get an alert when a device in a profile with schedules (or paused) joins the IoT or Guest Wi-Fi.

  Devices that aren't in a profile, including any brand-new device, follow an optional **default profile** ("Everyone else"). That counters kids changing their device's MAC address, because a new address just lands in the default rules. A new address whose device name matches a device already in a profile is held until you approve it, with that profile already selected. It isn't joined automatically, because a device name is easy to fake. You can also **hold brand-new devices** blocked until you approve them.
  Blocking is enforced by the Orbi's Access Control, so it covers every app and browser. The app also re-applies blocks if they're changed outside it, such as in the official Orbi app.
- **Content filtering:** choose the router's family-DNS service (AdGuard Family by default: SafeSearch, YouTube Restricted Mode, adult sites blocked, Reddit allowed; it also blocks ads and trackers, which stops some streaming apps such as ESPN from playing). A change snapshots the Internet settings, then verifies the internet still works and rolls back automatically if it doesn't. It applies to the whole house, because the Orbi relays DNS for every device and can't filter per device.
- **Block apps & sites:** presets for AI chatbots (ChatGPT, Claude, Gemini, Copilot, Character.AI…), social media (TikTok, Instagram, Snapchat, Reddit…) and games & video (Roblox, Fortnite…), each group switchable at once, plus custom keywords, all the time or on a schedule. The Orbi's Block Sites feature enforces them, so blocking works even when the PC is off. Whole house only.
- **DNS & VPN workarounds:** one button (under Content filtering) adds router rules that block outside DNS (port 53), DNS-over-TLS (853) and the standard VPN ports (OpenVPN 1194, WireGuard 51820). Without those rules, devices can sidestep the filter. Once they're in place, you get an alert naming any device that tries.
- **Devices passing as other devices:** if a device is on an address the router's DHCP gave to a different device, its address was set by hand (for example, a laptop renamed "Echo" that took the real Echo's address to land in an unrestricted profile). You get an alert naming both. Changes made through the app, and sign-ins, are credited to the device by its hardware address at that moment, so a device using someone else's address can't pass as them in the activity log either.
- **Devices that aren't what they say:** the router identifies every device by itself (brand and kind, such as "Apple laptop" or "Amazon voice assistant"), separately from the name the device gives itself. Netgear's app doesn't show this; Devices does, and you can search by it. A device whose own name doesn't fit (a laptop calling itself "Echo-Dot" to land in a profile without limits) raises an alert. Names typed into the Orbi app aren't checked, and a hacked device of the brand it claims (a jailbroken Echo is still Amazon hardware) can't be caught this way.
- **Where devices are at bedtime:** while a profile's devices are cut off (bedtime, a pause), History notes when one of them settles on a different Orbi, for example "Sam's laptop moved to Upstairs Satellite". Wi-Fi devices connect to the nearest Orbi, so it shows roughly where in the house the device is.
- **Advanced tab** (switch on under More): WAN, LAN/DHCP, address reservations (add, edit, delete; or Devices → a device → Reserve this address), the Wi-Fi networks, firewall rules, and port forwarding: UPnP on/off with the ports devices opened, plus manual rules (read-only).
  - **Firewall rules** (the router's Block Services): add, edit and delete rules (ports, protocol, and every device, one address or a range) and choose when they apply. Each change is read back from the router to confirm it. The rules and the block list are re-read every 15 minutes, so a change made on the router itself is caught too: removing a rule, moving it to other ports, narrowing it to fewer devices, limiting rules to a schedule or turning them off, unblocking sites, or giving one address a pass through the block list each raise an alert.
  - **Wi-Fi networks:** the main network, Guest Wi-Fi (on/off, show its password) and IoT Wi-Fi together. IoT Wi-Fi: turn the separate IoT network on or off and change its name, band, security and password. Saving can pause the router's Wi-Fi for about a minute; the app then checks your main Wi-Fi settings came back unchanged. The password is never shown.
  - **Who stayed connected:** the Orbi doesn't always drop devices that were already connected when a network gets a new name or password or is turned off; they stay on with the old password until the router restarts. About 2 minutes after such a change (IoT Wi-Fi, or turning Guest Wi-Fi off) the app checks which devices are still on, using the router's DHCP log to tell a device that rejoined from one that never dropped. If any stayed on you get an alert and the offer to restart the router now or tonight at 3 AM. It also lists the devices that came back with the new password, and after a restart reports who rejoined.
  - **WPS:** shows whether WPS is on. Pressing Sync on the router (and probably a satellite) lets a WPS device join the main Wi-Fi without the password for 2 minutes; this firmware has no setting to turn it off, and the router doesn't log it. Keep "Hold new devices" on so such a device stays blocked until you approve it.
- **Security checklist (More):** a free, local stand-in for the "vulnerability scan" that security subscriptions like Netgear Armor sell. It can't do Armor's licensed malware-engine features (exploit/intrusion prevention, anomaly detection, deep packet inspection), but its other headline feature - checking for weak/default settings - is just a checklist, built from data the app already collects: whether a malicious-site DNS filter is active, whether the DNS/VPN-bypass rules are all in place, WPS, open/WEP Wi-Fi, remote-access exposure, firmware-check staleness, and failed-admin-login alerting, plus the three watches below. Each item says where to fix it.
- **Lost connection to the router:** if the app can't work with the router for 10 minutes, for any reason (unreachable, a new security certificate, a rejected password), you get an alert saying why, and a reminder every 2 hours until it's back. On reconnecting it re-checks the firewall rules and block list at once, since nothing was watched meanwhile. The Orbi makes a new security certificate whenever it restarts; if it restarts without the app asking (unplugged, a power cut, a crash), the app trusts the new one by itself only when the router stopped answering first, the certificate is a Netgear router's own (its date proves little: the Orbi sometimes makes it before setting its clock), and the same hardware address answers for the router. It then alerts "Router restarted", so unplugging the router can't switch off schedules until a parent notices.
- **Outside check-in (More):** everything, phone alerts included, runs on this PC, so a pulled network cable or a PC turned off stops schedules silently. Paste a free [healthchecks.io](https://healthchecks.io) check's ping address and the app checks in every 5 minutes; give the check a 5-minute period, 10-minute grace and an ntfy integration on your phone-alert code, and the service alerts your phone when the check-ins stop. The address is kept DPAPI-encrypted and never shown (with it, someone could check in for a PC that's off); changing or removing it is recorded in History and sent to your phone, and removing it also tells the service to raise its alarm.
- **Fake router:** a device on the network can pretend to be the router so everyone's traffic goes through it first. Two ways are watched, both from this PC:
  - *ARP spoofing* — every health check (30 s) compares the hardware address answering for the router's IP with the router's real one, which the satellites report as their parent over the router's own API. Two mismatches in a row raise an alert, naming the device if it's one the app knows. Replaced the router? "This is my new router" in the Security checklist re-trusts it (recorded in History).
  - *A second DHCP server* — every 30 minutes this PC asks the network for an address (it never takes one) and lists every server that answers; only the Orbi should. One that answers twice in a row raises an alert, as does this PC getting its own address from anything but the Orbi. A second router or travel router left in router mode is the usual cause.
- **Device check (More, off until you turn it on):** the "vulnerability assessment" router security subscriptions sell, run from this PC once a day. For every device online, the router and its satellites it:
  - connects to a short list of ports and reads what answers (web servers' headers and page titles), and asks devices to describe themselves over UPnP (maker, model, firmware version). **No passwords are tried**, not even factory defaults;
  - reports logins that travel unencrypted (Telnet, FTP, a web admin page that works over plain http without moving you to https) and ports that malware and known router backdoors use (e.g. 32764);
  - looks up each firmware version it learns (the Orbi's and satellites' come from the router itself; Synology DSM, Sonos and others from UPnP) in NIST's vulnerability database and keeps the serious ones (score 7+) that apply to that exact version, with the version that fixes them. Any on CISA's list of vulnerabilities attackers are actually using is marked urgent.

  The first check reports what it finds in one summary; after that each new problem is an alert and each fixed one is noted in History. Versions in SSH greetings aren't looked up: vendors patch OpenSSH without changing its version number, so that only produces false alarms. Many devices don't say their firmware version at all, so this finds some problems, not all. The Orbi's own admin page also answers on plain http; Netgear has no setting for that, so it's shown as a note rather than a problem.
- **Unusual upload:** an alert when the whole house uploads far more than its normal for that time of day (over 4× the usual, and at least 1 GB an hour, for 45 minutes), after a 5-day learning period. The Orbi only reports whole-house usage, not usage per device, so the alert lists what's online and how much of it this PC sent, rather than naming the device. Tuned on this house's own history: about one alert a week.
- **Controls (More):** router details Netgear's app doesn't show: model, firmware, when it was installed, whether the router updates its firmware by itself and when it last checked (with a reminder when it hasn't checked in two weeks), uptime, CPU (averaged, since one reading jumps around) and memory, and when the router was first set up; a weekly backup of the router's settings to this PC (the last 8 are kept; restore them on the router's Backup Settings page), router reboot (now or tonight at 3 AM; the router's log is saved first, since a restart clears it, and you're warned if a satellite is offline), firmware check (and an alert when new firmware is available), speed tests run by the router (on demand plus a daily test at 04:00).
- **Away from home (More):** whether the Orbi's VPN server is on, and the router's Dynamic DNS (No-IP or Dyn), with a check that the name points at your current internet address. You can change the Dynamic DNS settings there; the password is never shown. It also lists recent connections to the Orbi's VPN from the router log (when and from which address; the Orbi doesn't log who), and failed connection attempts from outside your home raise an alert.
- **History:** connection timeline, outages, speed-test trends, daily data usage (Home → Usage → Details: today, yesterday, this week, this month and last month, with per-day averages), activity log, devices that tried to use a VPN app and were blocked, and the searchable router log (DHCP assignments, blocked attempts, admin logins). Failed admin logins raise a security alert.
- **History that can't be quietly erased:** other programs on the PC can't delete the app's alerts or router log (only the app's own 90-day cleanup can). Every alert is also copied to the Windows Event Log (Event Viewer → Windows Logs → Application, source "Orbi Control"), and the app checks itself against that copy: alerts deleted anyway are put back, and you get an alert when history is deleted, when the alert and protection switches are turned off from outside the app (they're switched back on), when the PIN is changed while the app was stopped, when the app is shut down without Quit, or when the Windows log is cleared. Anyone at the PC's keyboard is the same Windows user as the app, so this can't stop a determined person, but they can't do it without leaving a record. Lock the PC (Win+L) when you step away.

## Using it

- On this PC: http://localhost:8470 (or the tray icon → Open). The tray icon turns green, amber, or red with status.
- On your phone: run `allow-phone-access.ps1` once and approve the admin prompt. Then open the address shown under **More → App access → Use it on your phone** (or scan its QR code) while on home Wi-Fi, and add it to your home screen.
- The first time you open it, choose a PIN. Do this on the PC **before** running `allow-phone-access.ps1`, because whoever opens the app first sets it. Everyone on your Wi-Fi can reach the page, so the PIN keeps kids from unpausing themselves. Prefer a passphrase over 6 digits; any characters work. After 5 wrong guesses from one device, or 20 across the house, within an hour, PIN entry locks, with lockouts that grow longer each time. Three wrong PINs from one device within an hour raise an alert (at most once an hour per device), including attempts made while locked out. Every wrong PIN is listed under More → Security → Break-in attempts with the device it came from (by hardware address), the program that sent it, and what was typed. What was typed is encrypted with Windows DPAPI, kept 30 days (even if that device later signs in), and never written to the log. A program attacking the PIN page (three PINs within 2 seconds, six sent through the lockout within 10 seconds, a client that isn't a web browser, or 30 signed-out requests for the app's pages within a minute) raises an immediate alert, shuts that device out of the app for 24 hours (by hardware address, so a device that later gets the same IP isn't affected), and blocks it at the router unless you turn that off. This PC is never shut out or blocked. Wrong guesses are forgotten after an hour, and the house-wide lockout never applies to this PC, so wrong PINs sent from another device can't lock you out at the PC. Changing the PIN removes any extra PINs and signs out every other device; removing an extra PIN signs out the devices that used it.
- A device signs itself out after 30 minutes without use, and restarting the app signs everyone out.
- Every change made in the app is recorded with the device that made it (Recent alerts and History). If whole-house blocking loses sites, or the content filter is switched off, you get an alert.

## Reliability

- One serialized router session with automatic re-login. Slow calls (the Orbi takes 10–20 s to list devices) never block health checks.
- Every background loop restarts itself after errors, and a supervisor revives dead threads.
- A Windows scheduled task starts the app at logon and checks every 5 minutes that it's running (tested by killing the process: it came back within about a minute).
- The device running Orbi Control is never blocked, and the app only ever unblocks devices that it blocked itself.
- The router password is stored encrypted with Windows DPAPI under `%LOCALAPPDATA%\OrbiControl`. The database and logs are kept there too.

## Limits

- Orbi satellites don't accept commands over this API, so you can reboot the whole router but not one satellite.
- Monitoring and schedule changes need the PC to be on. Blocks that are already applied stay in force on the router while it's off.
- Phones that use a "Private Wi-Fi address" that keeps rotating look like new devices. Turn rotation off for your home network on kids' devices.
- The Orbi doesn't report usage per device, only totals for the network. So there are no per-device time limits; use schedules, pause and extra time instead.
- Content filtering and app blocking apply to the whole house. Per-person filtering needs device-level controls (Apple Screen Time / Google Family Link).
- Outside connections: the update check to GitHub (can be turned off), a one-time download of geckodriver (the program that drives Firefox) from Mozilla's GitHub releases, checked against a pinned hash before it's used, when the Device check is on, CISA's list of exploited vulnerabilities (downloaded once a day) and NIST's vulnerability database (only a product name such as "netgear rbr750 firmware" is sent; results are cached for a week, and device addresses or names never leave the PC), and connection checks to 1.1.1.1, 8.8.8.8 and 9.9.9.9 (port 443) every 30 seconds to tell an internet outage from a router problem. While this PC can't reach those, it also asks the router to look up a made-up name under example.com, which only the internet can answer, to tell whether the whole house is offline or just this PC. Selenium's usage statistics are turned off.
- The app is plain HTTP on your home network, so your PIN and session cookie travel unencrypted over Wi-Fi. Anyone already on your network who can capture traffic could read them. Skip `allow-phone-access.ps1` if you only use it on this PC.
- The router's admin pages use a self-signed certificate, which can't be verified the usual way, so the app pins it: the first time it connects to a router address it remembers the certificate's SHA-256 fingerprint, and from then on the SOAP API, the log reader and Firefox all refuse any other certificate before sending the admin password. A firmware update or factory reset can change the certificate; the app then stops, raises an alert, and waits for you to choose "Trust the router's new certificate" under More → Router. The Orbi also makes a new certificate every time it restarts, and every time its Internet settings are saved (which is how the content filter is changed), even if nothing in them changed. After a restart or filter change the app made, it trusts the new one without asking only if it is Netgear's own routerlogin.net certificate, was created after the restart or save, arrives within 20 minutes, and comes from the router's hardware address as recorded beforehand; anything else raises the alert as before. A filter change made outside the app (in Netgear's own app or pages) still raises the alert. It only ever logs in over HTTPS, and only to a private (LAN) address. Changing the router address clears the saved password, so it is never sent to a new address until you type it in again.
- Browsers that use their own encrypted DNS (DNS-over-HTTPS) can sidestep DNS-based filtering. The protection rules block encrypted DNS on port 853, but not DNS-over-HTTPS, which shares port 443 with normal web traffic.
- The Orbi doesn't report who is connected to its VPN server.
- Settings only available on the router's admin pages (DNS, Block Sites, schedules, block rules, VPN status) are read and changed by driving those pages in a headless Firefox. Firefox must stay installed.

## Install / uninstall

```powershell
.\install.ps1              # venv + dependencies, auto-start at logon with watchdog, starts it now
.\allow-phone-access.ps1   # for phones (home Wi-Fi and the Orbi VPN): marks the home network Private + opens port 8470 to Orbi Control's Python on Private networks only (asks for admin once)
.\uninstall.ps1            # stop and remove auto-start; also undoes allow-phone-access (firewall rule + network category)
```

## Running on macOS

The same codebase runs on macOS (built for Apple Silicon; the Mac mini it's intended for). The platform-specific services are swapped automatically by `orbi/osdep/`:

| Service | Windows | macOS |
|---|---|---|
| Secret storage | DPAPI, ciphertext in `settings.json` | **login Keychain** (service `OrbiControl`); `settings.json` holds only a `keychain:<id>` reference |
| Tamper-evidence log | Application event log | **unified log** (`logger` to write, `log show` to read) |
| Auto-start + watchdog | Scheduled Task | **launchd LaunchAgent** `com.orbicontrol.agent` with `KeepAlive` |
| Notifications | tray toast | tray + `osascript` fallback |
| Browser automation | `C:\Program Files\Mozilla Firefox` | `/Applications/Firefox.app` |
| Update helper | PowerShell | bash + `launchctl` |
| Data folder | `%LOCALAPPDATA%\OrbiControl` | `~/Library/Application Support/OrbiControl` |

Install / uninstall:

```bash
./install-macos.sh               # venv + deps, LaunchAgent (start at login, restart if it stops), starts it now
./allow-phone-access-macos.sh    # only if the macOS firewall is on (otherwise phones already work on your Wi-Fi)
./uninstall-macos.sh [--purge]   # stop + remove auto-start; --purge also removes data and Keychain secrets
```

### Moving an existing install from Windows to a Mac

Your history, devices, profiles, schedules, settings, PINs and saved secrets all come along. Secrets can't just be copied (DPAPI on Windows, Keychain on the Mac), so `orbi.migrate` packs everything into one file encrypted with a passphrase you pick, and unpacks it on the Mac into the Keychain.

1. **On the Mac:** install Python 3.12+ from python.org and Firefox, then put Orbi Control in a folder (the release zip from GitHub, so it can update itself, or `git clone`). Give the Mac a **reserved address** in the Orbi (Settings → Advanced → LAN Setup → Address Reservation) so phones can always find it.
2. **On the PC** (the app can keep running): `.venv\Scripts\python -m orbi.migrate export orbi-move.zip`
3. **On the PC: stop Orbi Control for good** before starting it on the Mac. Choose Quit from the tray, then run `uninstall.ps1`. Two copies would both sign in to the router and fight over the schedules. A Quit from the tray, unlike killing the process, doesn't raise a "shut down without Quit" alert.
4. **Copy `orbi-move.zip` to the Mac** (AirDrop or a USB stick), then in the Orbi Control folder: `python3 -m orbi.migrate import ~/Downloads/orbi-move.zip`. Do this **before** `install-macos.sh`, which starts the app (an app that already started has made empty data; use `--force` to replace it, and the old data is backed up first).
5. `./install-macos.sh`, then open `http://<the Mac's address>:8470` on each phone, sign in with your usual PIN, and re-add it to the home screen. **Delete `orbi-move.zip`** from both machines; it holds the router password.

What doesn't move: the anti-tamper copy in Windows' event log (the Mac starts its own, so the first start on the Mac is a "first run" for that check), geckodriver (the Mac downloads its own pinned copy) and the release-signing key (releases are still signed on the PC). The Mac's own hardware addresses become the never-blocked machine automatically; the old PC becomes an ordinary device.

**Keep it signed in.** The LaunchAgent, like the Windows scheduled task, only runs while you're logged in, and the Keychain only opens then. After a restart (a macOS update, a power cut) Orbi Control is off until someone logs in, and the schedules stop meanwhile. On a Mac mini that's always on: System Settings → Users & Groups → *Automatically log in as* (needs FileVault off), plus Lock Screen → *Require password immediately*. Set up the Outside check-in (More tab) so your phone hears about any gap. Don't leave the dashboard signed in in a browser on the Mac itself.

Everything else — the dashboard at http://localhost:8470, the PIN, profiles, schedules, filtering, History — works the same. Firefox must be installed for the router-admin-page settings (DNS, Block Sites, schedules, VPN, firewall), exactly as on Windows.

**One honest difference in the anti-tamper guarantee.** On Windows the second copy of every alert goes in the Application event log, which holds it for the full 90 days and needs an administrator to clear. macOS's unified log is the closest equivalent — erasing it needs `sudo log erase` and leaves the machine's own trace — but it is **size-bounded and rotates**, so on a busy machine older entries can age out before 90 days rather than being kept the whole time. Records are split into chunks and reassembled on read so a truncated message can't corrupt a restored alert, and the app writes a canary at startup to catch a log it can't read back. The in-app history (with its database locks) is unchanged; only the off-app backstop is weaker on macOS. Lock the Mac (Ctrl+Cmd+Q) when you step away.

## Updating

Download the zip from GitHub (Code → Download ZIP) and the app can update itself. Clone with git instead if you'd rather review every change yourself; a git copy never updates itself.

- Twice a day it checks this repository's version tags (`vX.Y.Z`) for a newer release. You get a Windows notification, and **More → App → Updates** shows what changed. Turning updates off there stops both the check and installing.
- Every release is signed with the project's release key, which lives on the maintainer's PC and never on GitHub. Before installing, the app hashes every downloaded file and checks the signature against the key built into it, and refuses anything unsigned or changed. So taking over the GitHub account isn't enough to push code to your PC.
- **Update now** downloads that release from this repository over HTTPS and backs up the current code. It swaps in the new code (your settings, history and `.venv` are kept), reinstalls dependencies only if `requirements.txt` changed, and restarts the app. Everyone is signed out by the restart.
- If the new version doesn't start within 2 minutes, the previous version is restored and restarted automatically, and Recent alerts says so.
- Nothing installs without someone clicking Update, with one exception: a copy cloned with git (this PC, and the Mac) follows the signed release tags on its own. About twice a day it fetches the tags, and if a newer `vX.Y.Z` tag on `origin/main` is signed by the built-in release key and matches its files exactly, it moves `main` to that tag, installs dependencies if they changed, and restarts the app (everyone is signed out, as with Update). It does nothing when the checkout has local changes, and turning updates off in More → App → Updates stops it. A git checkout needs `git` installed and a clone of this repository (`git clone https://github.com/inspectormamba/orbi-app`), not a downloaded zip.
- Copies installed before version 1.1.2 have no working updater, so update those once by hand: download the zip, copy its files over the old folder, and restart the app. Versions before 1.1.3 don't check signatures; they start checking once they're on 1.1.3.

**Publishing an update** (only from the PC with the release key): set `VERSION` to the new number (e.g. `1.2.0`) and commit. Then run `.venv\Scripts\python scripts\release.py 1.2.0 "What changed"`, which adds the notes to `CHANGELOG.md` (as its own commit) and creates the signed tag, and `git push origin main --tags`. The notes are shown in the app as the release notes, so write them for users. A tag made with plain `git tag` won't install.

## Development

```
orbi/router.py     Orbi SOAP access (pynetgear) — serialized, retried, normalized
orbi/monitor.py    health checks, outage tracking, scans, speed tests, block enforcement
orbi/parental.py   pure schedule/pause logic
orbi/web.py        FastAPI API + serves web/
orbi/tray.py       menu-bar / tray icon and notifications (cross-platform via pystray)
orbi/osdep/        platform layer: windows.py / macos.py behind one interface (secrets, tamper log,
                   boot time, single-instance, notifications, geckodriver pin, update helper)
orbi/routerui.py   router admin pages via headless Firefox (reads/writes), router log via plain HTTPS
orbi/filtering.py  family-DNS providers, live verification, safe apply with rollback
orbi/updater.py    update check against GitHub tags, signature check, download, swap with backup, restart helper with rollback
orbi/ed25519.py    release signatures (RFC 8032 reference code, no dependencies)
scripts/release.py        tag and sign a release; --verify checks an existing tag
scripts/lock_requirements.py  regenerate the hash-pinned requirements.txt from requirements.in
orbi/routercert.py router certificate pinning (trust on first use) for every connection that carries the password
orbi/geckodriver.py the pinned geckodriver version and its hashes; to upgrade, verify the new release and update all three
web/               the app (vanilla JS, no build step)
```

- `pip install -r requirements.txt`, then `pip install -r requirements-dev.txt`, then `pytest`. `requirements.txt` pins every package with its hashes; change versions in `requirements.in` and run `scripts/lock_requirements.py`. The tests use a fake router: schedules (including overnight and week-wrap), precedence of pause, extra time and schedules, enforcement and self-healing, outage detection, auth and lockout, and the full API.
- `tests/live/live_e2e.py <url> <mac> <ip>` runs against a real router through a running instance. It briefly pauses one test device and confirms with ping that the device really goes offline.
- `tests/live/screenshots.py <url> <pin> <outdir> [light]` takes phone-sized screenshots of every screen.
