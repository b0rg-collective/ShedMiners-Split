![SubSpace Shed Splitter](theme/splitter-logo.jpg)

# ShedMiners Split

**Version 1.2.1** — by [b0rg_collective](https://github.com/b0rg-collective) — [shed-p00l.com](https://shed-p00l.com)

One miner, several pools. ShedMiners Split sits between your miners and your pools and shares each miner's hashrate between the pools by the weights you choose (for example 60% / 30% / 10%). It can also follow an on/off schedule.

It is a Windows 10 / 11 one-click installer for a stratum split proxy, with a B0RG green theme. No Python or WSL is needed to run it.

## Install

1. Download `ShedMiners-Split-Setup.exe` from the latest release and run it (about 30 seconds).
2. Windows SmartScreen may say "Windows protected your PC" because the installer is not code-signed yet. Click **More info**, then **Run anyway**. You can compare the file's SHA256 with the one published on the release page.

   In PowerShell: `Get-FileHash .\ShedMiners-Split-Setup.exe -Algorithm SHA256`
3. Your browser opens the dashboard. First time only: choose a dashboard password.
4. Press **Edit** on a profile (SHA-256, Scrypt, Kadena, Equihash or Blake2b) and add your pools:
   - **Address and Port** — the pool's stratum address (`stratum+tcp://` can be left off)
   - **Username (wallet)** — *your* wallet address for that coin (add `.workername` if you like)
   - **Password** — usually `x` (some pools want extras, e.g. `doge=YOUR_DOGE_ADDRESS`)
   - **Weight** — `60` / `30` / `10` means 60%, 30%, 10% of the hashrate
5. Point your miner at this PC:

   | Miners | Port |
   | --- | --- |
   | SHA-256 | **3350** |
   | Scrypt | **3351** |
   | Kadena | 3352 |
   | Equihash (Z15 / Z15J / Z15 Pro, Innosilicon A9 / A9+ / A9++) | 3353 |
   | Blake2b (Goldshell HS5 / HS6, Innosilicon S11, Siacoin) | 3354 |

   Example: `stratum+tcp://<this PC's IP>:3350`

   The miner's own username is ignored. Each pool uses its own wallet from the dashboard. Any username and password (like `rig1` and `x`) work on the miner.

The program starts with Windows if you leave that box ticked, and runs quietly in the background. Open the dashboard any time from the Start menu or Desktop shortcut **ShedMiners Split**, or at [http://127.0.0.1:8350/](http://127.0.0.1:8350/). To stop it: dashboard → **Quit ShedMiners Split**, or Start menu → **Stop ShedMiners Split**.

Install just for your Windows account (no admin / no UAC, firewall rule skipped): `ShedMiners-Split-Setup.exe /CURRENTUSER`.

## Dev fee: 2% (openly disclosed)

On SHA-256 and Scrypt, **2% of each miner's hashing time** goes to the ShedMiners dev pool at [shed-p00l.com](https://shed-p00l.com): **36 seconds out of every 30 minutes**, per miner, then it goes straight back to your pools.

| Profile | Dev fee | Pool | Fee wallets |
| --- | --- | --- | --- |
| SHA-256 | 2% (36 s / 30 min) | shed-p00l BCH PROP, port **3334** | `bitcoincash:qrzksmpjhtydhahnr0sdjpdr8sf2klw7cqg4uykpa5` |
| Scrypt | 2% (36 s / 30 min) | shed-p00l LTC + DOGE PROP, port **3336** | LTC: `LVfvJaRPpLjYLKPVvJjq5TuqxGE4miveDh` · DOGE: `D8rgb9Wz11Y9AyiTZwCaT1dZx5JY26DsCZ` |
| Kadena | **none** | — | — |
| Equihash | **none** | — | — |
| Blake2b | **none** | — | — |

This fee is part of the program (see `DEVFEE` in `src/splitproxy.py`). It is shown in the installer license, in the dashboard footer and on every profile, and here. Dev fee shares are **not** counted in your pool split or in your best-share / block stats. If the dev pool cannot be reached, your miner stays on your own pools (it never stalls).

By installing or running the program you accept this 2% dev fee.

## Best shares and blocks found

The dashboard shows the best share difficulty (all time and since the program started) and blocks found, for each pool, each profile and overall. A "block" is counted when an accepted share is at or above the network difficulty, read from the pool's job (`nbits`, or the Kadena header target). The list shows time, pool, worker and share difficulty. This works for SHA-256, Scrypt, Kadena, Equihash and Blake2b. On merge-mined coins (like DOGE with LTC) only the main coin's network difficulty is checked. These stats are kept in your data folder and survive restarts and updates.

Kadena miners that reconnect slowly (Antminer KA3) use a longer default slice (1800 seconds) so they are not kicked every few minutes. If a miner drops unexpectedly, that pool is cooled down for a short time so the picker does not send the miner straight back to the same pool. Existing `config.json` and `stats.json` files keep their SHA-256, Scrypt and Kadena settings; Equihash and Blake2b profiles are added on first start of this version.

## Updates

Once a day, and when you open the dashboard, the program quietly checks `https://shed-p00l.com/split/version.json`. If a newer version exists, an **Update available** button appears. It downloads the installer, checks its SHA256, then installs over the old version. Your pools, settings, password and stats are kept. If the check fails, nothing happens. To turn the check off or use another address, edit `update_check` / `update_url` in `config.json` (stop the program first).

`version.json.sample` in this repo shows the format used for that check.

## Where things are

- **Program:** `C:\Program Files\ShedMiners Split`
- **Your data:** `%APPDATA%\ShedMinersSplit` (`config.json` = pools and settings, `stats.json`, `logs\`)

Updates and uninstall never delete your data folder unless you tick that on uninstall. Forgot the dashboard password? Quit the program, delete `dashboard.pass` in the data folder, start it again and choose a new one.

Advanced: `miner_bind` in `config.json` is the address the miner ports listen on (default `0.0.0.0` = all network cards). Set it to `127.0.0.1` if something else, such as a Windows port forward, fronts them. The dashboard only answers on this PC (`127.0.0.1`). To open it from another PC on your network, quit the program, set `"bind": "0.0.0.0"` under `"dashboard"` in `config.json`, start it again, and open `http://<this PC's IP>:8350/` (it asks for your password).

The installer can add a Windows Firewall rule so miners on your network can connect (private and domain networks, this program only). Untick that box if you don't want it.

Each profile can hash only at certain hours (this PC's clock), or send everything to one pool outside them. Elphapex miners can also be put to sleep outside the hours (tested on a DG1+).

## Build from source

The Windows installer is built with **Wine**, **Windows Python 3.12**, **PyInstaller**, and **Inno Setup 6**. Those tools and the Wine prefix are not in this repository.

```bash
# Once: create a Wine prefix, install Windows Python 3.12, PyInstaller, and Inno Setup 6.
# See the comments at the top of build-exe.sh.

chmod +x build-exe.sh
./build-exe.sh

cd installer
wine "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" shedminers-split.iss /DAppVer=1.2.1
# installer/out/ShedMiners-Split-Setup.exe
sha256sum out/ShedMiners-Split-Setup.exe
```

Keep the `AppId` line in `installer/shedminers-split.iss` unchanged — that is what lets a new version upgrade in place.

To publish an in-app update, upload the new `ShedMiners-Split-Setup.exe` to `https://shed-p00l.com/split/` first, then upload `version.json` (see `version.json.sample`) last, with a SHA256 that matches the file you just uploaded. Never publish `version.json` before the installer is up and the hash matches. Users then see **Update available** within a day, or when they open the dashboard.

You can also run the proxy from source on Python 3 (Windows or Linux) without building an exe: put the files in `src/` together and run `python3 splitproxy.py`. User data goes to `%APPDATA%\ShedMinersSplit` on Windows, or `~/.shedminers-split` on Linux.

## License

The terms in [LICENSE](LICENSE) (the same text shown by the installer) apply. There is no warranty. Mining involves risk; you are responsible for your miners, pools and wallets.

by b0rg_collective
