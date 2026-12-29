Logo and illustrated guide: README.html

ShedMiners Split  -  https://shed-p00l.com
==========================================

One miner, several pools. ShedMiners Split sits between your miners and your pools and shares each
miner's hashrate between the pools by the weights you choose (for example 60% / 30% / 10%). It can
also follow an on/off schedule. It runs on Windows 10 and 11. No Python or WSL needed.

INSTALL
  1. Run ShedMiners-Split-Setup.exe and follow the screens (about 30 seconds).
     Windows SmartScreen may say "Windows protected your PC" because the installer is not code-signed
     yet. Click "More info", then "Run anyway". You can compare the file's SHA256 with the one
     published next to the download (see "CHECK THE DOWNLOAD").
  2. Your browser opens the dashboard. First time only: choose a dashboard password.
  3. Press "Edit" on a profile (SHA-256, Scrypt, Kadena, Equihash or Blake2b) and add your pools:
       Address and Port   the pool's stratum address (stratum+tcp:// can be left off)
       Username (wallet)  YOUR wallet address for that coin (add .workername if you like)
       Password           usually x  (some pools want extras, e.g. doge=YOUR_DOGE_ADDRESS)
       Weight             60 / 30 / 10 means 60%, 30%, 10% of the hashrate
  4. Point your miner at this PC:  stratum+tcp://<this PC's IP>:<port>
       SHA-256 miners  port 3350      Scrypt miners  port 3351      Kadena miners  port 3352
       Equihash (Z15 / A9)  port 3353      Blake2b / Siacoin (HS5/HS6, S11)  port 3354
     The miner's own username is ignored. Each pool uses its own wallet from the dashboard.
     Any username and password (like  rig1  and  x ) work on the miner.
  The program starts with Windows if you leave that box ticked, and runs quietly in the background.
  Open the dashboard any time: Start menu or Desktop shortcut "ShedMiners Split"
  (or http://127.0.0.1:8350/ ). To stop it: dashboard > "Quit ShedMiners Split", or Start menu >
  "Stop ShedMiners Split".

DEV FEE: 2%  (openly disclosed)
  On SHA-256 and Scrypt, 2% of each miner's hashing time goes to the ShedMiners dev pool at shed-p00l.com:
  36 seconds out of every 30 minutes, per miner, then it goes straight back to your pools.
    SHA-256  ->  shed-p00l BCH PROP
    Scrypt   ->  shed-p00l LTC + DOGE PROP
    Kadena   ->  no dev fee
    Equihash ->  no dev fee
    Blake2b  ->  no dev fee
  It is shown in the installer, in the dashboard footer and on every profile, and in this file. Dev fee
  shares are not counted in your pool split or in your best-share / block stats. If the dev pool can't be
  reached, your miner stays on your own pools (it never stalls).

BEST SHARES AND BLOCKS FOUND
  The dashboard shows the best share difficulty (all time and since the program started) and blocks
  found, for each pool, each profile and overall. A "block" is counted when an accepted share is at or
  above the network difficulty, read from the pool's job (nbits). The list shows time, pool, worker and
  share difficulty. This works for SHA-256, Scrypt, Kadena, Equihash and Blake2b. On merge-mined
  coins (like DOGE with LTC) only the main coin's network difficulty is checked. These stats are kept in
  your data folder and survive restarts and updates.

UPDATES
  Once a day, and when you open the dashboard, the program quietly checks
  https://shed-p00l.com/split/version.json . If a newer version exists, an "Update available" button
  appears. It downloads the installer, checks its SHA256, then installs over the old version. Your pools,
  settings, password and stats are kept. If the check fails nothing happens. To turn the check off or use
  another address, edit "update_check" / "update_url" in config.json (stop the program first).

WHERE THINGS ARE
  Program:   C:\Program Files\ShedMiners Split
  Your data: %APPDATA%\ShedMinersSplit   (config.json = pools and settings, stats.json, logs\)
  Updates and uninstall never delete your data folder unless you tick that on uninstall.
  Forgot the dashboard password? Quit the program, delete  dashboard.pass  in the data folder, start it
  again and choose a new one.
  Advanced: "miner_bind" in config.json is the address the miner ports listen on (default 0.0.0.0 = all
  network cards). Set it to "127.0.0.1" if something else, such as a Windows port forward, fronts them.
  The dashboard only answers on this PC (127.0.0.1). To open it from another PC on your network, quit
  the program, set "bind": "0.0.0.0" under "dashboard" in config.json, start it again, and open
  http://<this PC's IP>:8350/ (it asks for your password).

FIREWALL
  The installer can add a Windows Firewall rule so miners on your network can connect to the program
  (private and domain networks, this program only). Untick that box if you don't want it.

SCHEDULE
  Each profile can hash only at certain hours (this PC's clock), or send everything to one pool outside
  them. Elphapex miners can also be put to sleep outside the hours (tested on a DG1+).

MORE
  Website: https://shed-p00l.com      Version: see the dashboard footer.
  No warranty. Mining involves risk; you are responsible for your miners, pools and wallets.

CHECK THE DOWNLOAD
  In PowerShell:  Get-FileHash .\ShedMiners-Split-Setup.exe -Algorithm SHA256
  and compare with the SHA256 published with the download (SHA256.txt).

INSTALL WITHOUT ADMIN (advanced)
  Run  ShedMiners-Split-Setup.exe /CURRENTUSER  to install just for your Windows account (no UAC prompt).
  The firewall rule is skipped in that mode. Updates from the dashboard then upgrade the same way.
