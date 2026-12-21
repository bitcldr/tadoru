# Run Tadoru on a Raspberry Pi

Run Tadoru on a Raspberry Pi from a release on GitHub, and update it each night after a backup.

Author: [@bitcldr](https://github.com/bitcldr)

## What it does

A script, `tadoru-update`, installs Tadoru from the newest release on GitHub, and later installs each newer
release. A systemd timer runs it each night. Before each update, the script backs up the running server. Then it
installs the new build, restarts the service, and waits until the server answers and its query log is ready.

The script never deletes or moves the configuration root `/etc/tadoru` or the state root `/var/lib/tadoru`. If a
step fails, the script stops, and the server that ran before keeps its data.

The recipe has five files:

| File                    | Goes to                                     | What it does                                   |
| ----------------------- | ------------------------------------------- | ---------------------------------------------- |
| `tadoru-update.sh`      | `/usr/local/sbin/tadoru-update`             | Finds, downloads, backs up, installs, restarts |
| `tadoru-update.conf`    | `/etc/tadoru-update/tadoru-update.conf`     | The channel, the paths, the number of backups  |
| `tadoru-update.service` | `/etc/systemd/system/tadoru-update.service` | Runs the script once                           |
| `tadoru-update.timer`   | `/etc/systemd/system/tadoru-update.timer`   | Starts the service each night at about 04:30   |
| `README.md`             | Nowhere                                     | This page                                      |

## Requirements

- Tadoru 0.1.0-alpha.1 or later, the first release. Each release has an archive for 64-bit ARM with `install.sh`, the
  unit, `tadoru backup` and `tadoru health`.
- A Raspberry Pi 3, 4 or 5, or a Pi Zero 2 W. The release has a build for 64-bit ARM only.
- The 64-bit Raspberry Pi OS, version 11 (bullseye) or later. The binary needs the GNU C library 2.31 or later. A
  32-bit system cannot run it, even on a 64-bit Pi.
- `curl` and `jq`. The script also uses `sha256sum`, `tar`, `flock`, `runuser` and `systemctl`, which the system has.
- A GitHub token that can read the repository. The repository is private for now, so each download needs one.
- A fixed address for the Pi on your network, because clients send their DNS queries to it.

Make sure that the system is 64-bit. This command must print `arm64`:

```bash
dpkg --print-architecture
```

If it prints `armhf`, the system is 32-bit. Install the 64-bit Raspberry Pi OS first.

## Setup

### 1. Install the tools

```bash
sudo apt update
sudo apt install -y curl jq
```

### 2. Make a GitHub token

The script downloads the release through the GitHub API. The API needs a token for a private repository.

1. On GitHub, open the page that makes a fine-grained token: https://github.com/settings/personal-access-tokens/new.
2. Give the token access to the Tadoru repository alone.
3. Give it one permission: Contents, read-only.
4. Set an expiry date, and write that date down. When the token expires, the updates stop.

Put the token on the Pi in a file that only root can read. Paste it into the editor, so that it does not go into the
history of the shell:

```bash
sudo install -d -m 0755 /etc/tadoru-update
sudo install -m 0600 -o root -g root /dev/null /etc/tadoru-update/github-token
sudo nano /etc/tadoru-update/github-token
```

Do not send the token in a chat, an email or a ticket. If it leaks, delete it on GitHub and make a new one.

### 3. Make the backup passphrase

Each backup seals the keys and the secrets of the server with a passphrase. Without the passphrase, nobody can restore
them, you included. Keep a copy of it away from the Pi, such as in a password manager.

```bash
sudo sh -c 'umask 077; openssl rand -base64 32 > /etc/tadoru-update/backup-passphrase'
```

Step 5 sets the group of the file, because the `tadoru` account does not exist yet. The backup runs as that account
and must read the file.

### 4. Install the update script

Copy the four files of this directory to the Pi, such as with `scp`. Then install them from the directory that holds
them:

```bash
sudo install -m 0755 tadoru-update.sh /usr/local/sbin/tadoru-update
sudo install -m 0644 tadoru-update.conf /etc/tadoru-update/tadoru-update.conf
sudo install -m 0644 tadoru-update.service tadoru-update.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

When this recipe changes, install the script, `tadoru-update.service` and `tadoru-update.timer` again, with the
commands above, and run `sudo systemctl daemon-reload`. A new script with the old service can be stopped by the old
timeout. Keep your own `tadoru-update.conf`, and add the variables that are new in the table below. If it says
`CHANNEL=dev`, change that to `CHANNEL=prerelease`, because the builds of `main` that `dev` took are gone.

Read `/etc/tadoru-update/tadoru-update.conf`. It sets these values:

| Variable            | Default                                | What it sets                                          |
| ------------------- | -------------------------------------- | ----------------------------------------------------- |
| `REPOSITORY`        | `bitcldr/tadoru`                       | The repository that publishes the releases            |
| `CHANNEL`           | `prerelease`                           | `prerelease` takes each release, `stable` the latest  |
| `TOKEN_FILE`        | `/etc/tadoru-update/github-token`      | The GitHub token                                      |
| `PASSPHRASE_FILE`   | `/etc/tadoru-update/backup-passphrase` | The passphrase that seals each backup                 |
| `BACKUP_DIR`        | `/var/backups/tadoru`                  | Where the backups go                                  |
| `KEEP_BACKUPS`      | `10`                                   | How many backups stay                                 |
| `HEALTH_SECONDS`    | `900`                                  | How long the server can take to answer after a start  |
| `QUERY_LOG_SECONDS` | `10800`                                | How long the query log can take to open after that    |

`prerelease` takes the newest release of any kind: alpha, beta, rc or stable. A pre-release, such as
`0.1.0-alpha.1`, is for tests, and there is no stable release yet. When one exists, set `CHANNEL=stable`. The Pi then takes only stable releases.

### 5. Install Tadoru for the first time

Ask the script which release it will install. This changes nothing:

```bash
sudo tadoru-update --check
```

Then install it:

```bash
sudo tadoru-update
```

The first run makes no backup, because there is no server yet. The script runs `install.sh` from the release. It
makes the `tadoru` system account, the two roots, `/usr/bin/tadoru` and the unit `tadoru.service`. Then the script
starts the service and waits for it to answer.

Now give the `tadoru` group read access to the passphrase:

```bash
sudo chgrp tadoru /etc/tadoru-update/backup-passphrase
sudo chmod 0640 /etc/tadoru-update/backup-passphrase
```

### 6. Set up the server

The first start writes the configuration files into `/etc/tadoru`, and a one-time setup token into the state root.
The token lasts one day. Use it to make the first administrator, as [Accounts](../../manual/server/accounts.md) says:

```bash
sudo cat /var/lib/tadoru/setup-token
```

Out of the box, the server answers on `127.0.0.1:5300` and forwards nothing. To serve your network, name the address
of the Pi and port 53 in `/etc/tadoru/node.toml`, and name the forwarders. The unit lets the server bind port 53.

Make sure that no other DNS server holds port 53 on the Pi. This command must print nothing:

```bash
sudo ss -lunp 'sport = :53'
```

If it prints a line, stop and disable that service first.

Ask the server something from another machine. Use the address of the Pi in place of `192.168.1.2`:

```bash
dig @192.168.1.2 example.com
```

### 7. Turn on the nightly update

```bash
sudo systemctl enable --now tadoru-update.timer
systemctl list-timers tadoru-update.timer
```

### 8. Check more often (optional)

The timer checks once each night. To check every 10 minutes, change the schedule with a drop-in file of systemd. A
drop-in file changes the timer, and an update of the recipe does not overwrite it. Open the editor:

```bash
sudo systemctl edit tadoru-update.timer
```

Type these lines in the editor, and save:

```ini
[Timer]
OnCalendar=
OnCalendar=*:0/10
RandomizedDelaySec=1min
```

The empty `OnCalendar=` deletes the nightly time of the unit. Without it, the timer runs at both times.
`*:0/10` starts at minute 0 of each hour and runs every 10 minutes. For every 30 minutes, write `*:0/30`, and for each
hour, `hourly`. `RandomizedDelaySec=1min` keeps each run inside its 10 minutes.

Make sure that the timer took the new schedule. The next run must be less than 10 minutes away:

```bash
systemctl list-timers tadoru-update.timer
```

A check that finds no new release costs one request to GitHub and changes nothing. The token allows 5000 requests
each hour, so a check every 10 minutes uses a small part of it. If a run of the script is still busy, it holds a lock,
and the next check stops at once.

To go back to the nightly check, delete the drop-in file:

```bash
sudo systemctl revert tadoru-update.timer
```

## Usage

The timer runs the script each night between 04:30 and 05:00, or on the schedule of step 8. If the Pi was off at that
time, the timer runs it at the next boot. You can also run it by hand:

```bash
sudo tadoru-update            # update if a newer release exists
sudo tadoru-update --check    # say what it would install, and change nothing
sudo tadoru-update --force    # install the newest release again
```

Read what happened:

```bash
journalctl -u tadoru-update -e       # the last runs of the script
journalctl -u tadoru -e              # the server
sudo tadoru health                   # one line, and exit zero when the server answers
ls -lt /var/backups/tadoru           # the backups, newest first
```

### If nothing updates

Ask these questions in this order. The first answer that looks wrong is the cause.

1. Is the timer on? The command must list one timer with a next run:

   ```bash
   systemctl list-timers tadoru-update.timer
   ```

   If it prints `0 timers listed`, the timer is not enabled. Do step 7 again:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now tadoru-update.timer
   ```

2. Did systemd read your edit? After each edit of a unit file, run `daemon-reload` and restart the timer. The command
   `systemctl cat` shows the files that systemd reads, drop-in files included:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl restart tadoru-update.timer
   systemctl cat tadoru-update.timer
   ```

   A schedule of every 10 minutes also needs `RandomizedDelaySec=1min` (step 8). The nightly value delays each run by
   up to 30 minutes.

3. What did the last run say?

   ```bash
   journalctl -u tadoru-update -n 60 --no-pager
   ```

   - `... is missing` names the configuration file, the token file or the passphrase file. A step of the setup is not
     finished.
   - `nothing to do` means that the Pi runs the newest release of its channel.
   - `is listed in /var/lib/tadoru-update/skip` means that you went back from that version. The script never installs
     it. Delete the line to allow it.
   - A `curl` error means that the GitHub token expired or cannot read the repository. Put a new token in
     `/etc/tadoru-update/github-token`.
   - `no release found` with no `curl` error means that the repository has no release yet.
   - `the channel dev is gone` means that the configuration is from an older copy of this recipe. Set
     `CHANNEL=prerelease` in it.
   - `another run holds ... lock` means that a run is still busy. Wait for it.
   - `the SHA-256 ... does not match` means that the download is damaged. Nothing was installed. Run it again.
   - `the backup failed` is usually a file owner in `/var/lib/tadoru` or the group of the passphrase file. The next
     section says how to fix both.
   - `does not answer after ... seconds` means that the new build does not start. Read the next section but one.

4. Which version does it install?

   ```bash
   sudo tadoru-update --check
   sudo cat /var/lib/tadoru-update/installed
   ```

   The first command prints the installed version and the newest version of the channel. `CHANNEL=prerelease`
   takes the newest release, a pre-release too. `CHANNEL=stable` takes a stable release alone, so a Pi on `stable` ignores
   each pre-release.

5. Is the script current? A copy from before 20 November 2026 fails on a Raspberry Pi with `jq: parse error` or with
   `no properly formatted checksum lines found`. A copy that says `CHANNEL must be stable or dev` does not know the
   channel `prerelease`. Install the current script again, as step 4 says.

### If the Pi runs a build of main from before the first release

Do not let the script update a build whose version has `-dev.` in it, such as `0.1.0-dev.117`. Such a build can keep its
accounts and its query log in files that a release never reads. The release then starts with no account and an empty
query log, and
[A state root an older build wrote](../../manual/server/troubleshooting.md#a-state-root-an-older-build-wrote) says what
to do about the accounts. If the old files are in the state root, this command lists them:

```bash
sudo sh -c 'ls /var/lib/tadoru/auth.sqlite /var/lib/tadoru/telemetry.sqlite'
```

If you build and install Tadoru yourself, the file `installed` still names the last version that the script installed.
Write the version that runs into it, so that the name of the next backup is right:

```bash
echo 0.1.0-main.554a81f4d | sudo tee /var/lib/tadoru-update/installed
```

### If the server does not start after you copied files from another server

Move a server with `tadoru backup` on the old machine and `tadoru restore` on the Pi, as
[Backup and restore](../../manual/server/backup.md) says. A plain copy brings three faults:

- The files belong to another account. The server runs as `tadoru`, so it cannot open files that belong to your own
  account. It says `unable to open database file` or `Permission denied`. Give the files to the server. The file
  `bootstrap.toml`, where it exists, stays with root:

  ```bash
  sudo systemctl stop tadoru
  sudo chown -R tadoru:tadoru /var/lib/tadoru
  sudo find /var/lib/tadoru /etc/tadoru ! -user tadoru ! -name bootstrap.toml
  sudo systemctl reset-failed tadoru && sudo systemctl start tadoru
  ```

  The `find` command must print nothing. Do not delete the files that end in `-wal`. They hold data that is not yet in
  the main file, and SQLite reads them at the next start. Run a `tadoru` command on these files only with
  `sudo -u tadoru`.

- A database that was copied while the old server ran says `file is not a database`. Stop the old server before the
  copy, or use `tadoru backup`, which works while the server runs.
- A path of the old machine, such as `/data/tls/cert.pem` of a container, stays in `node.toml`. The server then
  stops with `does not open: No such file or directory`. Name the paths of the Pi.

### If a new build does not start

The script does not go back on its own. A new build can bring the databases to a newer schema, and an older build
refuses such a database. So the way back uses the backup, the binary in it, and fresh roots. "Going back to an older
build" in [Backup and restore](../../manual/server/backup.md) has the same steps.

Use the name of the backup in place of `tadoru-0.1.0-alpha.1-20261120T043012Z`:

```bash
B=/var/backups/tadoru/tadoru-0.1.0-alpha.1-20261120T043012Z

# 1. Stop the server, and keep the timer from starting an update.
sudo systemctl stop tadoru-update.timer tadoru

# 2. Move the two roots aside. Do not change or delete them.
sudo mv /etc/tadoru /etc/tadoru.failed
sudo mv /var/lib/tadoru /var/lib/tadoru.failed

# 3. Put the old binary back, and make two empty roots.
sudo install -m 0755 -o root -g root "$B.bin" /usr/bin/tadoru
sudo install -d -o tadoru -g tadoru -m 0750 /etc/tadoru /var/lib/tadoru

# 4. Read what the restore will do, and then do it, as the server account.
sudo runuser -u tadoru -- tadoru restore "$B.tar.gz" \
  --passphrase-file /etc/tadoru-update/backup-passphrase
sudo runuser -u tadoru -- tadoru restore "$B.tar.gz" \
  --passphrase-file /etc/tadoru-update/backup-passphrase --yes

# 5. Start the old build, and make sure that it answers.
sudo systemctl start tadoru
sudo tadoru health
```

If `/etc/tadoru.failed` held a `bootstrap.toml`, copy it back from `$B.config.tar.gz` before step 5.

Next, tell the script which build runs and which build failed, so that the timer does not install the failed one
again. Use the two versions in place of `0.1.0-alpha.1` and `0.1.0-alpha.2`:

```bash
echo 0.1.0-alpha.1 | sudo tee /var/lib/tadoru-update/installed
echo 0.1.0-alpha.2 | sudo tee -a /var/lib/tadoru-update/skip
sudo systemctl start tadoru-update.timer
```

The timer then installs the next release that is newer than the failed one. To stop all updates, turn the timer off:

```bash
sudo systemctl disable --now tadoru-update.timer
```

### Keep a copy away from the Pi

An SD card can fail, and then each backup on it is gone too. Copy `/var/backups/tadoru` to another machine from time to
time. The archives hold the secrets sealed with the passphrase. But `.config.tar.gz` holds the configuration in the
clear, so keep the copy where only you can read it.

## How it works

The script stops at the first step that fails. Only the last two steps change the server.

1. It finds the newest release of the channel. `stable` is the release that GitHub marks as the latest, which is never
   a pre-release. `prerelease` is the newest release that is not a draft. If that release is installed, or listed in
   `/var/lib/tadoru-update/skip`, the script stops.
2. It downloads the archive for 64-bit ARM and `SHA256SUMS`, and makes sure that the SHA-256 of the archive matches.
   If it does not match, the script stops, and nothing changes.
3. It backs up the running server into `/var/backups/tadoru`. The server keeps running. If the backup fails, the
   script stops, and nothing changes.
4. It runs `install.sh` of the new release. That replaces `/usr/bin/tadoru` and the unit. It keeps `/etc/tadoru` and
   `/var/lib/tadoru`, with their owner and mode.
5. It restarts the service and waits for `tadoru health` to answer. Then it waits until the health says that the query
   log is `ready`. A query log that is `off` fails the run, with the reason of the health. The server still answers
   DNS then. Where the server set a damaged file of the query log aside at that start, the script names the file.
   [A damaged file of the log](../../manual/server/query-log.md#a-damaged-file-of-the-log) says what that means.

A backup is three files with one name, such as `tadoru-0.1.0-alpha.1-20261120T043012Z`:

- `.tar.gz` is the archive of `tadoru backup`. It holds the state root: the revisions of the configuration, the
  databases and the sealed secrets.
- `.config.tar.gz` is a copy of `/etc/tadoru`, with `bootstrap.toml`, which no archive holds.
- `.bin` is the binary that ran. An older build is the way back from a newer one, and the maintainer can delete an old
  release from GitHub.

The backup runs as the `tadoru` account, as [Backup and restore](../../manual/server/backup.md) says. Its `TMPDIR` is the
backup directory, which has mode 0700. So the plain staging copies of the databases never land in a directory that
others can read.

The token goes to `curl` in a header file of a private work directory, so it never shows in the process list. The script
downloads each file through its asset URL of the API, with the type `application/octet-stream`. That works for a
private repository, and the download URL of the web page does not.

The first start of a new build can migrate the databases, and on an SD card that can take minutes. The upgrade of a
large query log can take longer. So the script waits up to 15 minutes for an answer, then up to 3 hours for the query
log, and the service of the script allows 4 hours in all. Under systemd, the script reads the timeout of its service.
Where that is too short for the two waits, the script warns and waits less for the query log. A lock file keeps the timer and
a run by hand from running at the same time.

## Limits

An update restarts the DNS server. Clients on your network get no answers until the new build starts. A start that
migrates the databases can take minutes.

A short schedule, such as every 10 minutes, installs each release soon after GitHub publishes it, so the DNS server
restarts at any hour. The nightly schedule keeps each restart at night.

The script does not go back on its own. If a new build does not start, DNS stays down until you follow "If a new build
does not start" above. That restore loses each change after the backup.

The script deletes the backups past the newest 10, all three files of each. Change `KEEP_BACKUPS` to keep more. It
never deletes a backup that you made under another name, one that does not start with `tadoru-`.

The query log does not go into the backup. `--include-telemetry` adds it, and the archive is then larger.

A backup that is killed can leave a directory `.tadoru-backup-...` in `/var/backups/tadoru`, with plain copies of the
databases in it. The next backup deletes the directory where it can prove that no backup uses it. Else it says why the
directory stays. If no backup runs, delete such a directory by hand.

When the token expires, each run fails at the first step with an error of `curl`, and nothing changes. Put a new token
into `/etc/tadoru-update/github-token`.
