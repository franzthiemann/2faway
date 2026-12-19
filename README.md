# 2faway

Some HPC sites have added a browser-based second factor to SSH. After your SSH key is accepted, the login node prints a link such as

```
BROWSER LOGIN REQUIRED
  >>> https://auth.example.org/device?code=123456789
[Enter] after confirming in the browser:
```

and waits until you log in there with password and TOTP. That breaks scripts, `rsync`, `scp`, VS Code Remote and anything else that is not interactive.

2faway does the browser login for you. After a one-time setup, `ssh mycluster-nofa` behaves like a normal SSH host again.

It supports identity providers based on [authentik](https://goauthentik.io) (OIDC device-code flow), which is what the login link above points to.

## How it works

```
ssh mycluster-nofa
  └─ ssh_config "Match ... exec"  →  twofaway.py ensure mycluster-nofa
        ├─ authenticated ControlMaster alive?  → yes: done
        └─ no: ssh -f -N -o ControlMaster=yes mycluster-nofa
               with SSH_ASKPASS = twofaway.py askpass
                 └─ server sends "BROWSER LOGIN REQUIRED … /device?code=…"
                    → askpass logs in through authentik's flow API
                      (username + password → TOTP if asked → consent)
                    → answers "[Enter]"
  └─ the real ssh connection multiplexes over the authenticated master
```

1. A `Match originalhost … exec` line in `~/.ssh/config` runs `twofaway.py ensure` before each connection to the wrapped host.
2. `ensure` checks for a live ControlMaster (`ssh -O check`). If there is none, it starts one in the background, with `SSH_ASKPASS` pointing to a small shim that calls `twofaway.py askpass`. A lock file makes sure that parallel connections (VS Code opens several) trigger only one login.
3. When the server sends the device-login prompt, the askpass handler takes the `/device?code=…` URL from it. It completes the authentik flow through the flow-executor API (`/api/v3/flows/executor/…`) and answers the prompt with an empty line.
4. The command you typed (`ssh`, `scp`, `rsync`, …) then uses the authenticated master connection. Later connections take well under a second.

Some servers also cache a completed browser login for a while (for example in `~/.ssh/oidc_session.json` on the cluster). While that cache is valid, no device login happens at all.

## Requirements

- OpenSSH ≥ 8.4 on the client (for `SSH_ASKPASS_REQUIRE=force`)
- Python ≥ 3.9 with `requests` (TOTP is computed with the standard library)
- An SSH key already registered on the cluster, plus your identity-provider password and TOTP secret

## Setup

1. Clone the repository and write your credentials:

   ```bash
   git clone git@github.com:<you>/2faway.git ~/git/2faway
   cd ~/git/2faway
   cp .env.example .env && chmod 600 .env
   $EDITOR .env
   ```

   `TOTP_SEED` is the secret behind your authenticator app's entry: the base32 string shown when you enrolled TOTP, or the whole `otpauth://` URI from the QR code. Check that it is right with `./twofaway.py totp`, which should show the same code as your app.

   The credentials file is looked up at `$TWOFAWAY_ENV`, then `.env` next to the script, then `~/.config/2faway/env`.

2. Add the host to `~/.ssh/config`. Use the absolute path of a Python that has `requests`, because editors and IDEs often start ssh with a different `PATH`:

   ```
   Match originalhost mycluster-nofa exec "/usr/bin/python3 /home/you/git/2faway/twofaway.py ensure %n"
   Host mycluster-nofa
       HostName login.cluster.example.org
       User jdoe
       IdentityFile ~/.ssh/id_ed25519
       IdentitiesOnly yes
       ControlMaster auto
       ControlPath ~/.ssh/cm-%r@%h:%p
       ControlPersist 12h
   ```

   The `Match` line must come directly before the `Host` block and carries no options of its own. If you already set `ControlMaster`/`ControlPath`/`ControlPersist` in a `Host *` block at the top of the file, those values win and you can leave the three lines out. A `ControlPath` is required either way.

3. Test it:

   ```bash
   ssh mycluster-nofa hostname
   ```

   To wrap more hosts, repeat step 2 with another alias.

## Usage

Use the alias wherever you would use a host name:

```bash
ssh mycluster-nofa
scp results.tar.gz mycluster-nofa:~/
rsync -av data/ mycluster-nofa:project/data/
```

In VS Code Remote-SSH, pick `mycluster-nofa` from the host list.

## Commands

| Command | Purpose |
|---|---|
| `twofaway.py ensure HOST` | Make sure an authenticated master for HOST is running (called by ssh_config) |
| `twofaway.py askpass PROMPT` | Answer the device-login prompt (called by ssh) |
| `twofaway.py login URL` | Complete a device login for a URL by hand (debugging) |
| `twofaway.py totp` | Print the current TOTP code |

## Troubleshooting

- **Log:** `~/.cache/2faway/2faway.log` (override with `$TWOFAWAY_LOG`). It lists the flow stages that were passed and never contains passwords or codes.
- **Verbose run:** `TWOFAWAY_DEBUG=1` also prints the log lines to stderr.
- **Drop the master:** `ssh -O exit mycluster-nofa`
- **Force a fresh device login:** drop the master, and clear the server's login cache if it has one (for example `ssh mycluster-nofa 'rm ~/.ssh/oidc_session.json'`).
- **"unhandled stage …":** the identity provider uses a flow stage that 2faway does not handle yet. The log shows which one.
- **TOTP rejected:** check the system clock (`timedatectl`) and the seed (`./twofaway.py totp`).

## Security notes

- The credentials file holds your password and your TOTP secret, so it is a full second factor in one file. Keep it `chmod 600`, never commit it (`.gitignore` already excludes `.env`), and only use 2faway on machines you trust.
- The master connection stays open for `ControlPersist`. Anyone who can use your local account can open sessions over it without logging in again. That is true of any ControlMaster setup.
- Check your site's acceptable-use policy before automating the second factor.
