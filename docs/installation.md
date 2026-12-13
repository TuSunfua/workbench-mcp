# Installation

## Build

Requirements: Rust 1.88 or newer (`curl https://sh.rustup.rs -sSf | sh`), `git`, a C compiler (`sudo apt install build-essential`).

```bash
git clone git@github.com:TuSunfua/workbench-mcp.git
cd workbench-mcp
cargo build --release
sudo install -m 755 target/release/workbench-mcp /usr/local/bin/
```

Update to a new version:

```bash
git pull && cargo build --release && sudo install -m 755 target/release/workbench-mcp /usr/local/bin/
```

Then restart the server (`sudo systemctl restart workbench-mcp` with systemd).

## First setup

```bash
workbench-mcp init --public-url https://workbench.your-domain.com
```

- `init` writes the config with the public URL only; it creates no workspace.
- You type a password of at least 12 characters. Only its Argon2id hash is stored.
- The command prints a small QR code, then the TOTP `secret:` and the `otpauth://` URL. Scan the QR code with your authenticator app (Aegis, Google Authenticator, 1Password…), or add an account by hand and paste the secret. The QR code is drawn black on white in a terminal; piped or with `NO_COLOR`, light squares are blocks, which scans on a dark background. The app then shows the 6-digit code the approval page asks for. If you lose it, `workbench-mcp passwd` makes a new one.

Then create a workspace, name it yourself, and add its projects (folders agents may work in):

```bash
workbench-mcp workspace add personal --mode read_write
workbench-mcp workspace personal project add ~/code/api
workbench-mcp workspace personal project add ~/code/web
```

More in [configuration](configuration.md#editing-from-the-cli). Until a workspace exists the server runs but the approval page has nothing to grant.

Files it creates:

| File | Contents |
|---|---|
| `~/.config/workbench-mcp/config.toml` | configuration, no secrets; every option is in [`config.example.toml`](../config.example.toml) |
| `~/.local/share/workbench-mcp/auth.toml` | password hash and TOTP secret (mode 600) |
| `~/.local/share/workbench-mcp/state.json` | OAuth clients and token hashes (a leaked file gives no usable token) |
| `~/.local/share/workbench-mcp/projects.json` | each workspace's id and recent project changes (paths only) |
| `~/.local/share/workbench-mcp/audit.log` | who called which tool on which path or command; no file contents or tokens |

The default is `mode = "read_only"`. `workbench-mcp workspace <name> set --mode rw` lets agents edit files and run write commands (git add, commit…). Every workspace gets the standard git rules; to allow `cargo test`, `npm test` and the like, `workbench-mcp command add cargo -w <name> --sub test,build,check` ([commands](commands.md)) after reading the [threat model](security.md#threat-model).

## Run locally

```bash
workbench-mcp check                    # validate the config, print the connector URL and limits
workbench-mcp serve                    # run in this terminal, Ctrl+C to stop
curl http://127.0.0.1:8787/healthz     # from another terminal: prints "ok"
```

## Run in the background with systemd

[`deploy/workbench-mcp.service`](../deploy/workbench-mcp.service) runs the server as your user in a sandbox that can only write to your code folder and the data directory.

```bash
sed "s/YOUR_USER/$USER/g" deploy/workbench-mcp.service | sudo tee /etc/systemd/system/workbench-mcp.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now workbench-mcp
```

If your code is not under `~/code`, edit `ReadWritePaths=` in `/etc/systemd/system/workbench-mcp.service` to match your projects. Folders missing from that line are read-only.

| Task | Command |
|---|---|
| Status | `systemctl status workbench-mcp` |
| Logs | `journalctl -u workbench-mcp -f` |
| Restart (after an update, or a change outside workspaces, commands, `[deny]`, `[limits]`) | `sudo systemctl restart workbench-mcp` |
| Stop | `sudo systemctl stop workbench-mcp` |
| Do not start at boot | `sudo systemctl disable --now workbench-mcp` |

`workspace`, `project`, `command`, `passwd`, `connectors`, `lock`, `unlock` and `memory` work while the server runs; no restart needed.

## Run with Docker

The most isolated setup: the server only sees the folder mounted at `/workspace`. [`docker-compose.yml`](../docker-compose.yml) runs two containers, `workbench` (the server) and `cloudflared` (the tunnel), sharing one network namespace, so no port is published on the host.

First run:

```bash
mkdir -p data && sudo chown 1000:1000 data          # the server runs as uid 1000
nano deploy/docker-config.toml                      # set public_url (and mode if you like)
nano .env                                           # the two lines below; .env is git-ignored
docker compose build
docker compose run --rm --no-deps workbench init    # set password and TOTP
docker compose up -d
```

`.env` (the token comes from step 2 of [docs/cloudflare.md](cloudflare.md)):

```
WORKSPACE=/home/you/code
TUNNEL_TOKEN=eyJh...
```

In the tunnel's route, set **Service URL** to `http://localhost:8787`.

| Task | Command |
|---|---|
| Logs | `docker compose logs -f workbench` |
| Check the config | `docker compose run --rm --no-deps workbench check` |
| Any management command | `docker compose run --rm --no-deps workbench <command>`, e.g. `... workbench lock` |
| Restart | `docker compose restart workbench` |
| Update | `git pull && docker compose up -d --build` |
| Stop | `docker compose down` |

Notes:
- The image only has `git`. For `cargo`, `npm` and the like inside the container, add the toolchain to the [`Dockerfile`](../Dockerfile).
- The container runs read-only, with every capability dropped and `no-new-privileges`. For `read_write`, the mounted workspace must be writable by uid 1000.
