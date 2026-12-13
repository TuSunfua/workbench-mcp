# Cloudflare Tunnel (dashboard)

Everything is done in the Cloudflare dashboard; no `cloudflared tunnel login` or config file is needed.

1. **Create the tunnel:** Cloudflare dashboard → **Networking → Tunnels** → **Create Tunnel** → name it (e.g. `workbench`) → **Create Tunnel**. (Older Zero Trust dashboard: **Networks → Tunnels → Create a tunnel → Cloudflared**.)
2. **Install the connector:** under **Setup Environment**, pick your OS.
   - On the machine itself: run the **Install and Run** command (`sudo cloudflared service install <token>`). cloudflared then runs as a service and starts at boot.
   - With Docker: copy only the token after `--token` into `TUNNEL_TOKEN` in `.env` ([installation](installation.md#run-with-docker)); do not run the dashboard's `docker run` command.
   - Wait until the tunnel shows **Healthy**, then **Continue**.
3. **Add a route:** open the tunnel → **Routes** → **Add route** → **Published application**:
   - **Hostname:** subdomain `mcp`, your domain.
   - **Service URL:** `http://localhost:8787`.
   - **Add route**. Cloudflare creates the DNS record.
4. **Test:** `curl https://mcp.your-domain.com/healthz` prints `ok`.

Leave the route's advanced settings alone: the server checks the Host header and only binds `127.0.0.1`. `public_url` in the config must be exactly `https://` plus the route's hostname.

## Hardening (recommended)

- **WAF custom rule** (Security → WAF → Custom rules) blocking everything not from Anthropic, except the approval page your browser opens:
  `(http.host eq "mcp.your-domain.com" and not ip.src in {160.79.104.0/21} and not starts_with(http.request.uri.path, "/authorize"))` → **Block**. `160.79.104.0/21` is Anthropic's outbound range per the connector docs. This also blocks agents running on other machines (Claude Code, Codex…), so only enable it if you use claude.ai or Claude Duet alone.
- **Cloudflare Access** on `/authorize` only (sign in with your email). Do not put Access on `/mcp`, `/token`, `/register` or `/.well-known/*`: the agent's servers call those.
- With Bot Fight Mode on, make sure it does not block Anthropic's requests.
- A Cloudflare rate limit on `/authorize` and `/token` limits login spam.
