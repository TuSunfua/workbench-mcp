# workbench-mcp

MCP server viết bằng Rust, chạy trên máy của bạn, để Claude (claude.ai / Claude Duet, qua **custom connector**) đọc, tìm, sửa code và chạy lệnh dev trong các thư mục bạn cho phép. Đưa ra Internet bằng **Cloudflare Tunnel**, không mở port nào trên máy.

```
Claude (claude.ai) ──HTTPS──> Cloudflare ──tunnel──> cloudflared ──> 127.0.0.1:8787 workbench-mcp ──> ~/code
```

- **Bảo mật**: OAuth 2.1 tự chứa (DCR + PKCE S256, refresh token xoay vòng), bạn duyệt mỗi kết nối bằng mật khẩu + mã TOTP trên trang của chính server. Không có khoá nào đi qua chat.
- **An toàn**: mọi thao tác file bị khoá trong các workspace root, chặn `..` và symlink thoát ra ngoài, ẩn `.env`/khoá/`.git`; lệnh chạy không qua shell, theo allowlist, môi trường sạch, có timeout và kill cả process group; chế độ read-only mặc định; kill switch; audit log.
- **Tiết kiệm token**: đọc theo khoảng dòng, search gom theo file, tree gọn, sửa bằng thay chuỗi (không gửi lại cả file), output lệnh dài chỉ trả đầu + đuôi và có `read_output` để xem tiếp; mọi kết quả có trần `max_output_chars`.
- **Hiệu năng**: Rust + tokio + axum, binary ~5 MB, stateless (không giữ session MCP), tool file chạy trên blocking pool, walker dùng crate `ignore` của ripgrep (tôn trọng `.gitignore`).

## Tool cho Claude

| Tool | Việc làm | Có ở read_only |
|---|---|---|
| `server_info` | roots, mode, lệnh được phép | ✓ |
| `list_dir` | cây thư mục gọn, có `depth`, `max_entries` | ✓ |
| `read_file` | đọc khoảng dòng `offset`/`limit`, dạng `N\|text` | ✓ |
| `search` | regex/literal, `glob`, `context`, `files_only` | ✓ |
| `find_files` | tìm path theo glob | ✓ |
| `run_command` | chạy chương trình trong allowlist (lệnh `read_only = true` ở chế độ read_only) | ✓ (giới hạn) |
| `read_output` | xem tiếp output dài của lệnh trước | ✓ |
| `edit_file` | nhiều thay thế chuỗi chính xác, atomic, all-or-nothing | ✗ |
| `write_file` | tạo file; không ghi đè nếu không có `overwrite=true` | ✗ |

Đường dẫn tương đối tính từ root đầu tiên; root khác dùng `@tên/đường/dẫn`.

## Cài đặt

Cần Rust ≥ 1.80 và `cloudflared`.

```bash
git clone git@github.com:TuSunfua/workbench-mcp.git && cd workbench-mcp
cargo build --release
sudo install -m 755 target/release/workbench-mcp /usr/local/bin/

# Tạo config + mật khẩu chủ + TOTP (mật khẩu ≥ 12 ký tự, nhập ở terminal, không lưu dạng rõ)
workbench-mcp init --public-url https://mcp.your-domain.com --workspace ~/code
# -> quét/nhập secret TOTP vào app authenticator (Aegis, Google Authenticator, 1Password…)

workbench-mcp check     # kiểm tra config, in URL connector
workbench-mcp serve     # chạy (Ctrl+C để dừng)
```

File tạo ra:
- `~/.config/workbench-mcp/config.toml` — cấu hình (không có bí mật). Mẫu đầy đủ: [`config.example.toml`](config.example.toml).
- `~/.local/share/workbench-mcp/auth.toml` (0600) — hash Argon2id của mật khẩu + secret TOTP.
- `~/.local/share/workbench-mcp/state.json` (0600) — client OAuth và **hash SHA-256** của token (lộ file này không lộ token dùng được).
- `~/.local/share/workbench-mcp/audit.log` — JSON lines: ai gọi tool gì, path/lệnh nào, kết quả; không ghi nội dung file hay token.

Mặc định `mode = "read_only"`. Khi đã yên tâm, đổi thành `read_write` để Claude sửa file và chạy các lệnh ghi (git add/commit…). Muốn cho `cargo test`, `npm test`… thì bỏ comment rule tương ứng trong config (đọc mục *Mô hình mối đe doạ* trước).

## Cloudflare Tunnel

```bash
cloudflared tunnel login
cloudflared tunnel create workbench
cloudflared tunnel route dns workbench mcp.your-domain.com
# sửa deploy/cloudflared-config.yml rồi chép vào ~/.cloudflared/config.yml
cloudflared tunnel run workbench
# hoặc chạy nền: sudo cloudflared service install
```

Ingress chỉ cần trỏ `mcp.your-domain.com` → `http://127.0.0.1:8787`. Server chỉ bind loopback và từ chối Host header lạ (chống DNS rebinding).

Tăng cường thêm (tuỳ chọn, nên làm):
- **WAF custom rule** chặn mọi request không đến từ Anthropic, trừ trang duyệt mà trình duyệt của bạn mở:
  `(http.host eq "mcp.your-domain.com" and not ip.src in {160.79.104.0/21} and not starts_with(http.request.uri.path, "/authorize"))` → **Block**.
  `160.79.104.0/21` là dải IP đi ra của Anthropic theo tài liệu connector. Thử kết nối lại sau khi bật rule.
- **Cloudflare Access** chỉ cho path `/authorize` (đăng nhập bằng email của bạn) để trang duyệt có thêm một lớp nữa. Đừng đặt Access lên `/mcp`, `/token`, `/register`, `/.well-known/*` vì máy chủ của Claude gọi các path đó.
- Nếu bật Bot Fight Mode / Super Bot Fight Mode, hãy kiểm tra nó không chặn request từ Anthropic.

## Chạy nền

**systemd**: sửa `YOUR_USER` và đường dẫn trong [`deploy/workbench-mcp.service`](deploy/workbench-mcp.service), rồi
```bash
sudo cp deploy/workbench-mcp.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now workbench-mcp
journalctl -u workbench-mcp -f
```
Unit có sandbox: `ProtectSystem=strict`, `ProtectHome=read-only`, chỉ ghi được workspace + data dir, không capability, `NoNewPrivileges`.

**Docker** (cô lập nhất: server chỉ thấy thư mục mount vào `/workspace`):
```bash
mkdir -p data && sudo chown 1000:1000 data
nano deploy/docker-config.toml   # sửa public_url
printf 'WORKSPACE=/home/you/code\nTUNNEL_TOKEN=...\n' > .env  # token lấy ở Zero Trust > Tunnels (không commit .env)
docker compose build
echo 'mật khẩu dài của bạn' | docker compose run --rm --no-deps -T workbench init --password-stdin
docker compose up -d
```
Trong dashboard tunnel, đặt public hostname `mcp.your-domain.com` → `http://127.0.0.1:8787` (cloudflared dùng chung network namespace với server). Image chỉ có `git`; muốn Claude chạy `cargo`/`npm` trong container thì tự thêm toolchain vào Dockerfile.

## Thêm vào Claude làm custom connector

1. claude.ai → **Settings → Connectors** (trong Claude Duet: **Settings → Plugins**) → **Add custom connector**.
2. URL: `https://mcp.your-domain.com/mcp`. Để trống OAuth Client ID/Secret (server hỗ trợ Dynamic Client Registration).
3. Bấm **Connect** → trình duyệt mở trang "Connect to workbench-mcp" của server bạn → nhập mật khẩu chủ + mã TOTP → **Approve**.
4. Bật connector trong cuộc trò chuyện. Gợi ý cho Claude: "gọi `server_info` trước".

Muốn dùng với **Claude Code** (redirect loopback): đặt `allow_loopback_redirects = true` trong `[oauth]` rồi `claude mcp add --transport http workbench https://mcp.your-domain.com/mcp`.

## Vận hành

```bash
workbench-mcp disable     # kill switch: từ chối mọi request ngay lập tức (không cần restart)
workbench-mcp enable
workbench-mcp revoke-all  # thu hồi mọi token, kể cả khi server đang chạy; Claude sẽ phải kết nối lại
workbench-mcp init --force  # đổi mật khẩu + TOTP
```
Hoặc thủ công: `touch ~/.local/share/workbench-mcp/DISABLED` / `REVOKE`.

## Thiết kế bảo mật

**Xác thực (OAuth 2.1, theo yêu cầu connector của Claude)**
- `401` + `WWW-Authenticate: Bearer resource_metadata=…` → RFC 9728 protected resource metadata → RFC 8414 AS metadata.
- DCR (RFC 7591) chỉ nhận `redirect_uris` nằm trong allowlist (mặc định duy nhất `https://claude.ai/api/mcp/auth_callback`); tối đa 20 client, giới hạn 20 lần đăng ký/giờ. Đăng ký client không cho quyền gì: mỗi kết nối vẫn phải được bạn duyệt.
- Trang duyệt: tham số được giữ phía server (pending id), hiển thị tên client (đã escape) và host redirect, cảnh báo nếu không phải claude.ai. Mật khẩu kiểm bằng Argon2id, TOTP RFC 6238 ±1 bước, **mỗi mã chỉ dùng một lần**. Sai 5 lần/15 phút thì khoá form.
- Code dùng một lần, sống 60 s, buộc PKCE S256, khớp `client_id` + `redirect_uri`, kiểm `resource` (RFC 8707), trả `iss` (RFC 9207).
- Access token 1 giờ, refresh token 30 ngày, **xoay vòng mỗi lần refresh**; dùng lại refresh token cũ ⇒ thu hồi cả "family". Token ngẫu nhiên 256-bit, chỉ lưu hash.
- Header: `Cache-Control: no-store`, CSP `default-src 'none'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`. Kiểm Host và Origin.

**Truy cập file**
- Mọi path được chuẩn hoá `..` rồi `canonicalize` (giải symlink) và phải nằm trong root; file chưa tồn tại thì canonicalize thư mục cha gần nhất.
- Deny list (không phân biệt hoa thường) áp dụng cả cho path yêu cầu lẫn path thật sau khi giải symlink: `.env*`, `.git/`, `.ssh/`, `.aws/`, `.kube/`, `.docker/config.json`, `.netrc`, `.npmrc`, `*.pem`, `*.key`, `id_*`, `*.tfstate`, `credentials*`… Thêm của bạn ở `[deny] extra`.
- Data dir và file config của server luôn bị chặn. Walker không đi theo symlink.
- Ghi file atomic (file tạm + rename, `O_NOFOLLOW`), giữ quyền file cũ.

**Chạy lệnh**
- Không bao giờ dùng shell (không pipe, redirect, `$()`); chương trình được resolve đường dẫn tuyệt đối lúc khởi động.
- Rule: chương trình + subcommand đầu tiên + `deny_args` (vd. git: chặn `-c`, `-C`, `--output`, `--git-dir`, `--work-tree`, `--no-index`, `--ext-diff`, `--upload-pack`, `--no-verify`…). Chế độ read_only chỉ cho rule `read_only = true`.
- Đối số trông như path (tuyệt đối, `~`, có `..`) phải nằm trong workspace; đối số trỏ vào file trong deny list bị chặn.
- Môi trường sạch (`env_clear`): chỉ `PATH`, `HOME`, `LANG`, vài biến tắt màu/pager, cộng `pass_env`/`env` bạn khai báo — biến bí mật của bạn không lọt vào lệnh.
- stdin đóng, process group riêng, timeout giết cả group, tối đa 4 lệnh song song, output giữ tối đa 8 MB/stream.

**Giới hạn khác**: body 4 MB, 240 tool call/phút, output tối đa 24 000 ký tự/lần.

## Mô hình mối đe doạ (đọc kỹ)

Chống được:
- Người lạ biết URL: không có token thì chỉ thấy metadata công khai; muốn có token phải qua trang duyệt với mật khẩu + TOTP của bạn.
- Lộ `state.json`/`audit.log`: chỉ có hash, không dùng được.
- Claude (hoặc prompt injection trong code/issue Claude đọc) cố đọc `~/.ssh`, `.env`, file ngoài workspace, ghi đè file, chạy `bash -c`, `curl | sh`, `git -c core.pager=…`, `git diff --no-index /etc/passwd`.
- Token bị đánh cắp: hết hạn sau 1 giờ; refresh token bị dùng lại sẽ huỷ cả family; `revoke-all` và kill switch có hiệu lực ngay.

Không chống được — hãy tự cân nhắc:
- **Cho phép build tool = cho chạy code tuỳ ý.** `cargo build` chạy `build.rs`, `npm test`/`npm run` chạy script trong `package.json`, `make`, `pytest`, `go test`… đều thực thi code trong repo với quyền user chạy server. Một repo độc hại (hoặc Claude bị prompt injection rồi sửa `build.rs` ở chế độ read_write) có thể đọc mọi thứ user đó đọc được, kể cả file trong deny list. Nếu bật các lệnh này: chạy server bằng **user riêng** hoặc **Docker**, chỉ mount repo cần thiết.
- git hooks (`.git/hooks/*`) chạy khi `git commit` ở repo của bạn; config git của bạn (`core.fsmonitor`, textconv…) vẫn có hiệu lực.
- Deny list chỉ áp dụng cho tool file và đối số lệnh; một chương trình trong allowlist (vd. `cat`, nếu bạn thêm) có thể đọc file theo cách riêng của nó. Đừng thêm chương trình đọc/ghi file tuỳ ý (`cat`, `cp`, `sh`, `python`, `node`, `find -exec`…) trừ khi chấp nhận rủi ro.
- Kiểm tra đối số dạng path là heuristic.
- Race symlink (TOCTOU) đòi hỏi kẻ tấn công đã có quyền ghi vào workspace trên máy bạn.
- Khoá đăng nhập là toàn cục (server một người dùng): kẻ lạ spam mật khẩu sai có thể khoá trang duyệt 15 phút (không vào được). Restart server để mở khoá; WAF/Access ở trên giảm nguy cơ này.
- Ai có mật khẩu + điện thoại TOTP của bạn đều duyệt được kết nối.

## Phát triển

```bash
cargo test                       # 23 unit test + 3 e2e (OAuth đầy đủ + tool + kill switch)
cargo clippy --all-targets -- -D warnings
RUST_LOG=workbench_mcp=debug workbench-mcp serve
```

Giao thức: MCP Streamable HTTP, stateless, chỉ trả `application/json` (không SSE, không `Mcp-Session-Id`); hỗ trợ protocol `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`. Tầng JSON-RPC tự viết (nhỏ, dễ audit) thay vì dùng SDK.
