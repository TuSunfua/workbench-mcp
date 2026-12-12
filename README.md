# workbench-mcp

MCP server viết bằng Rust, chạy trên máy của bạn, để AI agent (Claude qua claude.ai / Claude Duet / Claude Code, hoặc agent khác hỗ trợ MCP + OAuth như Codex, Gemini CLI, Cursor, VS Code Copilot) đọc, tìm, sửa code và chạy lệnh dev trong các thư mục bạn cho phép. Đưa ra Internet bằng **Cloudflare Tunnel**, không mở port nào trên máy.

> **Chỉ hỗ trợ Linux** (x86_64 và ARM64). Code dùng process group, `O_NOFOLLOW` và systemd; build trên macOS/Windows sẽ dừng với lỗi rõ ràng. Docker trên máy khác vẫn chạy được vì container là Linux.

```
Claude (claude.ai) ──HTTPS──> Cloudflare ──tunnel──> cloudflared ──> 127.0.0.1:8787 workbench-mcp ──> ~/code
```

- **Bảo mật**: OAuth 2.1 tự chứa (DCR + PKCE S256, refresh token xoay vòng), bạn duyệt mỗi kết nối bằng mật khẩu + mã TOTP trên trang của chính server. Không có khoá nào đi qua chat.
- **An toàn**: mọi thao tác file bị khoá trong các workspace root, chặn `..` và symlink thoát ra ngoài, ẩn `.env`/khoá/`.git`; lệnh chạy không qua shell, theo allowlist, môi trường sạch, có timeout và kill cả process group; chế độ read-only mặc định; kill switch; audit log.
- **Tiết kiệm token**: đọc theo khoảng dòng, search gom theo file, tree gọn, sửa bằng thay chuỗi hoặc **một unified diff cho nhiều file** (không gửi lại cả file), output lệnh dài chỉ trả đầu + đuôi và có `read_output` để xem tiếp; file kiến thức agent chỉ gửi nguyên văn phần memory/rules, còn skills/agents/commands chỉ liệt kê một dòng; mọi kết quả có trần `max_output_chars`.
- **Hiểu cách bạn làm việc**: `agent_context` nạp CLAUDE.md / AGENTS.md / GEMINI.md / rules / skills / memory của đúng agent đang kết nối, chỉ đọc, đã che chuỗi giống secret.
- **Nhớ phiên làm việc**: mỗi connector có sổ ghi nhớ riêng (`session_memory`): đầu phiên xem lại các phiên trước và việc còn dở, cuối phiên lưu một ghi chú ngắn; server tự ghi file nào đã sửa, lệnh nào đã chạy.
- **Hiệu năng**: Rust + tokio + axum, binary ~5 MB, phiên MCP nhẹ (`Mcp-Session-Id` chỉ để gom tool call, không giữ kết nối), tool file chạy trên blocking pool, walker dùng crate `ignore` của ripgrep (tôn trọng `.gitignore`). Đo trên máy 4 nhân: lúc rảnh ~7 MB RAM, 5 luồng, 10 file descriptor, CPU gần 0.

## Tool cho Claude

| Tool | Việc làm | Có ở read_only |
|---|---|---|
| `agent_context` | file kiến thức của agent đang kết nối (xem bên dưới) | ✓ |
| `session_memory` | ghi nhớ các phiên trước của chính connector này: `recall`, `get`, `save`, `forget` (xem bên dưới) | ✓ |
| `server_info` | roots, mode, lệnh được phép, giới hạn | ✓ |
| `list_dir` | cây thư mục gọn, có `depth`, `max_entries` | ✓ |
| `outline` | danh sách hàm, struct, class, impl, heading… kèm số dòng, cho một file hoặc cả thư mục (`glob` để lọc); agent đọc đúng đoạn cần thay vì cả file | ✓ |
| `read_file` | đọc khoảng dòng `offset`/`limit`, dạng `N\|text`; header có `sha256=` của file | ✓ |
| `hash_files` | sha256 (12 hex) + kích thước nhiều file, để so bản sao trên cloud | ✓ |
| `search` | regex/literal, `glob`, `context`, `files_only` | ✓ |
| `find_files` | tìm path theo glob | ✓ |
| `run_command` | chạy chương trình trong allowlist (lệnh `read_only = true` ở chế độ read_only) | ✓ (giới hạn) |
| `read_output` | xem tiếp output dài của lệnh trước | ✓ |
| `edit_file` | thay một đoạn chữ chính xác (`old_string`/`new_string`) hoặc nhiều đoạn (`edits`), atomic, all-or-nothing; `expect_sha256` từ chối nếu file đã đổi; trả về sha256 mới để sửa tiếp không cần đọc lại | ✗ |
| `apply_patch` | áp unified diff nhiều file (tạo/sửa/xoá/đổi tên), all-or-nothing, `expect_sha256`, `dry_run` | ✗ |
| `write_file` | tạo file; không ghi đè nếu không có `overwrite=true` | ✗ |
| `file_op` | `move` (đổi tên), `copy`, `delete`, `mkdir` cho file và thư mục; không ghi đè nếu không có `overwrite=true` (chỉ với file); xoá thư mục có nội dung cần `recursive=true` | ✗ |

Đường dẫn tương đối tính từ root đầu tiên; root khác dùng `@tên/đường/dẫn`.

`outline` hỗ trợ Rust, Python, JS/TS, Go, Java/Kotlin/C#/Scala, C/C++, Swift, Ruby, PHP, shell, Lua, SQL, Markdown, TOML/INI, YAML, Protobuf (nhận diện theo dòng, không cần parser). Ví dụ `src/config.rs` 31 KB cho outline 1,8 KB.

**Đổi tên, di chuyển, xoá.** `apply_patch` hiểu đoạn `rename from`/`rename to` mà `git diff -M` sinh ra: đổi tên thuần chỉ tốn vài dòng (không gửi lại nội dung), đổi tên kèm sửa thì thêm hunk như bình thường, vẫn all-or-nothing và kiểm `expect_sha256`. Thư mục bị làm rỗng sau khi xoá hay đổi tên sẽ được dọn như git. Ngoài diff, `file_op` làm trực tiếp:

- **Kiểm cả hai đầu:** đường dẫn nguồn và đích đều qua roots và deny list; thư mục được move/copy/delete thì từng mục bên trong cũng được kiểm, nên thư mục chứa `.env`, khoá hay `.git` bị từ chối nguyên khối. Không xoá hay move được chính root.
- **Không ghi đè ngầm:** đích đã tồn tại thì báo lỗi, trừ khi `overwrite=true` và cả hai là file.
- **Thay đổi hiện ra một lần:** move là một lệnh rename (dùng `RENAME_NOREPLACE` nên không đè file vừa xuất hiện); copy thư mục dựng ở chỗ tạm rồi rename vào; xoá thư mục thì rename sang chỗ tạm trước rồi mới xoá.
- **Symlink:** move/delete tác động lên chính symlink, không đụng file đích; copy thư mục bỏ qua symlink và báo số lượng.
- **Giới hạn:** tối đa 1 triệu mục mỗi thao tác thư mục, copy tối đa `search_scan_mb`; mọi thao tác ghi vào audit log.

Mô tả tool và hướng dẫn gửi cho agent viết bằng tiếng Anh, ngắn nhất có thể vì agent nhận lại chúng mỗi lượt: `tools/list` khoảng 6,9 KB cho 15 tool (trước đây 7,5 KB cho 13 tool), hướng dẫn 0,5 KB (trước 0,8 KB). Test e2e giữ ngân sách này.

### File kiến thức của agent (`agent_context`)

Mỗi agent đọc file hướng dẫn ở chỗ khác nhau, nên server có **profile** cho từng agent:

| Profile | File ở home | File trong project |
|---|---|---|
| `claude` | `~/.claude/CLAUDE.md`, `rules/`, `agents/`, `commands/`, `skills/*/SKILL.md`, `output-styles/`, auto-memory `projects/<project>/memory/*.md` | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `.claude/` rules, agents, commands, skills |
| `codex` | `~/.codex/AGENTS.md`, `AGENTS.override.md`, `prompts/*.md` | `AGENTS.override.md`, `AGENTS.md` |
| `gemini` | `~/.gemini/GEMINI.md`, `commands/` | `GEMINI.md`, `AGENTS.md` |
| `cursor` | – | `.cursor/rules/**/*.mdc`, `.cursorrules`, `AGENTS.md` |
| `copilot` | – | `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md`, `AGENTS.md` |
| `windsurf` | – | `.windsurf/rules/`, `.windsurfrules`, `AGENTS.md` |
| `generic` | – | `AGENTS.md` (dùng khi không nhận ra agent) |

- Profile được **tự chọn** theo app đang kết nối (tên client OAuth, `clientInfo.name` lúc `initialize`, host redirect: claude.ai → `claude`), agent có thể truyền `agent="codex"` để đổi.
- File không có `*` (như `CLAUDE.md`) được tìm ở mọi thư mục từ root xuống `path` agent đang làm; truyền `path="services/api"` để lấy cả `services/api/CLAUDE.md`.
- Memory và rules trả nguyên văn; skills/agents/commands và file được `@import` chỉ liệt kê kèm mô tả một dòng, agent gọi `file="..."` khi cần.
- Thêm agent khác hoặc sửa profile trong `[context.profiles.<tên>]` (xem `config.example.toml`).

**Không bao giờ đọc được**: chỉ file `.md`/`.mdc`/`.cursorrules`-kiểu khớp glob của profile mới được trả về, nên `~/.claude/.credentials.json`, `settings.json` (có thể chứa env/secret và hook), `~/.claude.json`, `history`, transcript `*.jsonl`, `~/.codex/auth.json`, `~/.gemini/oauth_creds.json` đều nằm ngoài. File trong workspace vẫn qua deny list. Nội dung trả về được che các chuỗi giống secret (`sk-ant-…`, `ghp_…`, `AKIA…`, private key, `password: …`) — đây là lớp phòng thêm, đừng để secret trong file hướng dẫn.

### Sửa trên cloud rồi ghi một lần (`apply_patch`)

Cách tối ưu khi agent có máy riêng (Claude Duet/claude.ai có sandbox, Claude Code cloud…):

1. Agent hỏi `git rev-parse HEAD` và `git diff HEAD` (lệnh read-only) để biết trạng thái máy bạn.
2. Nếu repo có trên GitHub/GitLab mà agent truy cập được: clone về sandbox, checkout đúng commit đó, áp `git diff HEAD` để khớp thay đổi chưa commit. Nếu không: đọc các file cần sửa bằng `read_file` (header có `sha256`).
3. Sửa, build, chạy test **trong sandbox** — không đụng máy bạn.
4. Gửi **một** `git diff` qua `apply_patch` (có thể `dry_run` trước, kèm `expect_sha256` từ bước 2).

Vì sao: chỉ phần thay đổi đi qua kết nối (rẻ token hơn nhiều so với ghi lại cả file), lỗi build/test xảy ra ở sandbox chứ không ở máy bạn, và dòng context của diff là phép kiểm xung đột tự nhiên: nếu bạn vừa sửa đúng chỗ đó, hunk không khớp và **không file nào bị ghi**. Mọi file được kiểm tra trước, ghi atomic từng file; nếu ghi hỏng giữa chừng thì các file đã ghi được khôi phục. Không hỗ trợ rename (gửi xoá + thêm) và file nhị phân. Sửa nhỏ một file thì `edit_file` vẫn gọn hơn.

### Nhớ các phiên đã làm (`session_memory`)

Mỗi lần agent kết nối (`initialize`) server cấp một `Mcp-Session-Id` gắn với client OAuth đó. Mọi tool call trong phiên được gom lại:

- **Server tự ghi** (agent không cần làm gì): file đã sửa qua `edit_file`/`write_file`/`apply_patch`/`file_op` (chỉ đường dẫn + số lần), lệnh đã chạy dạng `cargo test` (chỉ chương trình + subcommand, không lưu đối số), số tool call. Phiên chỉ đọc không tạo mục nào.
- **Agent ghi**: cuối phiên gọi `session_memory(action="save", title, summary, open, files)`: tiêu đề ≤120 ký tự, tóm tắt ≤2000 ký tự (mục tiêu, đã đổi gì, quyết định), việc còn dở, file chính.
- **Đầu phiên sau**: `session_memory()` trả danh sách một dòng mỗi phiên + việc còn dở, gói trong ~1800 ký tự (`recall_chars`); `path=` để lọc theo thư mục; `action="get", id=N` khi cần chi tiết.

Vì sao tiết kiệm token: không lưu transcript hay nội dung file, chỉ ghi chú agent tự tóm tắt; mặc định chỉ trả danh sách gọn, chi tiết lấy khi cần.

An toàn:
- **Tách biệt**: sổ được chọn từ token OAuth phía server, agent không chọn được sổ của connector khác. `Mcp-Session-Id` của client này gửi kèm token client khác ⇒ `404`. Mặc định `scope = "client"` (mỗi connector một sổ); `scope = "agent"` cho các app cùng profile (vd. Claude Code và claude.ai) dùng chung sổ.
- **Không chứa bí mật**: cắt độ dài, bỏ ký tự điều khiển, che chuỗi giống secret như `agent_context`; không bao giờ lưu nội dung file hay đối số lệnh.
- **Lưu riêng tư**: `data_dir/memory/<hash>.json` quyền 0600 trong thư mục 0700, tên file là hash (không lộ client id), nằm trong data dir nên tool file không đọc được.
- **Có hạn**: tối đa 50 phiên/sổ, xoá phiên không cập nhật sau 90 ngày (cấu hình trong `[memory]`).
- **Bạn kiểm soát**: `workbench-mcp memory list` / `memory show <id>` / `memory clear <id>` hoặc `--all` (chạy được khi server đang chạy); agent tự xoá bằng `action="forget"`. `revoke-all` không xoá sổ nhớ.
- Ghi chú là chữ do agent viết; lần sau agent được nhắc kiểm tra lại code trước khi tin. Một agent bị prompt injection có thể ghi chú sai lệch cho chính các phiên sau của nó, nên hãy xem `memory show` nếu thấy lạ.
- Ghi được cả ở chế độ `read_only` vì chỉ ghi vào data dir của server, không đụng workspace. Tắt bằng `[memory] enabled = false`.

## Cài đặt

Cần Rust ≥ 1.88 và `cloudflared`.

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

## Thêm làm connector

1. claude.ai → **Settings → Connectors** (trong Claude Duet: **Settings → Plugins**) → **Add custom connector**.
2. URL: `https://mcp.your-domain.com/mcp`. Để trống OAuth Client ID/Secret (server hỗ trợ Dynamic Client Registration).
3. Bấm **Connect** → trình duyệt mở trang "Connect to workbench-mcp" của server bạn → nhập mật khẩu chủ + mã TOTP → **Approve**.
4. Bật connector trong cuộc trò chuyện. Gợi ý cho Claude: "gọi `server_info` trước".

**Claude Code**: `claude mcp add --transport http workbench https://mcp.your-domain.com/mcp`, rồi `/mcp` để đăng nhập (Claude Code dùng Client ID Metadata Document và redirect `http://localhost:<port>/callback`, server hỗ trợ cả hai).

**Agent khác** (Codex, Gemini CLI, Cursor, VS Code…): thêm server MCP HTTP với URL trên theo hướng dẫn của agent đó. Agent chạy trên máy bạn dùng redirect loopback nên chạy ngay (`allow_loopback_redirects = true` mặc định). Agent dạng web có callback riêng thì thêm đúng URL callback đó vào `[oauth] allowed_redirect_uris`.

**Ai được kết nối**: chỉ redirect URI nằm trong `allowed_redirect_uris` (mặc định `https://claude.ai/api/mcp/auth_callback`) hoặc loopback (nếu bật) mới nhận được mã OAuth, nên web app lạ không thể lấy token kể cả khi lừa bạn mở trang duyệt. Muốn chỉ cho claude.ai/Claude Duet: đặt `allow_loopback_redirects = false`. Lưu ý trung thực: tên/ID client do app tự khai, không chứng minh được nó là ai; lớp bảo vệ thật là redirect URI + mật khẩu + TOTP của bạn ở mỗi lần kết nối. Với loopback, bất kỳ chương trình nào trên máy đang chạy agent đều có thể nghe cổng localhost, nên trang duyệt sẽ cảnh báo — chỉ bấm Approve khi chính bạn vừa khởi động kết nối.

## Vận hành

```bash
workbench-mcp disable     # kill switch: từ chối mọi request ngay lập tức (không cần restart)
workbench-mcp enable
workbench-mcp revoke-all  # thu hồi mọi token, kể cả khi server đang chạy; Claude sẽ phải kết nối lại
workbench-mcp init --force  # đổi mật khẩu + TOTP
workbench-mcp memory list   # sổ nhớ phiên của từng connector; memory show <id>, memory clear <id>|--all
```
Hoặc thủ công: `touch ~/.local/share/workbench-mcp/DISABLED` / `REVOKE`.

## Thiết kế bảo mật

**Xác thực (OAuth 2.1, theo yêu cầu connector của Claude)**
- `401` + `WWW-Authenticate: Bearer resource_metadata=…` → RFC 9728 protected resource metadata → RFC 8414 AS metadata.
- DCR (RFC 7591) và Client ID Metadata Document (client_id là URL https, như Claude Code) đều chỉ nhận redirect nằm trong allowlist hoặc loopback (`http://localhost|127.0.0.1:<cổng bất kỳ>`, khớp cùng path); tối đa 20 client, giới hạn 20 lần đăng ký/giờ. Server không tải metadata document về (không cần mạng ra ngoài); redirect mới là thứ quyết định mã đi đâu. Client CIMD chỉ được lưu khi bạn bấm Approve (mở trang duyệt không ghi gì), kèm redirect bạn đã duyệt. Đổi allowlist sau này thì client cũ (cả DCR lẫn CIMD) không refresh được nữa. Đăng ký client không cho quyền gì: mỗi kết nối vẫn phải được bạn duyệt.
- Trang duyệt: tham số được giữ phía server (pending id), hiển thị tên client (đã escape, ghi rõ là tự khai) và host redirect, cảnh báo khi là app local (loopback). Mật khẩu kiểm bằng Argon2id, TOTP RFC 6238 ±1 bước, **mỗi mã chỉ dùng một lần** (mã chỉ bị "dùng" khi mật khẩu cũng đúng, nên gõ sai mật khẩu vẫn thử lại được với cùng mã). Sai 5 lần/15 phút thì khoá form. Tối đa 1000 trang duyệt đang mở; quá thì bỏ cái cũ nhất, không xoá hết.
- Code dùng một lần, sống 60 s, buộc PKCE S256 (challenge phải là 43 ký tự base64url), khớp `client_id` + `redirect_uri`, kiểm `resource` (RFC 8707), trả `iss` (RFC 9207).
- Access token 1 giờ, refresh token 30 ngày, **xoay vòng mỗi lần refresh**; dùng lại refresh token cũ ⇒ thu hồi cả "family". Token ngẫu nhiên 256-bit, chỉ lưu hash.
- Header: `Cache-Control: no-store`, CSP `default-src 'none'`, `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, `no-referrer`. Kiểm Host và Origin.

**Truy cập file**
- Mọi path được chuẩn hoá `..` rồi `canonicalize` (giải symlink) và phải nằm trong root; file chưa tồn tại thì canonicalize thư mục cha gần nhất.
- Deny list (không phân biệt hoa thường) áp dụng cả cho path yêu cầu lẫn path thật sau khi giải symlink: `.env*`, `.git/`, `.ssh/`, `.aws/`, `.kube/`, `.docker/config.json`, `.netrc`, `.npmrc`, `*.pem`, `*.key`, `id_*`, `*.tfstate`, `credentials*`… Thêm của bạn ở `[deny] extra`.
- Deny list mặc định cũng chặn state của agent nếu workspace chứa home: `.claude.json`, `.claude/.credentials.json`, `.claude/settings.local.json`, `*.jsonl` trong `.claude/` và `.codex/`, `.codex/auth.json`, `.gemini/oauth_creds.json`.
- Data dir và file config của server luôn bị chặn. Walker không đi theo symlink.
- Ghi file atomic (file tạm + rename, `O_NOFOLLOW`), giữ quyền file cũ nhưng bỏ bit setuid/setgid/sticky.
- `read_file` chỉ đọc file thường (FIFO, device, socket bị từ chối ngay, không treo), và đọc file một lần duy nhất.

**Chạy lệnh**
- Không bao giờ dùng shell (không pipe, redirect, `$()`); chương trình được resolve đường dẫn tuyệt đối lúc khởi động.
- Rule: chương trình + subcommand đầu tiên + `deny_args` (vd. git: chặn `--output`, `--git-dir`, `--work-tree`, `--no-index`, `--ext-diff`, `--textconv`, `--upload-pack`, `grep -O`, `--no-verify`, và `commit -n`). Tuỳ chọn toàn cục của git (`-c`, `-C`, `--git-dir`…) chỉ có tác dụng trước subcommand, mà subcommand luôn phải đứng đầu, nên chúng không lọt được; nhờ vậy `log -c`, `diff -C`, `switch -c`, `commit -C`, `add -n` vẫn dùng bình thường. `deny_args` khớp mọi cách viết mà git chấp nhận: viết tắt (`--no-veri`), `--opt=giá trị`, giá trị dính liền và cờ gộp (`-qan`); `value_flags` khai báo cờ ngắn nhận giá trị nên `-mnew` được hiểu là `-m new`. Chế độ read_only chỉ cho rule `read_only = true`.
- Rule git mặc định (cho config mới tạo bằng `init`): đọc `status diff log show blame ls-files ls-tree rev-parse rev-list merge-base describe shortlog show-ref for-each-ref cat-file grep`; ghi `add commit restore switch checkout stash branch mv rm reset tag merge cherry-pick revert`. Không có `push`, `fetch`, `rebase`, `config`.
- Đối số trông như path (tuyệt đối, `~`, có `..`) phải nằm trong workspace; đối số trỏ vào file trong deny list bị chặn.
- Môi trường sạch (`env_clear`): chỉ `PATH`, `HOME`, `LANG`, vài biến tắt màu/pager, cộng `pass_env`/`env` bạn khai báo — biến bí mật của bạn không lọt vào lệnh.
- stdin đóng, process group riêng. Cả group bị giết khi lệnh xong, khi quá timeout, khi client ngắt kết nối giữa chừng, và khi server nhận SIGTERM/Ctrl-C (server thoát ngay, không chờ lệnh). Không còn tiến trình mồ côi.
- Mỗi lệnh chạy với `nice` 10 (chỉ nhường CPU khi máy đang bận; máy rảnh thì build vẫn dùng hết nhân), không tạo core dump, mỗi file ghi tối đa 16 GB (`RLIMIT_FSIZE`); giới hạn bộ nhớ ảo (`RLIMIT_AS`) có thể bật bằng `command_max_memory_mb`.
- Output giữ tối đa 8 MB/stream; kho output cho `read_output` giữ tối đa 32 lần chạy, tổng có trần cứng (mặc định RAM/128).

**Tài nguyên** (mọi con số nằm trong mục `[limits]`, xem [`config.example.toml`](config.example.toml); `0` = tự tính theo CPU/RAM của máy, `workbench-mcp check` in giá trị đang dùng)

Mặc định nhắm tới máy làm việc của dev: agent hiếm khi phải phân trang, thử lại hay bị từ chối, còn các trần cứng (RAM, đĩa, thời gian) vẫn chặn được thứ chạy mất kiểm soát.

| Giới hạn | Mặc định | Ví dụ máy 4 nhân, 16 GB |
|---|---|---|
| Output mỗi tool call | 40 000 ký tự (~10k token) | |
| `read_file` | 1 000 dòng nếu không chỉ định, tối đa 5 000 | |
| File đọc/tìm, file ghi, body | 16 MB, 8 MB, 24 MB | |
| Tool call/phút | 600 (`0` = không giới hạn) | |
| Timeout lệnh | 300 s, tối đa 3 600 s | |
| Lệnh song song | 1/nhân, 4–16; dư thì chờ tối đa 60 s | 4 |
| Tool file song song | 4/nhân, 16–64; dư thì xếp hàng | 16 |
| Request HTTP cùng lúc | 2 × (tool + lệnh) + 16; dư thì chờ 10 s rồi mới 503 | 56 |
| Luồng runtime | 1/nhân, 2–8 (blocking pool = tool + 16, luồng rảnh thu sau 30 s) | 4 |
| Kho output (trần RAM) | RAM/128, 64–256 MB | 128 MB |
| `search` / `list_dir` | 60 s mỗi lần duyệt, `search` đọc tối đa 4 GB; `list_dir` dừng đếm ở 100 000 mục | |

Đánh đổi: output mỗi lần lớn hơn thì ít lượt gọi hơn nhưng mỗi lượt tốn token hơn (agent vẫn chọn được `limit`). Xếp hàng thay vì từ chối làm agent chờ thêm một chút nhưng không tốn token thử lại. Trần kho output cao hơn thì `read_output` giữ được nhiều output lớn hơn, đổi lại RAM đỉnh cao hơn khi chạy nhiều lệnh in ra rất nhiều.
- Đĩa: `audit.log` xoay vòng ở 10 MB (tối đa ~20 MB); `state.json` chỉ giữ 8 refresh token đã dùng mỗi kết nối và 10 kết nối mỗi client; bộ nhớ phiên chỉ ghi khi có thay đổi, lần đọc file chỉ được ghi nhận tối đa 1 lần/phút.
- Đo tải (24 search song song + 36 lệnh in 20 MB): search xong trong ~0,53 s (bản giới hạn chặt 1,54 s, bản gốc 0,54 s), RAM đỉnh ~200 MB (bản giới hạn chặt 163 MB, bản gốc 382 MB). Lúc rảnh vẫn ~7 MB, 5 luồng.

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
- `agent_context` gửi nội dung file hướng dẫn của bạn cho agent; việc che secret dựa trên mẫu, không bắt được mọi thứ.
- Agent cũng có thể đọc mọi file `.md` trong workspace qua `read_file`; profile chỉ quyết định cái gì được gửi sẵn.
- `session_memory` lưu chữ do agent viết; che secret dựa trên mẫu. Ai đọc được data dir của bạn sẽ thấy tóm tắt các phiên và đường dẫn file đã sửa.
- Race symlink (TOCTOU) đòi hỏi kẻ tấn công đã có quyền ghi vào workspace trên máy bạn.
- Khoá đăng nhập là toàn cục (server một người dùng): kẻ lạ spam mật khẩu sai có thể khoá trang duyệt 15 phút (không vào được). Restart server để mở khoá; WAF/Access ở trên giảm nguy cơ này.
- Ai có mật khẩu + điện thoại TOTP của bạn đều duyệt được kết nối.
- Trạng thái "mã TOTP đã dùng" chỉ giữ trong RAM: restart server trong vòng ~90 giây thì một mã vừa dùng có thể dùng lại (vẫn cần đúng mật khẩu).
- `/authorize` không cần đăng nhập; spam liên tục có thể đẩy trang duyệt của bạn ra (giới hạn 1000). Bật rate limit của Cloudflare cho `/authorize` và `/token` nếu lo.

## Phát triển

```bash
cargo test                       # 50 unit test + 10 e2e (OAuth, CIMD, agent_context, apply_patch, đổi tên/file_op, session_memory, file đặc biệt, dọn tiến trình, kill switch)
cargo clippy --all-targets -- -D warnings
RUST_LOG=workbench_mcp=debug workbench-mcp serve
```

Giao thức: MCP Streamable HTTP, chỉ trả `application/json` (không SSE); `initialize` cấp `Mcp-Session-Id` gắn với client OAuth, `DELETE /mcp` kết thúc phiên, request không có session id vẫn được phục vụ; id lạ sau khi restart được nhận lại cho đúng client đó; hỗ trợ protocol `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`. Tầng JSON-RPC tự viết (nhỏ, dễ audit) thay vì dùng SDK.
