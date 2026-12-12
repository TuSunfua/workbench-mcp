# workbench-mcp

MCP server viết bằng Rust, chạy trên máy Linux của bạn, cho AI agent (Claude qua claude.ai / Claude Duet / Claude Code, hoặc Codex, Gemini CLI, Cursor, VS Code…) đọc, tìm, sửa code và chạy lệnh dev trong các thư mục bạn cho phép. Đưa ra Internet bằng **Cloudflare Tunnel**, không mở port nào trên máy.

```
Agent ──HTTPS──> Cloudflare ──tunnel──> cloudflared ──> 127.0.0.1:8787 workbench-mcp ──> thư mục code
```

- **Bảo mật:** OAuth 2.1 tự chứa; bạn duyệt mỗi kết nối bằng mật khẩu + mã TOTP trên trang của chính server. Không có khoá nào đi qua chat.
- **An toàn:** mọi thao tác file nằm trong workspace, chặn `..`, symlink thoát ra ngoài, `.env`, khoá, `.git`; lệnh chạy không qua shell, theo allowlist, có timeout, kill cả process group; mặc định chỉ đọc; có kill switch và audit log.
- **Tiết kiệm token:** đọc theo khoảng dòng, outline, search gom theo file, sửa bằng thay chuỗi hoặc một diff cho nhiều file, output dài chỉ trả đầu + đuôi, mô tả tool ngắn (~7 KB cho 15 tool).
- **Nhanh, nhẹ:** binary ~5 MB, lúc rảnh ~7 MB RAM.

> Chỉ hỗ trợ **Linux** (x86_64, ARM64). Docker trên máy khác vẫn chạy vì container là Linux.

## Mục lục

1. [Bắt đầu nhanh](#1-bắt-đầu-nhanh)
2. [Build và chạy local](#2-build-và-chạy-local)
3. [Chạy nền với systemd](#3-chạy-nền-với-systemd)
4. [Chạy bằng Docker](#4-chạy-bằng-docker)
5. [Cloudflare Tunnel (dashboard)](#5-cloudflare-tunnel-dashboard)
6. [Kết nối agent](#6-kết-nối-agent)
7. [Lệnh quản lý](#7-lệnh-quản-lý)
8. [Công cụ cho agent](#8-công-cụ-cho-agent)
9. [Cấu hình](#9-cấu-hình)
10. [Thiết kế bảo mật](#10-thiết-kế-bảo-mật)
11. [Mô hình mối đe doạ](#11-mô-hình-mối-đe-doạ-đọc-kỹ)
12. [Phát triển](#12-phát-triển)

## 1. Bắt đầu nhanh

```bash
cargo build --release && sudo install -m 755 target/release/workbench-mcp /usr/local/bin/
workbench-mcp init --public-url https://mcp.your-domain.com --workspace ~/code
workbench-mcp serve
```

Rồi tạo tunnel trỏ `mcp.your-domain.com` về `http://localhost:8787` ([mục 5](#5-cloudflare-tunnel-dashboard)) và thêm connector `https://mcp.your-domain.com/mcp` ([mục 6](#6-kết-nối-agent)).

## 2. Build và chạy local

**Cần:** Rust ≥ 1.88 (`curl https://sh.rustup.rs -sSf | sh`), `git`, trình biên dịch C (`sudo apt install build-essential`).

**Build và cài:**

```bash
git clone git@github.com:TuSunfua/workbench-mcp.git
cd workbench-mcp
cargo build --release
sudo install -m 755 target/release/workbench-mcp /usr/local/bin/
```

**Thiết lập lần đầu** (mật khẩu ≥ 12 ký tự, gõ ở terminal, không lưu dạng rõ):

```bash
workbench-mcp init --public-url https://mcp.your-domain.com --workspace ~/code
```

- Lặp `--workspace` để cho nhiều thư mục; mỗi thư mục là một root, tên là tên thư mục.
- Lệnh in secret TOTP: thêm vào app authenticator (Aegis, Google Authenticator, 1Password…).

**Chạy và thử:**

```bash
workbench-mcp check                    # kiểm config, in URL connector, workspace, lệnh, giới hạn
workbench-mcp serve                    # chạy ở terminal này, Ctrl+C để dừng
curl http://127.0.0.1:8787/healthz     # ở terminal khác: in "ok"
```

**File tạo ra:**

| File | Nội dung |
|---|---|
| `~/.config/workbench-mcp/config.toml` | cấu hình, không có bí mật; mẫu đầy đủ ở [`config.example.toml`](config.example.toml) |
| `~/.local/share/workbench-mcp/auth.toml` | hash Argon2id của mật khẩu + secret TOTP (quyền 600) |
| `~/.local/share/workbench-mcp/state.json` | client OAuth và hash của token (lộ file không lộ token dùng được) |
| `~/.local/share/workbench-mcp/audit.log` | ai gọi tool gì, path/lệnh nào; không ghi nội dung file hay token |

Mặc định `mode = "read_only"`. Khi đã yên tâm, đổi thành `read_write` để agent sửa file và chạy lệnh ghi (git add/commit…). Muốn cho `cargo test`, `npm test`… thì bỏ comment rule tương ứng trong config (đọc [mục 11](#11-mô-hình-mối-đe-doạ-đọc-kỹ) trước).

**Cập nhật bản mới:**

```bash
git pull && cargo build --release && sudo install -m 755 target/release/workbench-mcp /usr/local/bin/
```

## 3. Chạy nền với systemd

Unit mẫu [`deploy/workbench-mcp.service`](deploy/workbench-mcp.service) chạy server bằng user của bạn, có sandbox: chỉ ghi được thư mục code và data dir.

```bash
sed "s/YOUR_USER/$USER/g" deploy/workbench-mcp.service | sudo tee /etc/systemd/system/workbench-mcp.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now workbench-mcp
```

Code không nằm ở `~/code` thì sửa dòng `ReadWritePaths=` trong `/etc/systemd/system/workbench-mcp.service` cho khớp workspace (thư mục không có trong dòng này thì chỉ đọc được).

| Việc | Lệnh |
|---|---|
| Xem trạng thái | `systemctl status workbench-mcp` |
| Xem log | `journalctl -u workbench-mcp -f` |
| Khởi động lại (sau khi sửa config hay cập nhật) | `sudo systemctl restart workbench-mcp` |
| Dừng | `sudo systemctl stop workbench-mcp` |
| Tắt chạy cùng máy | `sudo systemctl disable --now workbench-mcp` |

`passwd`, `logout`, `lock`, `unlock`, `memory` chạy được khi server đang chạy, không cần restart.

## 4. Chạy bằng Docker

Cô lập nhất: server chỉ thấy thư mục bạn mount vào `/workspace`. [`docker-compose.yml`](docker-compose.yml) chạy hai container: `workbench` (server) và `cloudflared` (tunnel), dùng chung mạng nên không publish port nào ra máy.

**Lần đầu:**

```bash
mkdir -p data && sudo chown 1000:1000 data          # server chạy bằng uid 1000
nano deploy/docker-config.toml                      # sửa public_url (và mode nếu muốn)
nano .env                                           # 2 dòng bên dưới; .env không được commit
docker compose build
docker compose run --rm --no-deps workbench init    # đặt mật khẩu + TOTP
docker compose up -d
```

Nội dung `.env` (token lấy ở bước 2 của [mục 5](#5-cloudflare-tunnel-dashboard)):

```
WORKSPACE=/home/you/code
TUNNEL_TOKEN=eyJh...
```

Trong route của tunnel, đặt **Service URL** là `http://localhost:8787`.

| Việc | Lệnh |
|---|---|
| Xem log | `docker compose logs -f workbench` |
| Kiểm config | `docker compose run --rm --no-deps workbench check` |
| Lệnh quản lý ([mục 7](#7-lệnh-quản-lý)) | `docker compose run --rm --no-deps workbench <lệnh>`, ví dụ `... workbench lock` |
| Khởi động lại | `docker compose restart workbench` |
| Cập nhật bản mới | `git pull && docker compose up -d --build` |
| Dừng | `docker compose down` |

Lưu ý:
- Image chỉ có `git`. Muốn agent chạy `cargo`, `npm`… trong container thì thêm toolchain vào [`Dockerfile`](Dockerfile).
- Container chạy read-only, bỏ mọi capability, `no-new-privileges`. Workspace mount phải ghi được bởi uid 1000 nếu dùng `read_write`.

## 5. Cloudflare Tunnel (dashboard)

Làm hết trên dashboard Cloudflare, không cần `cloudflared tunnel login` hay file config.

1. **Tạo tunnel:** dashboard Cloudflare → **Networking → Tunnels** → **Create Tunnel** → đặt tên (ví dụ `workbench`) → **Create Tunnel**. (Giao diện Zero Trust cũ: **Networks → Tunnels → Create a tunnel → Cloudflared**.)
2. **Cài connector:** ở **Setup Environment** chọn hệ điều hành.
   - Chạy thẳng trên máy: chép lệnh trong **Install and Run** (dạng `sudo cloudflared service install <token>`) ra terminal. cloudflared chạy nền như một service, tự khởi động cùng máy.
   - Docker: chỉ lấy chuỗi token sau `--token` bỏ vào `TUNNEL_TOKEN` trong `.env` ([mục 4](#4-chạy-bằng-docker)), không chạy lệnh `docker run` của dashboard.
   - Đợi tunnel báo **Healthy** → **Continue**.
3. **Thêm route:** mở tunnel → **Routes** → **Add route** → **Published application**:
   - **Hostname:** subdomain `mcp`, domain của bạn.
   - **Service URL:** `http://localhost:8787`.
   - **Add route**. Cloudflare tự tạo bản ghi DNS.
4. **Thử:** `curl https://mcp.your-domain.com/healthz` in `ok`.

Không đổi gì trong phần cấu hình nâng cao của route: server tự kiểm Host header và chỉ bind `127.0.0.1`.

**Tăng cường (nên làm):**
- **WAF custom rule** (Security → WAF → Custom rules) chặn mọi request không đến từ Anthropic, trừ trang duyệt trình duyệt của bạn mở:
  `(http.host eq "mcp.your-domain.com" and not ip.src in {160.79.104.0/21} and not starts_with(http.request.uri.path, "/authorize"))` → **Block**. `160.79.104.0/21` là dải IP đi ra của Anthropic theo tài liệu connector. Rule này chặn luôn agent chạy trên máy khác (Claude Code, Codex…), nên chỉ bật khi bạn chỉ dùng claude.ai / Claude Duet.
- **Cloudflare Access** chỉ cho path `/authorize` (đăng nhập bằng email của bạn). Đừng đặt Access lên `/mcp`, `/token`, `/register`, `/.well-known/*` vì máy chủ của agent gọi các path đó.
- Nếu bật Bot Fight Mode, kiểm tra nó không chặn request từ Anthropic.

## 6. Kết nối agent

**claude.ai / Claude Duet**
1. **Settings → Connectors** (Claude Duet: **Settings → Plugins**) → **Add custom connector**.
2. URL: `https://mcp.your-domain.com/mcp`. Để trống OAuth Client ID/Secret.
3. **Connect** → trang "Connect to workbench-mcp" của server mở ra → nhập mật khẩu + mã TOTP → **Approve**.

**Claude Code**

```bash
claude mcp add --transport http workbench https://mcp.your-domain.com/mcp
```

Rồi gõ `/mcp` trong Claude Code để đăng nhập.

**Agent khác** (Codex, Gemini CLI, Cursor, VS Code…): thêm server MCP kiểu HTTP với URL trên. Agent chạy trên máy dùng redirect `localhost` nên chạy ngay. Agent dạng web có callback riêng thì thêm đúng URL callback vào `[oauth] allowed_redirect_uris`.

**Ai được kết nối:** chỉ redirect nằm trong `allowed_redirect_uris` (mặc định callback của claude.ai) hoặc `localhost` (nếu `allow_loopback_redirects = true`, mặc định) mới nhận được mã OAuth, rồi bạn vẫn phải duyệt bằng mật khẩu + TOTP. Tên client do app tự khai, không chứng minh được nó là ai. Với `localhost`, mọi chương trình trên máy chạy agent đều nghe được cổng đó, nên trang duyệt sẽ cảnh báo: chỉ bấm Approve khi chính bạn vừa bắt đầu kết nối.

## 7. Lệnh quản lý

| Lệnh | Việc làm |
|---|---|
| `workbench-mcp init` | lần đầu: viết config (`--public-url`, `--workspace`), đặt mật khẩu + TOTP |
| `workbench-mcp serve` | chạy server ở foreground |
| `workbench-mcp check` | kiểm config, in URL connector, workspace, lệnh được phép, giới hạn, trạng thái khoá |
| `workbench-mcp passwd` | đặt mật khẩu mới + secret TOTP mới; server đang chạy dùng ngay ở lần đăng nhập sau |
| `workbench-mcp logout` | đăng xuất mọi agent (thu hồi mọi token); agent phải kết nối lại |
| `workbench-mcp lock` | kill switch: từ chối mọi request và dừng mọi lệnh đang chạy |
| `workbench-mcp unlock` | tắt kill switch |
| `workbench-mcp memory list` | sổ ghi nhớ phiên của từng connector; `memory show <id>`, `memory clear <id>` hoặc `--all` |

Tuỳ chọn chung: `-c, --config <file>` (hoặc biến `WORKBENCH_MCP_CONFIG`). `init` và `passwd` nhận `--password-stdin` (đọc mật khẩu từ stdin) và `--no-totp` (không khuyên dùng). Mọi lệnh có `--help`.

Lộ mật khẩu hay mất điện thoại: `workbench-mcp passwd` rồi `workbench-mcp logout`. Thấy agent làm gì lạ: `workbench-mcp lock`, xem `audit.log`, rồi `unlock`.

## 8. Công cụ cho agent

| Tool | Việc làm | Có ở read_only |
|---|---|---|
| `server_info` | workspace, mode, lệnh được phép, giới hạn | ✓ |
| `agent_context` | file hướng dẫn của agent đang kết nối (CLAUDE.md, AGENTS.md, rules, skills, memory) | ✓ |
| `session_memory` | ghi nhớ các phiên trước của chính connector: `recall`, `get`, `save`, `forget` | ✓ |
| `list_dir` | cây thư mục gọn, có `depth`, `max_entries` | ✓ |
| `outline` | hàm, struct, class, heading… kèm số dòng, cho một file hoặc cả thư mục | ✓ |
| `read_file` | đọc khoảng dòng `offset`/`limit`, dạng `N\|text`; header có `sha256` | ✓ |
| `search` | regex/literal, `glob`, `context`, `files_only` | ✓ |
| `find_files` | tìm path theo glob | ✓ |
| `hash_files` | sha256 + kích thước nhiều file, để so bản sao agent sửa ở nơi khác | ✓ |
| `run_command` | chạy chương trình trong allowlist; lệnh dài chạy nền | ✓ (lệnh `read_only = true`) |
| `read_output` | chờ, dừng hoặc xem tiếp output của một lệnh | ✓ |
| `edit_file` | thay một hay nhiều đoạn chữ chính xác, atomic; `expect_sha256` từ chối file đã đổi | ✗ |
| `apply_patch` | áp unified diff nhiều file (tạo, sửa, xoá, đổi tên), all-or-nothing, `dry_run` | ✗ |
| `write_file` | tạo file; ghi đè chỉ khi `overwrite=true` | ✗ |
| `file_op` | `move` (đổi tên), `copy`, `delete`, `mkdir` cho file và thư mục | ✗ |

Mô tả tool và hướng dẫn gửi cho agent viết bằng tiếng Anh và ngắn nhất có thể, vì agent nhận lại chúng mỗi lượt: `tools/list` khoảng 7 KB cho 15 tool, hướng dẫn 0,5 KB. Test e2e giữ ngân sách này.

### Nhiều workspace

Mọi workspace được đối xử như nhau, không cái nào là mặc định:
- `@tên/đường/dẫn` chọn một workspace; path tuyệt đối nằm trong workspace nào thì thuộc workspace đó.
- Path tương đối (`src/main.rs`) đi tới workspace duy nhất có nó; file mới đi tới workspace có thư mục cha của nó. Có ở nhiều nơi hoặc không rõ thì server trả lỗi kèm danh sách `@a/, @b/` để agent chọn.
- `list_dir`, `search`, `find_files`, `outline`, `agent_context` không truyền path thì bao hết mọi workspace.
- Có nhiều workspace thì kết quả luôn ghi `@tên/...`, nên agent đưa lại path đó là đúng chỗ. Chỉ một workspace thì path ghi gọn, không có `@`.

### Lệnh dài và chạy song song

- Nhiều lệnh chạy cùng lúc (mặc định một lệnh mỗi nhân CPU, 4–16); lệnh dư chờ tối đa 60 s để có chỗ.
- Mỗi lần gọi `run_command` chờ tối đa `command_wait_secs` (50 s). Lệnh xong trước thì trả kết quả luôn. Lệnh lâu hơn thì trả phần output đã có kèm `id`, còn lệnh **vẫn chạy tiếp** ở nền.
- `read_output id=N` chờ tiếp (tối đa 50 s mỗi lần) rồi trả kết quả; `stop=true` dừng lệnh; `offset`/`limit` xem từng đoạn output.
- Vì sao: Cloudflare cắt response sau 100 s và nhiều client MCP bỏ request sau 60 s. Trước đây lệnh build lâu bị giết theo; giờ lệnh chạy tới khi xong hoặc hết `timeout_secs` (mặc định 300 s, tối đa 3 600 s), dù kết nối có rớt.
- Trong lúc chờ, agent gọi tool khác được (nếu client của agent cho gọi song song).

### Khi agent không được chạy một lệnh

Lệnh không có trong allowlist, sai subcommand hay đối số bị chặn thì server trả lỗi kèm lời dặn agent: đừng tìm cách lách, nếu thật cần thì nhờ bạn chạy, chỉ **một lệnh và một dòng lý do**. Bạn tự quyết chạy hay không; muốn agent tự chạy được lần sau thì thêm rule `[[command]]` trong config.

### Đổi tên, di chuyển, xoá

- `apply_patch` hiểu đoạn `rename from`/`rename to` của `git diff -M`: đổi tên thuần chỉ tốn vài dòng, đổi tên kèm sửa thì thêm hunk như thường; vẫn all-or-nothing. Thư mục bị làm rỗng được dọn như git.
- `file_op` làm trực tiếp, kiểm cả nguồn và đích qua workspace và deny list; thư mục chứa `.env`, khoá hay `.git` bị từ chối nguyên khối; không xoá hay move được chính workspace.
- Không ghi đè ngầm: đích đã có thì báo lỗi, trừ khi `overwrite=true` và cả hai là file. Xoá thư mục có nội dung cần `recursive=true`.
- Atomic: move là một lệnh rename không đè (`RENAME_NOREPLACE`); copy thư mục dựng ở chỗ tạm rồi rename vào; xoá thư mục thì rename sang chỗ tạm trước rồi mới xoá.
- Symlink: move/delete tác động lên chính symlink; copy bỏ qua symlink và báo số lượng; bản sao không giữ bit setuid/setgid; file đặc biệt (FIFO, device) không copy.

### Sửa ở nơi khác rồi ghi một lần (`apply_patch`)

Cách tối ưu khi agent có máy riêng (sandbox của claude.ai / Claude Duet, Claude Code cloud…):

1. Agent hỏi `git rev-parse HEAD` và `git diff HEAD` để biết trạng thái máy bạn.
2. Clone repo về sandbox, checkout đúng commit, áp `git diff HEAD`. Không clone được thì đọc file cần sửa bằng `read_file` (header có `sha256`).
3. Sửa, build, chạy test trong sandbox, không đụng máy bạn.
4. Gửi một `git diff` qua `apply_patch` (có thể `dry_run` trước, kèm `expect_sha256`).

Chỉ phần thay đổi đi qua kết nối, lỗi build xảy ra ở sandbox, và context của diff là phép kiểm xung đột: bạn vừa sửa đúng chỗ đó thì hunk không khớp và không file nào bị ghi. Sửa nhỏ một file thì `edit_file` gọn hơn.

### File hướng dẫn của agent (`agent_context`)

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
- **Bạn kiểm soát**: `workbench-mcp memory list` / `memory show <id>` / `memory clear <id>` hoặc `--all` (chạy được khi server đang chạy); agent tự xoá bằng `action="forget"`. `logout` không xoá sổ nhớ.
- Ghi chú là chữ do agent viết; lần sau agent được nhắc kiểm tra lại code trước khi tin. Một agent bị prompt injection có thể ghi chú sai lệch cho chính các phiên sau của nó, nên hãy xem `memory show` nếu thấy lạ.
- Ghi được cả ở chế độ `read_only` vì chỉ ghi vào data dir của server, không đụng workspace. Tắt bằng `[memory] enabled = false`.

## 9. Cấu hình

Config ở `~/.config/workbench-mcp/config.toml`; mọi tuỳ chọn có giải thích trong [`config.example.toml`](config.example.toml). Sửa xong thì chạy `workbench-mcp check` rồi restart server.

| Mục | Dùng để |
|---|---|
| `[server]` | `public_url`, `bind` (mặc định `127.0.0.1:8787`), `data_dir`, `mode` (`read_only` / `read_write`) |
| `[[workspace]]` | mỗi thư mục cho agent làm việc: `name`, `path` |
| `[[command]]` | allowlist lệnh: `program`, `subcommands`, `deny_args`, `read_only`, `timeout_secs`, `env`, `pass_env` |
| `[limits]` | output, timeout, thời gian chờ lệnh, số việc song song, trần RAM… (`0` = tự tính theo máy) |
| `[deny]` | `extra`: thêm glob file agent không được đọc/ghi |
| `[oauth]` | redirect được phép, thời hạn token |
| `[context]` | profile file hướng dẫn cho từng loại agent |
| `[memory]` | bật/tắt và giới hạn `session_memory` |

## 10. Thiết kế bảo mật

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
- stdin đóng, process group riêng. Cả group bị giết khi lệnh xong, khi quá timeout, khi agent gọi `read_output stop=true`, khi bạn chạy `workbench-mcp lock`, và khi server nhận SIGTERM/Ctrl-C. Không còn tiến trình mồ côi. Kết nối bị ngắt giữa chừng (ví dụ Cloudflare cắt sau 100 s) thì lệnh vẫn chạy tiếp tới khi xong hoặc hết timeout, kết quả lấy bằng `read_output`.
- Mỗi lệnh chạy với `nice` 10 (chỉ nhường CPU khi máy đang bận; máy rảnh thì build vẫn dùng hết nhân), không tạo core dump, mỗi file ghi tối đa 16 GB (`RLIMIT_FSIZE`); giới hạn bộ nhớ ảo (`RLIMIT_AS`) có thể bật bằng `command_max_memory_mb`.
- Output giữ tối đa 8 MB/stream; kho output cho `read_output` giữ mọi lệnh đang chạy và tối đa 32 lệnh đã xong, tổng có trần cứng (mặc định RAM/128).

**Tài nguyên** (mọi con số nằm trong mục `[limits]`, xem [`config.example.toml`](config.example.toml); `0` = tự tính theo CPU/RAM của máy, `workbench-mcp check` in giá trị đang dùng)

Mặc định nhắm tới máy làm việc của dev: agent hiếm khi phải phân trang, thử lại hay bị từ chối, còn các trần cứng (RAM, đĩa, thời gian) vẫn chặn được thứ chạy mất kiểm soát.

| Giới hạn | Mặc định | Ví dụ máy 4 nhân, 16 GB |
|---|---|---|
| Output mỗi tool call | 40 000 ký tự (~10k token) | |
| `read_file` | 1 000 dòng nếu không chỉ định, tối đa 5 000 | |
| File đọc/tìm, file ghi, body | 16 MB, 8 MB, 24 MB | |
| Tool call/phút | 600 (`0` = không giới hạn) | |
| Timeout lệnh | 300 s, tối đa 3 600 s | |
| Mỗi lần gọi chờ lệnh | 50 s, sau đó lệnh chạy tiếp ở nền (`command_wait_secs`) | |
| Lệnh song song | 1/nhân, 4–16; dư thì chờ tối đa 60 s | 4 |
| Tool file song song | 4/nhân, 16–64; dư thì xếp hàng | 16 |
| Request HTTP cùng lúc | 2 × (tool + lệnh) + 16; dư thì chờ 10 s rồi mới 503 | 56 |
| Luồng runtime | 1/nhân, 2–8 (blocking pool = tool + 16, luồng rảnh thu sau 30 s) | 4 |
| Kho output (trần RAM) | RAM/128, 64–256 MB | 128 MB |
| `search` / `list_dir` | 60 s mỗi lần duyệt, `search` đọc tối đa 4 GB; `list_dir` dừng đếm ở 100 000 mục | |

Đánh đổi: output mỗi lần lớn hơn thì ít lượt gọi hơn nhưng mỗi lượt tốn token hơn (agent vẫn chọn được `limit`). Xếp hàng thay vì từ chối làm agent chờ thêm một chút nhưng không tốn token thử lại. Trần kho output cao hơn thì `read_output` giữ được nhiều output lớn hơn, đổi lại RAM đỉnh cao hơn khi chạy nhiều lệnh in ra rất nhiều.
- Đĩa: `audit.log` xoay vòng ở 10 MB (tối đa ~20 MB); `state.json` chỉ giữ 8 refresh token đã dùng mỗi kết nối và 10 kết nối mỗi client; bộ nhớ phiên chỉ ghi khi có thay đổi, lần đọc file chỉ được ghi nhận tối đa 1 lần/phút.
- Đo tải (24 search song song + 36 lệnh in 20 MB): search xong trong ~0,53 s (bản giới hạn chặt 1,54 s, bản gốc 0,54 s), RAM đỉnh ~200 MB (bản giới hạn chặt 163 MB, bản gốc 382 MB). Lúc rảnh vẫn ~7 MB, 5 luồng.

## 11. Mô hình mối đe doạ (đọc kỹ)

Chống được:
- Người lạ biết URL: không có token thì chỉ thấy metadata công khai; muốn có token phải qua trang duyệt với mật khẩu + TOTP của bạn.
- Lộ `state.json`/`audit.log`: chỉ có hash, không dùng được.
- Claude (hoặc prompt injection trong code/issue Claude đọc) cố đọc `~/.ssh`, `.env`, file ngoài workspace, ghi đè file, chạy `bash -c`, `curl | sh`, `git -c core.pager=…`, `git diff --no-index /etc/passwd`.
- Token bị đánh cắp: hết hạn sau 1 giờ; refresh token bị dùng lại sẽ huỷ cả family; `logout` và `lock` có hiệu lực ngay.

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

## 12. Phát triển

```bash
cargo test                                   # 51 unit test + 11 e2e
cargo clippy --all-targets -- -D warnings
cargo fmt
RUST_LOG=workbench_mcp=debug workbench-mcp serve
```

CI (GitHub Actions) chạy fmt, clippy và test cho mỗi lần push.

Giao thức: MCP Streamable HTTP, chỉ trả `application/json` (không SSE); `initialize` cấp `Mcp-Session-Id` gắn với client OAuth, `DELETE /mcp` kết thúc phiên; hỗ trợ protocol `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`. Tầng JSON-RPC tự viết (nhỏ, dễ audit) thay vì dùng SDK.
