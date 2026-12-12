# VulnWatch

Tool nội bộ: theo dõi lỗ hổng bảo mật của đúng các thư viện và version team đang dùng, rồi báo lên Discord.

- [Trạng thái](#trạng-thái)
- [Chạy nhanh trên máy cá nhân](#chạy-nhanh-trên-máy-cá-nhân)
- [Cài trên VPS bằng Docker](#cài-trên-vps-bằng-docker)
- [Giao diện web](#giao-diện-web)
- [Watchlist](#watchlist)
- [Cấu hình](#cấu-hình)
- [Lệnh](#lệnh)
- [Cách alert hoạt động](#cách-alert-hoạt-động)
- [Vận hành](#vận-hành)
- [Xử lý sự cố](#xử-lý-sự-cố)
- [Phát triển](#phát-triển)

## Trạng thái

| Phase | Nội dung | |
|---|---|---|
| P1 | Watchlist, OSV, SQLite, Discord, baseline | **xong** |
| P2 | Gộp alias, resolved, heartbeat, ping khi nguồn lỗi | **xong** |
| P3 | KEV/EPSS, định tuyến kênh theo mức độ | **xong** |
| UI | Giao diện web (thêm ngoài phạm vi v1) | **xong** |
| P4 | Tầng báo sớm (RSS, CVEList) | chưa |
| P5 | Sonatype Guide | chưa |

Lưu ý: `products` trong watchlist chưa được dùng (chờ P4). `Dockerfile` và `docker-compose.yml` **chưa được build thử lần nào**.

## Chạy nhanh trên máy cá nhân

Cần [uv](https://docs.astral.sh/uv/). Không cần cài Python riêng, uv tự tải Python 3.12. Không cần Docker.

Mọi lệnh chạy trong thư mục dự án.

**1. Cài thư viện**

```bash
uv sync
```

**2. Lấy Discord webhook**

Trong Discord: chuột phải vào kênh → Edit Channel → Integrations → Webhooks → New Webhook → Copy Webhook URL.

**3. Tạo file `.env`**

Copy `.env.example` thành `.env` rồi điền URL:

```
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
```

URL này là mật khẩu để gửi tin vào kênh. Không commit, không dán vào chat.

**4. Tạo watchlist**

```bash
mkdir conf
cp watchlist.example.yml conf/watchlist.yml
```

Sửa `conf/watchlist.yml` theo [hướng dẫn](#watchlist).

**5. Xem thử kết quả, chưa gửi gì**

```bash
uv run vulnwatch --watchlist conf/watchlist.yml scan --once
```

**6. Kiểm tra cấu hình và webhook**

```bash
uv run --env-file .env vulnwatch --watchlist conf/watchlist.yml check-config
uv run --env-file .env vulnwatch test-discord
```

**7. Chạy**

```bash
uv run --env-file .env vulnwatch --watchlist conf/watchlist.yml --config conf/config.yml run
```

Tool quét ngay, sau đó 30 phút một lần. Nó chạy đến khi bạn bấm `Ctrl+C` hoặc tắt máy. `conf/config.yml` không có cũng được.

Các tuỳ chọn `--watchlist`, `--config`, `--db` phải đứng **trước** tên lệnh.

## Cài trên VPS bằng Docker

Cần Docker kèm Compose, và VPS gọi ra được `api.osv.dev` và `discord.com` qua HTTPS. Chỉ cần mở cổng 8080 trong mạng nội bộ nếu dùng giao diện web; không dùng thì bỏ mục `ports` trong `docker-compose.yml`.

**1. Chép mã nguồn lên VPS.** Không chép `.venv/`, `data/`, `.env`.

**2. Tạo cấu hình**

```bash
mkdir -p conf
cp watchlist.example.yml conf/watchlist.yml    # hoặc chép file watchlist đang dùng
sudo chown -R 10001 conf                       # để giao diện web ghi được
cp .env.example .env                           # điền webhook
chmod 600 .env
chmod 755 conf && chmod 644 conf/*.yml
```

**3. Build, kiểm tra, chạy**

```bash
docker compose build
docker compose run --rm vulnwatch check-config
docker compose run --rm vulnwatch test-discord
docker compose up -d
docker compose logs -f
```

DB nằm trong volume `vulnwatch-data`. Đừng chạy `docker compose down -v`: lệnh này xoá volume và tool sẽ gửi lại baseline.

VPS dùng DB mới nên sẽ gửi baseline một lần nữa. Muốn tránh, chép `data/vulnwatch.db` từ máy cũ (đã tắt tool) rồi làm theo mục [khôi phục](#backup-và-khôi-phục).

**Cập nhật phiên bản mới**

```bash
docker compose build && docker compose up -d
```

Schema DB được tự nâng cấp khi khởi động.

## Giao diện web

Dùng để thêm, bỏ thư viện và đổi version; bật tắt KEV, EPSS; quản lý webhook và gửi thử; chọn mức được ping, kênh cho từng mức, chu kỳ quét và giờ heartbeat.

### Mỗi project một kênh

1. Tab **Thông báo** → "Webhook cho project": đặt tên và dán URL. Một webhook dùng chung được cho nhiều project.
2. Tab **Thư viện**: ở góc mỗi project, chọn webhook tại "Gửi tin vào".

| Project | Lỗi gửi vào đâu |
|---|---|
| Chọn webhook riêng | Webhook đó, mọi mức độ. CRITICAL gửi thêm vào kênh CRITICAL chung nếu đã cấu hình |
| Không chọn | Theo bảng "Ping theo mức độ" |

Mức đã tắt ping thì tắt cho mọi project. Heartbeat và lỗi nguồn luôn vào kênh OPS. Đổi kênh không gửi lại tin cũ. Webhook đang được project dùng thì không xoá được; nếu tên trong `watchlist.yml` không còn tồn tại, tin vào kênh mặc định.

Trong `watchlist.yml`, lựa chọn này là trường `channel` của project:

```yaml
projects:
  - name: auction-api
    channel: Team Auction
    packages: [ ... ]
```

**Bật:** thêm vào `.env` rồi khởi động lại.

```
VULNWATCH_UI_PASSWORD=mat-khau-it-nhat-8-ky-tu
```

Mở <http://127.0.0.1:8080>. Trình duyệt hỏi đăng nhập: tên gì cũng được, nhập đúng mật khẩu.

**Cho cả team dùng:** thêm `VULNWATCH_UI_HOST=0.0.0.0` (Docker đã đặt sẵn), rồi mở `http://<ip-máy-chạy>:8080`. Lưu ý:

- Đây là HTTP thường, mật khẩu đi qua mạng không mã hoá. Chỉ dùng trong mạng nội bộ, hoặc đặt sau reverse proxy có TLS. Không mở ra internet.
- Mọi người dùng chung một mật khẩu, nên log không cho biết ai đã sửa.
- Ai có mật khẩu đều đổi được webhook và danh sách theo dõi.

**UI lưu vào đâu**

| Thay đổi | File |
|---|---|
| Thư viện, project | `watchlist.yml` (bản trước đó ở `watchlist.yml.bak`; comment trong file sẽ mất) |
| Nguồn, mức độ, lịch | `config.yml` |
| Webhook | `webhooks.json` cạnh file DB |

Webhook lưu từ UI **được ưu tiên hơn** biến môi trường. Nút "Bỏ giá trị lưu từ UI" để quay về `.env`. File `webhooks.json` chứa bí mật, đừng chia sẻ.

Thay đổi có hiệu lực ở lần quét kế tiếp (riêng chu kỳ quét: trong vòng một phút), không cần restart.

## Watchlist

```yaml
projects:
  - name: auction-api
    packages:
      - { ecosystem: Maven, name: "org.springframework:spring-core", version: "6.1.5" }
      - { ecosystem: npm, name: "lodash", version: "4.17.21" }

products:            # cho tầng báo sớm (chưa hoạt động)
  - vendor: "VMware"
    product: "Spring Framework"
    keywords: ["spring framework", "spring-core"]
    projects: [auction-api]     # tuỳ chọn
```

Quy tắc:

- `ecosystem` viết đúng hoa thường: `Maven`, `npm`, `PyPI`, `Go`, `NuGet`, `crates.io`, `Packagist`, `RubyGems`, `Pub`, `Hex`, `SwiftURL`.
- Maven: `name` có dạng `groupId:artifactId`.
- `version` là một version chính xác, đặt trong dấu nháy. Không dùng `^`, `~`, khoảng version. Go không có chữ `v` ở đầu.
- Tên project không trùng nhau. Một project không khai hai version của cùng một package; hãy tách thành hai project.
- **Tên package gõ sai không báo lỗi**: OSV chỉ trả về rỗng, trông như package an toàn. Kiểm tra bằng `scan --once`.

File được đọc lại trước mỗi lần quét, không cần restart. Sai định dạng lúc khởi động thì tool dừng; sai khi đang chạy thì tool giữ bản hợp lệ gần nhất và báo lên kênh OPS.

### Lấy danh sách thư viện từ project Maven

Version khai trong `pom.xml` thường do BOM quản lý, và phần lớn thư viện được kéo theo gián tiếp. Lấy danh sách thực tế bằng Maven, chạy trong thư mục project cần theo dõi:

```bash
mvn dependency:list -DincludeScope=runtime -DoutputFile=deps.txt
```

Mỗi dòng có dạng `groupId:artifactId:jar:version:scope`, chuyển thành:

```yaml
- { ecosystem: Maven, name: "groupId:artifactId", version: "version" }
```

Nên bỏ thư viện nội bộ (OSV không biết, và tên của chúng sẽ bị gửi ra ngoài) và `spring-boot-devtools`. Với multi-module, dùng `-DoutputFile` kèm `-DappendOutput=true` và đường dẫn tuyệt đối, rồi bỏ dòng trùng.

Việc chuyển đổi hiện làm thủ công hoặc bằng script riêng; tự đọc `pom.xml` nằm ở v2. **Nâng version trong project thì nhớ cập nhật watchlist.**

## VM, server, nginx (gói của hệ điều hành)

Ngoài thư viện (Maven, npm, ...), watchlist nhận cả **gói cài bằng apt/apk/dnf** trên VM, với `ecosystem` gồm bản phát hành:
`Debian:12`, `Debian:13`, `Ubuntu:22.04`, `Ubuntu:24.04`, `Alpine:v3.20`, `AlmaLinux:9`, `Rocky Linux:9`.
Phải ghi đủ bản phát hành (không dùng `Debian` trơn: OSV trả lẫn mọi bản).

```yaml
projects:
  - name: vm-web-01
    packages:
      - {ecosystem: "Debian:12", name: nginx, version: "1.22.1-9"}
      - {ecosystem: "Debian:12", name: openssl, version: "3.0.15-1~deb12u1"}
```

Cách nhanh: tab **Thư viện → Nhập hàng loạt**, dán danh sách `tên version` (mỗi dòng một gói). Trên Debian/Ubuntu:

    dpkg-query -W -f='${source:Package} ${source:Version}\n' | sort -u

Dùng tên **source package** (như lệnh trên), vì OSV khai báo theo source package.

Lưu ý:
- Bản vá của Debian/Ubuntu thường backport, nên so version phải đúng chuỗi version của distro (ví dụ `1.22.1-9+deb12u2`), không phải version upstream.
- Lỗi Debian gắn `unimportant` (Debian không định vá) bị bỏ qua.
- Gói `linux` (kernel) rất nhiều CVE, lần đầu sẽ chậm và ồn; cân nhắc không theo dõi.
- **Không phủ được**: nginx/phần mềm cài từ tarball hoặc repo hãng (vd nginx.org), Windows, thiết bị mạng. OSV không có dữ liệu cho chúng; cần P4 (khớp từ khoá RSS/CVEList, chưa làm).
- Lệnh `dpkg-query` ở trên chưa được chạy thử trên Linux trong quá trình phát triển.

## Cấu hình

### Biến môi trường

| Biến | Bắt buộc | Mặc định | Ý nghĩa |
|---|---|---|---|
| `DISCORD_WEBHOOK_URL` | có | | Kênh mặc định |
| `DISCORD_WEBHOOK_CRITICAL` | không | kênh mặc định | Lỗi CRITICAL |
| `DISCORD_WEBHOOK_OPS` | không | kênh mặc định | Heartbeat, nguồn lỗi, package bị xoá, cấu hình sai |
| `VULNWATCH_UI_PASSWORD` | không | (trống) | Mật khẩu giao diện web. Để trống: giao diện chỉ mở trên máy này (127.0.0.1) và không hỏi mật khẩu; mở ra ngoài (`VULNWATCH_UI_HOST=0.0.0.0`) thì bắt buộc đặt |
| `VULNWATCH_UI_HOST` | không | `127.0.0.1` | `0.0.0.0` để mở cho mạng nội bộ |
| `VULNWATCH_UI_PORT` | không | `8080` | |
| `VULNWATCH_WATCHLIST` | không | `watchlist.yml` | Đường dẫn watchlist |
| `VULNWATCH_CONFIG` | không | `config.yml` | Đường dẫn config |
| `VULNWATCH_DB` | không | `data/vulnwatch.db` | Đường dẫn SQLite |

Trong Docker, ba biến đường dẫn đã được đặt sẵn là `/conf/watchlist.yml`, `/conf/config.yml`, `/data/vulnwatch.db`.

### `conf/config.yml` (tuỳ chọn)

```yaml
schedule:
  confirmed_interval_minutes: 30
  heartbeat_time: "08:30"   # Asia/Ho_Chi_Minh
http:
  timeout_seconds: 30
  retries: 3
sources:          # OSV is always on
  kev: true
  epss: true
severity:
  epss_critical_threshold: 0.5
notify:
  levels: [CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN]   # which levels ping
  routing: { CRITICAL: critical }                  # others go to "default"
```

File được đọc lại khi đang chạy; sai thì giữ bản trước và báo lên kênh OPS.

## Lệnh

| Lệnh | Tác dụng | Cần webhook |
|---|---|---|
| `run` | Chạy scheduler | có |
| `scan --once` | Quét một lần và in kết quả; không gửi, không ghi DB | không |
| `check-config` | Kiểm tra config, watchlist, env | có |
| `test-discord` | Gửi tin thử vào từng kênh | có |
| `healthcheck` | Exit 0 nếu scheduler còn chạy trong 5 phút gần nhất | không |

Mã thoát: `0` thành công, `1` thất bại, `2` cấu hình sai.

Trong Docker: `docker compose exec vulnwatch vulnwatch scan --once`.

## Cách alert hoạt động

| Tình huống | Discord |
|---|---|
| Lần chạy đầu, hoặc package mới thêm | Một tin tổng hợp (baseline), CRITICAL liệt kê ở đầu |
| Có lỗi mới | Ping từng lỗi, vào kênh theo mức độ |
| Lỗi đã báo nay lên CRITICAL hoặc vào KEV | Tin `[UPDATE]` |
| Nâng version hết lỗi, hoặc advisory bị rút | Tin `resolved` |
| Xoá package hoặc project khỏi watchlist | Một dòng ở kênh OPS |
| OSV, KEV, EPSS lỗi | Ping OPS ngay, nhắc mỗi 6 giờ, báo khi phục hồi |
| Hằng ngày lúc 08:30 | `[VulnWatch] daily OK \| N new \| sources: ...` |
| Không có gì mới | Im lặng (trừ heartbeat) |

- Không thấy heartbeat nghĩa là tool đã dừng.
- Nguồn lỗi không bao giờ bị hiểu là "không có lỗ hổng": không baseline, không resolved.
- Tin được xếp hàng trong SQLite và chỉ đánh dấu đã gửi khi Discord xác nhận.
- CRITICAL: nằm trong KEV, hoặc CVSS ≥ 9, hoặc EPSS ≥ ngưỡng (0.5). Còn lại theo CVSS: HIGH ≥ 7, MEDIUM ≥ 4, LOW. Không có CVSS thì dùng nhãn của GHSA, không có nữa thì `UNKNOWN`.
- Mức độ chỉ tăng, không hạ.

## Vận hành

### Xem tool còn sống không

```bash
uv run vulnwatch healthcheck          # local
docker compose ps                     # Docker: cột STATUS có (healthy)
docker compose logs --since 2h
```

Log bình thường mỗi lần quét: `[VulnWatch] OSV: 209 findings, 0 new, 0 updated, 0 resolved, 0 package(s) baselined`.

Docker **không** tự restart container chỉ vì nó `unhealthy`.

### Backup và khôi phục

DB chạy ở chế độ WAL, **không copy riêng file `.db`** khi tool đang chạy.

Backup (local):

```bash
uv run python -c "import sqlite3; s=sqlite3.connect('data/vulnwatch.db'); d=sqlite3.connect('data/backup.db'); s.backup(d); d.close()"
```

Backup (Docker):

```bash
docker compose exec vulnwatch python -c "import sqlite3; s=sqlite3.connect('/data/vulnwatch.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close()"
docker compose cp vulnwatch:/data/backup.db ./vulnwatch-backup.db
```

Khôi phục (Docker):

```bash
docker compose stop vulnwatch
docker compose run --rm --no-deps -u root -v "$PWD/vulnwatch-backup.db:/restore.db:ro" \
  --entrypoint sh vulnwatch -c "rm -f /data/vulnwatch.db-wal /data/vulnwatch.db-shm && cp /restore.db /data/vulnwatch.db && chown vulnwatch /data/vulnwatch.db"
docker compose up -d
```

### Gửi lại baseline từ đầu

Tắt tool, backup, rồi xoá `data/vulnwatch.db` cùng hai file `-wal`, `-shm`. Tool sẽ quên toàn bộ lịch sử đã báo.

### Đổi webhook

Sửa `.env` rồi khởi động lại (`docker compose up -d` với Docker). Tin đang chờ sẽ gửi vào webhook mới.

## Xử lý sự cố

| Triệu chứng | Nguyên nhân và cách xử lý |
|---|---|
| `environment variable DISCORD_WEBHOOK_URL is required` | Chưa có `.env`, hoặc local thiếu `--env-file .env` |
| `watchlist.yml: cannot read file` | Sai đường dẫn; thêm `--watchlist conf/watchlist.yml`. Docker: kiểm tra quyền đọc của `conf/` |
| `configuration error: ... line N` | Sửa đúng dòng được chỉ ra |
| `Discord send failed ... HTTP 404` | Webhook đã bị xoá; tạo cái mới |
| `source OSV failed` | Mất mạng hoặc OSV lỗi. Không mất dữ liệu, lần sau quét lại |
| Package có lỗi mà tool không thấy | Kiểm tra đúng tên, `ecosystem`, version; tra thử trên <https://osv.dev> |
| Chạy rồi mà kênh không có gì | Đã baseline từ trước và chưa có lỗi mới |
| `UnicodeEncodeError` khi chuyển `scan --once` ra file trên Windows | Đặt `PYTHONUTF8=1` (PowerShell: `$env:PYTHONUTF8=1`) |

## Phát triển

```bash
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
uv run pytest -m integration    # gọi OSV thật
```

```
src/vulnwatch/
  cli.py          lệnh
  models.py       model dùng chung
  config/         config, env, đọc YAML kèm số dòng lỗi
  inventory/      nguồn danh sách package
  sources/        adapter lấy lỗ hổng
  matching/       mức độ, quyết định báo gì
  store/          SQLite và migrations/
  notify/         nội dung tin, gửi Discord
  scheduler/      lịch chạy, healthcheck
  web/            giao diện web
```

### Thêm nguồn mới

1. Tạo adapter trong `src/vulnwatch/sources/` theo `VulnerabilitySource` ([base.py](src/vulnwatch/sources/base.py)): `name`, `tier`, `fetch()`.
2. `fetch()` trả về đầy đủ hoặc raise `SourceError`. Không bao giờ trả rỗng khi lỗi.
3. Đăng ký trong `Jobs.confirmed()` ([jobs.py](src/vulnwatch/scheduler/jobs.py)). Lõi hiện chỉ chạy một nguồn tìm lỗ hổng; P5 cần chuyển sang danh sách nguồn.

Nguồn danh sách package mới (ví dụ đọc `pom.xml`): implement `InventoryProvider` trong `src/vulnwatch/inventory/`.

### Đổi schema DB

Thêm file `src/vulnwatch/store/migrations/NNN_ten.sql`. Không sửa file migration đã phát hành.
