"""Server-rendered HTML. Every value from files or requests goes through esc()."""

from collections.abc import Sequence
from html import escape

from vulnwatch.config import Settings
from vulnwatch.config.settings import LEVELS
from vulnwatch.models import DISTRO_EXAMPLES, ECOSYSTEMS, PackageRef, Project, Watchlist
from vulnwatch.web.editor import WebhookStatus
from vulnwatch.web.style import SCRIPT, STYLE

TABS = {"packages": "Thư viện", "sources": "Nguồn", "notify": "Thông báo"}
_SUBTITLES = {
    "packages": "Phần mềm và version đang được theo dõi, nhóm theo project.",
    "sources": "Chọn nơi lấy dữ liệu lỗ hổng và cách đánh giá mức độ.",
    "notify": "Webhook Discord, mức độ cần ping và lịch quét.",
}
_LOGO = (
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" '
    'stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8'
    '-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>'
)
_CHANNELS = {"default": "Mặc định", "critical": "CRITICAL", "ops": "Vận hành (OPS)"}
_PURPOSE = {
    "default": "Nhận tin của project chưa chọn webhook riêng.",
    "critical": "Nhận thêm mọi lỗi CRITICAL. Chưa cấu hình thì dùng kênh mặc định.",
    "ops": "Heartbeat, nguồn lỗi, cấu hình sai. Chưa cấu hình thì dùng kênh mặc định.",
}


def esc(value: object) -> str:
    return escape(str(value), quote=True)


def layout(tab: str, body: str, *, nonce: str, message: str = "", error: str = "") -> str:
    nav = "".join(
        f'<a href="/?tab={key}"{" class=on" if key == tab else ""}>{label}</a>'
        for key, label in TABS.items()
    )
    notice = f'<div class="notice ok">{esc(message)}</div>' if message else ""
    notice += f'<div class="notice bad">{esc(error)}</div>' if error else ""
    return (
        '<!doctype html><html lang="vi"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>VulnWatch · {TABS[tab]}</title><style>{STYLE}</style></head><body>"
        f'<header><div class="wrap"><div class="brand"><span class="logo">{_LOGO}</span>'
        "<div><strong>VulnWatch</strong><small>Theo dõi lỗ hổng phần mềm</small></div></div>"
        f'<nav>{nav}</nav></div></header><main class="wrap">'
        f'<h1 class="page-title">{TABS[tab]}</h1><p class="page-sub">{_SUBTITLES[tab]}</p>'
        f"{notice}{body}</main>"
        f'<script nonce="{nonce}">{SCRIPT}</script></body></html>'
    )


def _hidden(token: str, action: str, **fields: str) -> str:
    values = {"token": token, "action": action, **fields}
    return "".join(f'<input type="hidden" name="{k}" value="{esc(v)}">' for k, v in values.items())


def _form(token: str, action: str, content: str, css: str = "row", **fields: str) -> str:
    return (
        f'<form method="post" action="/" class="{css}">{_hidden(token, action, **fields)}'
        f"{content}</form>"
    )


def _ecosystem_input() -> str:
    """Free text with suggestions: OS releases ("Debian:12") are too many for a fixed list."""
    return (
        '<input name="ecosystem" list="ecosystems" required class="eco" '
        'placeholder="bấm để chọn: Maven, npm, Debian:12...">'
    )


# Hints only (source package names on Debian/Ubuntu); any other name can still be typed.
SOFTWARE = (
    "nginx",
    "apache2",
    "httpd",
    "openssl",
    "openssh",
    "curl",
    "sudo",
    "haproxy",
    "redis",
    "bind9",
    "squid",
    "samba",
    "git",
    "postfix",
    "exim4",
    "dovecot",
    "glibc",
    "systemd",
    "bash",
)


def _datalists(projects: Sequence[str]) -> str:
    options = "".join(f'<option value="{esc(e)}">' for e in (*ECOSYSTEMS, *DISTRO_EXAMPLES))
    names = "".join(f'<option value="{esc(p)}">' for p in projects)
    software = "".join(f'<option value="{s}">' for s in SOFTWARE)
    return (
        f'<datalist id="ecosystems">{options}</datalist><datalist id="projects">{names}</datalist>'
        f'<datalist id="software">{software}</datalist>'
    )


_DPKG = "dpkg-query -W -f='${source:Package} ${source:Version}\\n' | sort -u"


def _import_card(token: str) -> str:
    form = _form(
        token,
        "import_packages",
        '<input name="project" list="projects" required placeholder="project (mới hoặc có sẵn)">'
        + _ecosystem_input()
        + '<textarea name="text" required rows="8" placeholder="mỗi dòng: tên version"></textarea>'
        "<button>Nhập</button>",
        css="stack",
    )
    return (
        '<section class="card"><details><summary>Nhập hàng loạt (VM, server)</summary>'
        '<p class="muted">Dán danh sách gói đã cài, mỗi dòng <code>tên version</code>. '
        "Thư viện đã có thì cập nhật version, không bỏ thư viện nào. Với Debian/Ubuntu, "
        f"chạy trên máy đó: <code>{esc(_DPKG)}</code></p>{form}</details></section>"
    )


def _package_inputs() -> str:
    return (
        _ecosystem_input() + '<input name="name" list="software" required class="grow" '
        'placeholder="chọn hoặc gõ: nginx, openssl, groupId:artifactId...">'
        '<input name="version" required class="ver" placeholder="version">'
    )


def _name_cell(name: str) -> str:
    group, separator, artifact = name.rpartition(":")
    if not separator:
        return f"<b>{esc(name)}</b>"
    return f'<span class="muted">{esc(group)}:</span><b>{esc(artifact)}</b>'


def _package_row(project: str, package: PackageRef, token: str) -> str:
    key = {"project": project, "ecosystem": package.ecosystem, "name": package.name}
    save = _form(
        token,
        "set_version",
        f'<input name="version" class="ver" required value="{esc(package.version)}" '
        'data-version><button class="ghost">Lưu</button>',
        **key,
    )
    question = esc(f"Bỏ {package.name}?")
    remove = _form(
        token,
        "remove_package",
        f'<button class="ghost danger" data-confirm="{question}">Bỏ</button>',
        **key,
    )
    return (
        f'<tr data-name="{esc(package.name.lower())}">'
        f'<td><span class="badge">{esc(package.ecosystem)}</span></td>'
        f'<td class="name">{_name_cell(package.name)}</td>'
        f"<td>{save}</td><td class=end>{remove}</td></tr>"
    )


def _option(value: str, label: str, *, selected: bool) -> str:
    state = " selected" if selected else ""
    return f'<option value="{esc(value)}"{state}>{esc(label)}</option>'


def _channel_select(project: Project, webhooks: Sequence[str], token: str) -> str:
    chosen = project.channel or ""
    names = list(webhooks)
    options = [("", "Mặc định (theo mức độ)"), *((n, n) for n in names)]
    if chosen and chosen not in names:
        options.append((chosen, f"{chosen} (không còn, đang gửi vào mặc định)"))
    rendered = "".join(_option(value, label, selected=value == chosen) for value, label in options)
    return _form(
        token,
        "set_project_channel",
        '<label class="muted">Gửi tin vào</label>'
        f'<select name="channel" data-autosubmit>{rendered}</select>'
        '<noscript><button class="ghost">Lưu</button></noscript>',
        project=project.name,
    )


def _project_card(project: Project, webhooks: Sequence[str], token: str) -> str:
    add = _form(
        token,
        "add_package",
        _package_inputs() + "<button>Thêm</button>",
        project=project.name,
    )
    rows = "".join(_package_row(project.name, p, token) for p in project.packages)
    question = esc(f"Xoá cả project {project.name}?")
    drop = _form(
        token,
        "remove_project",
        f'<button class="ghost danger" data-confirm="{question}">Xoá project</button>',
        project=project.name,
    )
    return (
        '<section class="card"><div class="head">'
        f'<h2>{esc(project.name)} <span class="count">{len(project.packages)}</span></h2>'
        f"{_channel_select(project, webhooks, token)}</div>"
        f"<details><summary>＋ Thêm thư viện / phần mềm (nginx...)</summary>{add}</details>"
        f"<details{' open' if len(project.packages) <= 15 else ''}>"
        f"<summary>Danh sách {len(project.packages)} thư viện</summary>"
        '<div class="scroll"><table><thead><tr><th>Hệ</th><th>Thư viện</th><th>Version</th>'
        f"<th></th></tr></thead><tbody>{rows}</tbody></table></div></details>"
        f'<div class="foot">{drop}</div></section>'
    )


def _labelled(label: str, name: str, options: str) -> str:
    return f'<label>{label}<select name="{name}">{options}</select></label>'


def _quick_card(projects: Sequence[Project], token: str) -> str:
    """Pick-from-a-list form for the common case: a server package such as nginx."""
    if not projects:
        return ""

    def options(values: Sequence[str]) -> str:
        return "".join(f'<option value="{esc(v)}">{esc(v)}</option>' for v in values)

    form = _form(
        token,
        "add_package",
        _labelled("Project", "project", options([p.name for p in projects]))
        + _labelled("Phần mềm", "name", options(SOFTWARE))
        + _labelled("Hệ điều hành", "ecosystem", options(DISTRO_EXAMPLES))
        + '<label>Version<input name="version" required class="ver" placeholder="vd 1.22.1-9">'
        "</label><button>Thêm</button>",
        css="quick",
    )
    return (
        '<section class="card"><h2>Thêm nhanh phần mềm trên server</h2>'
        '<p class="muted">Chọn nginx, openssl... và hệ điều hành của máy, rồi nhập version. '
        f"Tên khác: dùng khung Nhập hàng loạt bên dưới.</p>{form}</section>"
    )


def _stat(value: object, label: str) -> str:
    return f'<div class="stat"><b>{esc(value)}</b><span>{label}</span></div>'


def packages_page(watchlist: Watchlist, webhooks: Sequence[str], token: str) -> str:
    total = sum(len(p.packages) for p in watchlist.projects)
    stats = (
        _stat(len(watchlist.projects), "project")
        + _stat(total, "thư viện")
        + _stat(len(webhooks), "webhook riêng")
    )
    hint = (
        ""
        if webhooks
        else '<p class="muted">Muốn mỗi project gửi vào một kênh riêng? Thêm webhook ở tab '
        '<a href="/?tab=notify">Thông báo</a>, rồi chọn cho từng project tại đây.</p>'
    )
    new_project = _form(
        token,
        "add_project",
        '<input name="project" required placeholder="tên project">'
        + _package_inputs()
        + "<button>Tạo project</button>",
    )
    cards = "".join(_project_card(p, webhooks, token) for p in watchlist.projects)
    return (
        f'<div class="stats">{stats}</div>{hint}'
        f"{_datalists([p.name for p in watchlist.projects])}"
        f"{_quick_card(watchlist.projects, token)}"
        '<input id="filter" type="search" placeholder="Lọc theo tên thư viện…">'
        f"{cards}{_import_card(token)}"
        f'<section class="card"><h2>Project mới</h2>{new_project}</section>'
        '<p class="muted">Thay đổi có hiệu lực ở lần quét kế tiếp.</p>'
    )


def _switch(name: str, title: str, note: str, checked: bool, *, disabled: bool = False) -> str:
    state = (" checked" if checked else "") + (" disabled" if disabled else "")
    return (
        f'<label class="option{" off" if disabled and not checked else ""}">'
        f"<span><b>{title}</b><small>{note}</small></span>"
        f'<input type="checkbox" class="switch" name="{name}" value="1"{state}></label>'
    )


def sources_page(settings: Settings, token: str) -> str:
    content = (
        '<section class="card"><h2>Tìm lỗ hổng</h2>'
        + _switch("osv", "OSV.dev", "Nguồn chính, luôn bật", True, disabled=True)
        + _switch("sonatype", "Sonatype Guide", "Chưa hỗ trợ", False, disabled=True)
        + '</section><section class="card"><h2>Đánh giá mức độ</h2>'
        + _switch("kev", "CISA KEV", "Lỗi đang bị khai thác thật", settings.sources.kev)
        + _switch("epss", "EPSS", "Xác suất bị khai thác", settings.sources.epss)
        + '<p class="row">Coi là CRITICAL khi EPSS ≥ <input name="threshold" class="num" '
        f'value="{settings.severity.epss_critical_threshold}"></p>'
        + '</section><section class="card"><h2>Báo sớm</h2>'
        + _switch("rss", "RSS của vendor", "Chưa hỗ trợ", False, disabled=True)
        + _switch("cvelist", "CVEList V5", "Chưa hỗ trợ", False, disabled=True)
        + "</section><button>Lưu nguồn</button>"
    )
    return f'<form method="post" action="/">{_hidden(token, "save_sources")}{content}</form>'


def _webhook_item(hook: WebhookStatus, token: str) -> str:
    title = _CHANNELS.get(hook.channel, hook.channel) if hook.builtin else hook.channel
    origin = {"ui": "Lưu từ UI", "env": "Từ biến môi trường"}.get(hook.origin)
    if origin:
        status = f'<span class="badge good">{origin} · {esc(hook.hint)}</span>'
    else:
        status = '<span class="badge">Chưa cấu hình</span>'
    if hook.builtin:
        note = _PURPOSE[hook.channel]
    elif hook.used_by:
        note = f"Đang dùng cho: {', '.join(hook.used_by)}"
    else:
        note = "Chưa project nào chọn."
    save = _form(
        token,
        "set_webhook",
        '<input name="url" class="grow" autocomplete="off" required '
        'placeholder="dán URL webhook mới"><button>Lưu</button>',
        css="row grow",
        channel=hook.channel,
    )
    actions = _form(
        token, "test_webhook", '<button class="ghost">Gửi thử</button>', channel=hook.channel
    )
    if not hook.builtin:
        question = esc(f"Xoá webhook {hook.channel}?")
        actions += _form(
            token,
            "delete_webhook",
            f'<button class="ghost danger" data-confirm="{question}">Xoá</button>',
            channel=hook.channel,
        )
    elif hook.origin == "ui":
        actions += _form(
            token,
            "clear_webhook",
            '<button class="ghost">Bỏ giá trị lưu từ UI</button>',
            channel=hook.channel,
        )
    return (
        f'<div class="hook"><div class="head"><h3>{esc(title)}</h3>{status}</div>'
        f'<p class="muted">{esc(note)}</p><div class="row">{save}{actions}</div></div>'
    )


def notify_page(settings: Settings, webhooks: Sequence[WebhookStatus], token: str) -> str:
    custom = "".join(_webhook_item(h, token) for h in webhooks if not h.builtin)
    builtin = "".join(_webhook_item(h, token) for h in webhooks if h.builtin)
    add = _form(
        token,
        "add_webhook",
        '<input name="name" required maxlength="30" placeholder="tên, ví dụ Team Product">'
        '<input name="url" required class="grow" autocomplete="off" '
        'placeholder="URL webhook Discord"><button>Thêm webhook</button>',
    )
    parts = [
        '<section class="card"><h2>Webhook cho project</h2>'
        '<p class="muted">Khai báo một lần ở đây, rồi chọn cho từng project ở tab '
        f"Thư viện.</p>{custom}<div class='hook new'>{add}</div></section>"
        f'<section class="card"><h2>Kênh chung</h2>{builtin}</section>'
    ]

    rows = []
    for level in LEVELS:
        routed = settings.notify.routing.get(level, "default")
        options = "".join(
            f'<option value="{key}"{" selected" if key == routed else ""}>{label}</option>'
            for key, label in _CHANNELS.items()
        )
        checked = " checked" if level in settings.notify.levels else ""
        locked = " disabled" if level == "CRITICAL" else ""
        rows.append(
            f'<tr><td><span class="level {level}">{level}</span></td>'
            f'<td><input type="checkbox" class="switch" name="ping_{level}" value="1"'
            f"{checked}{locked}></td>"
            f'<td><select name="route_{level}">{options}</select></td></tr>'
        )
    schedule = settings.schedule
    content = (
        '<section class="card"><h2>Ping theo mức độ</h2>'
        "<table><thead><tr><th>Mức</th><th>Ping khi có lỗi mới</th><th>Vào kênh</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        '<p class="muted">Cột "Vào kênh" áp dụng cho project chưa chọn webhook riêng. '
        "Mức tắt ping vẫn được tính trong tin baseline.</p>"
        '</section><section class="card"><h2>Lịch</h2>'
        '<p class="row">Quét mỗi <input name="interval" type="number" min="1" max="1440" '
        f'class="num" value="{schedule.confirmed_interval_minutes}"> phút</p>'
        '<p class="row">Heartbeat hằng ngày lúc <input name="heartbeat" type="time" '
        f'value="{schedule.heartbeat_time}"> (giờ Việt Nam)</p>'
        "</section><button>Lưu mức độ và lịch</button>"
    )
    parts.append(f'<form method="post" action="/">{_hidden(token, "save_notify")}{content}</form>')
    return "".join(parts)
