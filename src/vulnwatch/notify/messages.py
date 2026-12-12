"""Discord payloads, kept within the documented embed limits."""

from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from vulnwatch.models import Severity, Tier
from vulnwatch.store import FindingRow

MAX_EMBEDS = 10
MAX_TOTAL_CHARS = 5800  # Discord allows 6000 across all embeds of one message
MAX_DESCRIPTION = 4000  # Discord allows 4096
MAX_TITLE = 256
MAX_FIELD = 1024

_COLORS = {
    Severity.CRITICAL: 0xB00020,
    Severity.HIGH: 0xE8590C,
    Severity.MEDIUM: 0xF2C037,
    Severity.LOW: 0x3B82F6,
    Severity.UNKNOWN: 0x8B8B8B,
}


@dataclass(frozen=True)
class Message:
    payload: dict[str, Any]
    finding_ids: tuple[int, ...] = ()


def truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _payload(embeds: Sequence[dict[str, Any]] = (), content: str = "") -> dict[str, Any]:
    # Advisory text is third-party input: never let it ping anyone.
    payload: dict[str, Any] = {"allowed_mentions": {"parse": []}}
    if content:
        payload["content"] = truncate(content, 2000)
    if embeds:
        payload["embeds"] = list(embeds)
    return payload


def text_message(content: str) -> Message:
    return Message(_payload(content=content))


def _embed_size(embed: dict[str, Any]) -> int:
    fields = sum(len(f["name"]) + len(f["value"]) for f in embed.get("fields", []))
    return len(embed.get("title", "")) + len(embed.get("description", "")) + fields


def pack(items: Iterable[tuple[dict[str, Any], tuple[int, ...]]]) -> list[Message]:
    """Group embeds into as few messages as the limits allow."""
    messages: list[Message] = []
    embeds: list[dict[str, Any]] = []
    ids: list[int] = []
    size = 0
    for embed, finding_ids in items:
        embed_size = _embed_size(embed)
        if embeds and (len(embeds) == MAX_EMBEDS or size + embed_size > MAX_TOTAL_CHARS):
            messages.append(Message(_payload(embeds), tuple(ids)))
            embeds, ids, size = [], [], 0
        embeds.append(embed)
        ids.extend(finding_ids)
        size += embed_size
    if embeds:
        messages.append(Message(_payload(embeds), tuple(ids)))
    return messages


def _fix_text(fixed: Sequence[str]) -> str:
    return ", ".join(fixed) if fixed else "no fix available yet"


def _link(primary_id: str) -> str:
    return f"https://osv.dev/vulnerability/{primary_id}"


def alert_embed(rows: Sequence[FindingRow], tag: str = Tier.CONFIRMED) -> dict[str, Any]:
    """One vulnerability in one package version, across the affected projects."""
    first = rows[0]
    severity = first.severity
    title = f"[{severity.name}][{tag}] {first.primary_id} — {first.package.label}"
    fixed = list(dict.fromkeys(v for row in rows for v in row.fixed_versions))
    projects = ", ".join(sorted({row.project for row in rows}))
    exploit = ["in CISA KEV (actively exploited)"] if first.in_kev else []
    if first.epss is not None:
        exploit.append(f"EPSS {first.epss:.2f}")
    extra = [{"name": "Exploitation", "value": ", ".join(exploit)}] if exploit else []
    # The link is a field, not embed.url: Discord merges embeds that share a URL.
    return {
        "title": truncate(title, MAX_TITLE),
        "color": _COLORS[severity],
        "description": truncate(first.summary or "(no summary)", 500),
        "fields": [
            {"name": "Projects", "value": truncate(projects, MAX_FIELD)},
            {"name": "Fixed in", "value": truncate(_fix_text(fixed), MAX_FIELD)},
            *extra,
            {"name": "Link", "value": _link(first.primary_id)},
        ],
    }


def alert_messages(groups: Sequence[Sequence[FindingRow]]) -> list[Message]:
    ordered = sorted(groups, key=lambda g: (-g[0].severity, g[0].primary_id))
    return pack((alert_embed(g), tuple(row.id for row in g)) for g in ordered)


def update_messages(groups: Sequence[Sequence[FindingRow]]) -> list[Message]:
    """A finding announced earlier is now more urgent."""
    ordered = sorted(groups, key=lambda g: (not g[0].in_kev, g[0].primary_id))
    return pack((alert_embed(g, "UPDATE"), tuple(row.id for row in g)) for g in ordered)


@dataclass(frozen=True)
class Resolution:
    row: FindingRow
    reason: str


def resolved_messages(items: Sequence[Resolution]) -> list[Message]:
    groups: dict[tuple[str, str, str], list[Resolution]] = {}
    for item in items:
        key = (item.row.project, item.row.package.name, item.reason)
        groups.setdefault(key, []).append(item)
    lines: list[tuple[str, tuple[int, ...]]] = []
    for (project, _name, reason), found in sorted(groups.items()):
        ids = sorted(item.row.primary_id for item in found)
        shown = ", ".join(ids[:8]) + (f" +{len(ids) - 8} more" if len(ids) > 8 else "")
        lines.append(
            (
                f"• {project} / {found[0].row.package.label} — {reason}: {shown}",
                tuple(item.row.id for item in found),
            )
        )
    title = f"[VulnWatch] resolved: {len(items)}"
    return pack(_chunked_embeds(title, 0x2F9E44, lines))


def _chunked_embeds(
    title: str, color: int, lines: Sequence[tuple[str, tuple[int, ...]]]
) -> list[tuple[dict[str, Any], tuple[int, ...]]]:
    chunks: list[tuple[dict[str, Any], tuple[int, ...]]] = []
    text: list[str] = []
    ids: list[int] = []
    size = 0

    def close() -> None:
        suffix = " (cont.)" if chunks else ""
        embed = {
            "title": truncate(title + suffix, MAX_TITLE),
            "color": color,
            "description": "\n".join(text),
        }
        chunks.append((embed, tuple(ids)))

    for line, line_ids in lines:
        line = truncate(line, 500)
        if text and size + len(line) + 1 > MAX_DESCRIPTION:
            close()
            text, ids, size = [], [], 0
        text.append(line)
        ids.extend(line_ids)
        size += len(line) + 1
    if text:
        close()
    return chunks


def _critical_lines(rows: Sequence[FindingRow]) -> list[tuple[str, tuple[int, ...]]]:
    groups: dict[tuple[int, str], list[FindingRow]] = {}
    for row in rows:
        if row.severity is Severity.CRITICAL:
            groups.setdefault((row.vuln_id, row.package.label), []).append(row)
    lines: list[tuple[str, tuple[int, ...]]] = []
    for group in sorted(groups.values(), key=lambda g: (g[0].package.label, g[0].primary_id)):
        first = group[0]
        projects = ", ".join(sorted({row.project for row in group}))
        fixed = list(dict.fromkeys(v for row in group for v in row.fixed_versions))
        lines.append(
            (
                f"• [{first.primary_id}]({_link(first.primary_id)}) — {first.package.label} "
                f"({projects}) — fix: {_fix_text(fixed)}",
                tuple(row.id for row in group),
            )
        )
    return lines


def baseline_critical_messages(rows: Sequence[FindingRow]) -> list[Message]:
    """The CRITICAL part of a baseline, for the dedicated channel."""
    lines = _critical_lines(rows)
    if not lines:
        return []
    title = f"[VulnWatch] baseline: {len(lines)} CRITICAL"
    return pack(_chunked_embeds(title, _COLORS[Severity.CRITICAL], lines))


def baseline_messages(
    rows: Sequence[FindingRow], scopes: Sequence[tuple[str, str]]
) -> list[Message]:
    """Summary of everything already present; CRITICAL entries come first.

    `scopes` lists the newly watched (project, package label) pairs, including clean ones.
    """
    items: list[tuple[dict[str, Any], tuple[int, ...]]] = []
    critical = _critical_lines(rows)
    if critical:
        title = f"[VulnWatch] baseline: {len(critical)} CRITICAL"
        items += _chunked_embeds(title, _COLORS[Severity.CRITICAL], critical)

    by_scope: dict[tuple[str, str], list[FindingRow]] = {}
    for row in rows:
        by_scope.setdefault((row.project, row.package.label), []).append(row)
    lines: list[tuple[str, tuple[int, ...]]] = []
    clean = 0
    for project, label in sorted(scopes):
        found = by_scope.get((project, label), [])
        if not found:
            clean += 1
            continue
        counts = Counter(row.severity for row in found)
        detail = ", ".join(f"{counts[s]} {s.name}" for s in sorted(counts, reverse=True))
        # CRITICAL findings are already attached to the lines above.
        ids = tuple(row.id for row in found if row.severity is not Severity.CRITICAL)
        lines.append((f"• {project} / {label} — {len(found)} ({detail})", ids))
    if clean:
        lines.append((f"{clean} package(s) with no known vulnerability.", ()))
    vulns = len({row.vuln_id for row in rows})
    projects = ", ".join(sorted({project for project, _label in scopes}))
    title = (
        f"[VulnWatch] baseline: {vulns} known vulnerabilities, "
        f"{len(scopes)} package(s) watched — {projects}"
    )
    items += _chunked_embeds(title, _COLORS[Severity.UNKNOWN], lines)
    return pack(items)
