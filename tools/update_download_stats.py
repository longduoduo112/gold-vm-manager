"""Fetch GitHub release downloads and daily traffic stats, then render SVG cards and Shields endpoint JSON.

Designed to write outputs to a dedicated unprotected data branch (e.g. `stats`)
so main's branch protection and commit history stay clean.

Environment variables:
  GITHUB_TOKEN   Standard Actions token (reads public repo & release stats).
  TRAFFIC_TOKEN  Optional PAT with repository administration/traffic read scope
                 for /traffic/clones and /traffic/views. If missing or forbidden,
                 existing traffic history is preserved and public release stats
                 still update cleanly without failing the workflow.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sys
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from xml.sax.saxutils import escape as xml_escape

DEFAULT_REPO = "wbw20000/gold-vm-manager"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
API_BASE = "https://api.github.com"
MAX_HISTORY_DAYS = 90
CHART_DAYS = 14


def _validate_repo(repo: str) -> str:
    if not REPO_RE.fullmatch(repo):
        raise ValueError(f"invalid GitHub repo identifier: {repo!r}")
    return repo


def _api_get(path: str, token: str | None = None, timeout: int = 20) -> Any:
    if not path.startswith("/"):
        raise ValueError(f"API path must start with '/': {path!r}")
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "gold-vm-manager-stats-updater",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = Request(f"{API_BASE}{path}", headers=headers, method="GET")
    with urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _fetch_releases(repo: str, token: str | None) -> list[dict[str, Any]]:
    releases: list[dict[str, Any]] = []
    for page in range(1, 6):
        batch = _api_get(f"/repos/{repo}/releases?per_page=100&page={page}", token=token)
        if not isinstance(batch, list) or not batch:
            break
        releases.extend(batch)
        if len(batch) < 100:
            break
    return releases


def _fetch_traffic(repo: str, traffic_token: str | None, fallback_token: str | None) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    tokens = []
    if traffic_token:
        tokens.append(traffic_token)
    if fallback_token and fallback_token != traffic_token:
        tokens.append(fallback_token)
    for tok in tokens:
        try:
            clones = _api_get(f"/repos/{repo}/traffic/clones", token=tok)
            views = _api_get(f"/repos/{repo}/traffic/views", token=tok)
            return clones, views
        except HTTPError as exc:
            if exc.code in (401, 403, 404):
                continue
            raise
    return None, None


def load_history(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"daily": {}}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {"daily": {}}
    if not isinstance(data.get("daily"), dict):
        data["daily"] = {}
    return data


def _parse_release_metrics(releases: list[dict[str, Any]]) -> dict[str, Any]:
    total_downloads = 0
    dmg_downloads = 0
    latest_tag = ""
    latest_downloads = 0
    latest_dmg_downloads = 0
    for idx, rel in enumerate(releases):
        if rel.get("draft"):
            continue
        assets = rel.get("assets") or []
        rel_total = sum(int(a.get("download_count") or 0) for a in assets)
        rel_dmg = sum(
            int(a.get("download_count") or 0)
            for a in assets
            if str(a.get("name") or "").endswith(".dmg")
        )
        total_downloads += rel_total
        dmg_downloads += rel_dmg
        if not latest_tag and not rel.get("prerelease"):
            latest_tag = str(rel.get("tag_name") or "")
            latest_downloads = rel_total
            latest_dmg_downloads = rel_dmg
        elif idx == 0 and not latest_tag:
            latest_tag = str(rel.get("tag_name") or "")
            latest_downloads = rel_total
            latest_dmg_downloads = rel_dmg
    return {
        "latest_release": latest_tag or "latest",
        "release_downloads_total": total_downloads,
        "release_dmg_total": dmg_downloads,
        "latest_release_downloads": latest_downloads,
        "latest_release_dmg_downloads": latest_dmg_downloads,
    }


def merge_stats(
    history: dict[str, Any],
    *,
    repo: str,
    now_utc: datetime,
    repo_info: dict[str, Any],
    releases: list[dict[str, Any]],
    clones_resp: dict[str, Any] | None,
    views_resp: dict[str, Any] | None,
) -> dict[str, Any]:
    if now_utc.tzinfo is None:
        raise ValueError("now_utc must be timezone-aware")
    now_utc = now_utc.astimezone(timezone.utc)
    today_key = now_utc.strftime("%Y-%m-%d")

    daily: dict[str, dict[str, Any]] = {}
    for day_key, entry in (history.get("daily") or {}).items():
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(day_key)) and isinstance(entry, dict):
            daily[str(day_key)] = dict(entry)

    rel_metrics = _parse_release_metrics(releases)
    traffic_available = clones_resp is not None and views_resp is not None

    if clones_resp and isinstance(clones_resp.get("clones"), list):
        for item in clones_resp["clones"]:
            ts = str(item.get("timestamp") or "")[:10]
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", ts):
                continue
            row = daily.setdefault(ts, {})
            row["clones"] = int(item.get("count") or 0)
            row["unique_cloners"] = int(item.get("uniques") or 0)

    if views_resp and isinstance(views_resp.get("views"), list):
        for item in views_resp["views"]:
            ts = str(item.get("timestamp") or "")[:10]
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", ts):
                continue
            row = daily.setdefault(ts, {})
            row["views"] = int(item.get("count") or 0)
            row["unique_visitors"] = int(item.get("uniques") or 0)

    # Record cumulative release downloads for today and derive honest daily delta
    # from the most recent prior snapshot that recorded release_total.
    prev_release_total = None
    for day_key in sorted(daily.keys()):
        if day_key < today_key and isinstance(daily[day_key].get("release_total"), int):
            prev_release_total = daily[day_key]["release_total"]

    today_row = daily.setdefault(today_key, {})
    today_row["release_total"] = rel_metrics["release_downloads_total"]
    if prev_release_total is not None:
        today_row["release_delta"] = max(0, rel_metrics["release_downloads_total"] - prev_release_total)
    else:
        today_row.setdefault("release_delta", None)

    # Prune very old entries while keeping MAX_HISTORY_DAYS.
    cutoff_key = (now_utc.date() - timedelta(days=MAX_HISTORY_DAYS)).isoformat()
    pruned_daily = {k: daily[k] for k in sorted(daily.keys()) if k >= cutoff_key}

    # Compute rolling 14-day traffic totals (prefer API summary when fresh; fallback to stored window).
    if traffic_available:
        clones_14d_count = int(clones_resp.get("count") or 0)
        clones_14d_uniques = int(clones_resp.get("uniques") or 0)
        views_14d_count = int(views_resp.get("count") or 0)
        views_14d_uniques = int(views_resp.get("uniques") or 0)
    else:
        clones_14d_count = int(history.get("clones_14d_count") or 0)
        clones_14d_uniques = int(history.get("clones_14d_uniques") or 0)
        views_14d_count = int(history.get("views_14d_count") or 0)
        views_14d_uniques = int(history.get("views_14d_uniques") or 0)

    return {
        "schema": 1,
        "repo": repo,
        "updated_at": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated_date_utc": today_key,
        "stars": int(repo_info.get("stargazers_count") or 0),
        "forks": int(repo_info.get("forks_count") or 0),
        "traffic_available": traffic_available,
        "clones_14d_count": clones_14d_count,
        "clones_14d_uniques": clones_14d_uniques,
        "views_14d_count": views_14d_count,
        "views_14d_uniques": views_14d_uniques,
        **rel_metrics,
        "daily": pruned_daily,
    }


def _complete_clone_series(stats: dict[str, Any], days: int = CHART_DAYS) -> list[tuple[str, int, int]]:
    """Return up to `days` most recent complete UTC days with clone counts."""
    today_key = str(stats.get("updated_date_utc") or "")
    daily = stats.get("daily") or {}
    complete: list[tuple[str, int, int]] = []
    for day_key in sorted(daily.keys()):
        if today_key and day_key >= today_key:
            continue
        row = daily[day_key]
        if isinstance(row.get("clones"), int):
            complete.append((day_key, int(row["clones"]), int(row.get("unique_cloners") or 0)))
    # If there are no strictly-prior complete days yet, allow today's entry as fallback.
    if not complete and today_key and today_key in daily and isinstance(daily[today_key].get("clones"), int):
        row = daily[today_key]
        complete.append((today_key, int(row["clones"]), int(row.get("unique_cloners") or 0)))
    return complete[-days:]


def build_shields_badges(stats: dict[str, Any]) -> dict[str, dict[str, Any]]:
    series = _complete_clone_series(stats, days=CHART_DAYS)
    if series:
        day_key, count, uniques = series[-1]
        short_day = day_key[5:]
        zh_msg = f"{count} 次 ({uniques}人 · {short_day})"
        en_msg = f"{count}/day ({uniques} unique · {short_day})"
    else:
        zh_msg = f"累计 {stats['release_downloads_total']} 次"
        en_msg = f"{stats['release_downloads_total']} total"

    return {
        "badge-clones-zh.json": {
            "schemaVersion": 1,
            "label": "每日拉取",
            "message": zh_msg,
            "color": "2563eb",
        },
        "badge-clones-en.json": {
            "schemaVersion": 1,
            "label": "daily pulls",
            "message": en_msg,
            "color": "2563eb",
        },
    }


def render_trend_svg(stats: dict[str, Any], *, lang: str, theme: str) -> str:
    is_zh = lang == "zh"
    is_dark = theme == "dark"

    if is_dark:
        bg = "#0d1117"
        border = "#30363d"
        kpi_bg = "#161b22"
        kpi_border = "#21262d"
        title_color = "#f0f6fc"
        text_color = "#e6edf3"
        muted = "#8b949e"
        grid = "#21262d"
        bar_fill = "#3b82f6"
        bar_highlight = "#60a5fa"
        accent = "#58a6ff"
        footer_color = "#7d8590"
    else:
        bg = "#ffffff"
        border = "#d0d7de"
        kpi_bg = "#f6f8fa"
        kpi_border = "#d8dee4"
        title_color = "#1f2328"
        text_color = "#1f2328"
        muted = "#59636e"
        grid = "#eaeef2"
        bar_fill = "#93c5fd"
        bar_highlight = "#2563eb"
        accent = "#0969da"
        footer_color = "#656d76"

    series = _complete_clone_series(stats, days=CHART_DAYS)
    if series:
        latest_day, latest_clones, latest_uniques = series[-1]
        latest_short = latest_day[5:]
    else:
        latest_day, latest_clones, latest_uniques, latest_short = "-", 0, 0, "-"

    clones_14d = int(stats.get("clones_14d_count") or sum(x[1] for x in series))
    uniques_14d = int(stats.get("clones_14d_uniques") or 0)
    views_14d = int(stats.get("views_14d_count") or 0)
    visitors_14d = int(stats.get("views_14d_uniques") or 0)
    rel_total = int(stats.get("release_downloads_total") or 0)
    dmg_total = int(stats.get("release_dmg_total") or 0)
    latest_rel = str(stats.get("latest_release") or "latest")
    updated_date = str(stats.get("updated_date_utc") or "")

    if is_zh:
        heading = "近 14 天每日拉取与 Release 下载"
        updated_txt = f"更新于 {updated_date} UTC"
        kpis = [
            (f"最新完整日拉取 ({latest_short})", f"{latest_clones} 次", f"{latest_uniques} 独立拉取者"),
            ("近 14 天总拉取", f"{clones_14d} 次", f"{uniques_14d} 独立拉取者"),
            ("Release 累计下载", f"{rel_total} 次", f"DMG {dmg_total} · 最新 {latest_rel}"),
            ("近 14 天独立访客", f"{visitors_14d} 人", f"{views_14d} 次浏览"),
        ]
        footer = "数据来自 GitHub API：柱状图为每日 Git Clones（完整 UTC 日），Release 下载含 DMG 安装包与代理模板。"
    else:
        heading = "14-Day Daily Pulls & Release Downloads"
        updated_txt = f"Updated {updated_date} UTC"
        kpis = [
            (f"Latest Day Pulls ({latest_short})", f"{latest_clones}", f"{latest_uniques} unique cloners"),
            ("14-Day Total Pulls", f"{clones_14d}", f"{uniques_14d} unique cloners"),
            ("Release Downloads", f"{rel_total}", f"{dmg_total} DMG · {latest_rel}"),
            ("14-Day Visitors", f"{visitors_14d}", f"{views_14d} page views"),
        ]
        footer = "Source: GitHub API — bars show daily Git clones (complete UTC days); Release total includes DMG & templates."

    font = "-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Hiragino Sans GB','Microsoft YaHei',Helvetica,Arial,sans-serif"
    width, height = 820, 248

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{xml_escape(heading)}">',
        f'  <rect x="1" y="1" width="{width - 2}" height="{height - 2}" rx="12" fill="{bg}" stroke="{border}" stroke-width="1"/>',
        f'  <circle cx="28" cy="24" r="5" fill="{accent}"/>',
        f'  <text x="40" y="29" fill="{title_color}" font-family="{font}" font-size="14" font-weight="600">{xml_escape(heading)}</text>',
        f'  <text x="{width - 24}" y="28" text-anchor="end" fill="{muted}" font-family="{font}" font-size="11">{xml_escape(updated_txt)}</text>',
    ]

    # 4 KPI boxes (3 stacked rows per box so large numbers never collide with subtitles)
    box_y = 42
    box_h = 62
    box_w = 184
    gap = 12
    for idx, (label, value, sub) in enumerate(kpis):
        bx = 24 + idx * (box_w + gap)
        parts.append(
            f'  <rect x="{bx}" y="{box_y}" width="{box_w}" height="{box_h}" rx="8" fill="{kpi_bg}" stroke="{kpi_border}" stroke-width="1"/>'
        )
        parts.append(
            f'  <text x="{bx + 12}" y="{box_y + 16}" fill="{muted}" font-family="{font}" font-size="10.5">{xml_escape(label)}</text>'
        )
        val_fill = accent if idx == 0 else text_color
        parts.append(
            f'  <text x="{bx + 12}" y="{box_y + 38}" fill="{val_fill}" font-family="{font}" font-size="17" font-weight="700">{xml_escape(value)}</text>'
        )
        parts.append(
            f'  <text x="{bx + 12}" y="{box_y + 53}" fill="{muted}" font-family="{font}" font-size="10">{xml_escape(sub)}</text>'
        )

    # Bar chart
    chart_x = 24
    chart_w = width - 48
    chart_top = 126
    chart_bottom = 204
    chart_h = chart_bottom - chart_top
    max_val = max((v for _, v, _ in series), default=1)
    scale_max = max(max_val, 1)

    # Grid lines (baseline + mid + top)
    mid_y = chart_top + chart_h / 2
    parts.append(f'  <line x1="{chart_x}" y1="{chart_top}" x2="{chart_x + chart_w}" y2="{chart_top}" stroke="{grid}" stroke-dasharray="3 3" stroke-width="1"/>')
    parts.append(f'  <line x1="{chart_x}" y1="{mid_y:.1f}" x2="{chart_x + chart_w}" y2="{mid_y:.1f}" stroke="{grid}" stroke-dasharray="3 3" stroke-width="1"/>')
    parts.append(f'  <line x1="{chart_x}" y1="{chart_bottom}" x2="{chart_x + chart_w}" y2="{chart_bottom}" stroke="{border}" stroke-width="1"/>')

    if series:
        n = len(series)
        slot_w = chart_w / n
        bar_w = min(32.0, max(14.0, slot_w * 0.56))
        peak_val = max(v for _, v, _ in series)
        for i, (day_key, val, _uniq) in enumerate(series):
            cx = chart_x + (i + 0.5) * slot_w
            bh = max(3.0, (val / scale_max) * chart_h) if val > 0 else 2.0
            by = chart_bottom - bh
            bx = cx - bar_w / 2
            is_latest = i == n - 1
            is_peak = val == peak_val and val > 0
            fill = bar_highlight if (is_latest or is_peak) else bar_fill
            opacity = "1" if (is_latest or is_peak) else "0.85"
            parts.append(
                f'  <rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" rx="4" fill="{fill}" fill-opacity="{opacity}"/>'
            )
            label_weight = "700" if (is_latest or is_peak) else "500"
            label_fill = accent if (is_latest or is_peak) else muted
            parts.append(
                f'  <text x="{cx:.1f}" y="{by - 4:.1f}" text-anchor="middle" fill="{label_fill}" font-family="{font}" font-size="10" font-weight="{label_weight}">{val}</text>'
            )
            date_label = day_key[5:]
            date_weight = "600" if is_latest else "400"
            date_fill = text_color if is_latest else muted
            parts.append(
                f'  <text x="{cx:.1f}" y="{chart_bottom + 14}" text-anchor="middle" fill="{date_fill}" font-family="{font}" font-size="9.5" font-weight="{date_weight}">{xml_escape(date_label)}</text>'
            )
    else:
        empty_msg = "暂无每日拉取历史，等待定时统计写入。" if is_zh else "Waiting for daily clone history snapshot."
        parts.append(
            f'  <text x="{width / 2:.1f}" y="{chart_top + chart_h / 2:.1f}" text-anchor="middle" fill="{muted}" font-family="{font}" font-size="12">{xml_escape(empty_msg)}</text>'
        )

    parts.append(
        f'  <text x="24" y="{height - 10}" fill="{footer_color}" font-family="{font}" font-size="10">{xml_escape(footer)}</text>'
    )
    parts.append("</svg>\n")
    return "\n".join(parts)


def write_outputs(output_dir: Path, stats: dict[str, Any]) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "history.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    for filename, payload in build_shields_badges(stats).items():
        (output_dir / filename).write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    for lang in ("zh", "en"):
        for theme in ("light", "dark"):
            svg = render_trend_svg(stats, lang=lang, theme=theme)
            (output_dir / f"daily-trend-{lang}-{theme}.svg").write_text(svg, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update GitHub download & traffic stats artifacts.")
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", DEFAULT_REPO))
    parser.add_argument("--output-dir", required=True, help="Directory to read/write history.json, badges, and SVGs.")
    args = parser.parse_args(argv)

    repo = _validate_repo(args.repo)
    output_dir = Path(args.output_dir).resolve()
    github_token = os.environ.get("GITHUB_TOKEN") or None
    traffic_token = os.environ.get("TRAFFIC_TOKEN") or None

    history = load_history(output_dir / "history.json")
    try:
        repo_info = _api_get(f"/repos/{repo}", token=github_token)
        releases = _fetch_releases(repo, token=github_token)
        clones_resp, views_resp = _fetch_traffic(repo, traffic_token=traffic_token, fallback_token=github_token)
    except (HTTPError, URLError, OSError, ValueError) as exc:
        print(f"update_download_stats: failed to fetch GitHub API data: {exc}", file=sys.stderr)
        return 1

    stats = merge_stats(
        history,
        repo=repo,
        now_utc=datetime.now(timezone.utc),
        repo_info=repo_info,
        releases=releases,
        clones_resp=clones_resp,
        views_resp=views_resp,
    )
    write_outputs(output_dir, stats)
    mode = "with traffic" if stats["traffic_available"] else "public-only (TRAFFIC_TOKEN not configured; kept existing traffic history)"
    print(f"Updated stats for {repo} ({mode}): releases={stats['release_downloads_total']}, clones_14d={stats['clones_14d_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
