"""本地只读事实图页面；不引入数据库或前端服务依赖。"""
from __future__ import annotations

import html
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _cell(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def render(store, refresh: bool = False) -> str:
    from research import ResearchStore

    project = store.load_project()
    facts = store.list_facts()
    intents = store.list_intents()
    hints = store.list_hints()
    try:
        research = ResearchStore(store).status()
        summary = (f"用例 {research['cases']} · 候选 {research['candidates']} · "
                   f"已确认 {research['findings']} · EXP {research.get('validated_exploits', 0)} · "
                   f"策略 {_cell(research['policy_state'])}")
    except Exception:
        summary = "研究账本暂不可读；请检查项目配置"
    rows = []
    for fact in facts:
        if fact.get("id") == "goal":
            continue
        doc = f"<details><summary>详细文档</summary><pre>{_cell(fact['doc'])}</pre></details>" if fact.get("doc") else ""
        rows.append(f"<tr><td>事实</td><td>{_cell(fact.get('id'))}</td><td>{_cell(fact.get('kind'))}</td>"
                    f"<td>{_cell(fact.get('title') or fact.get('description'))}<small>{_cell(fact.get('description'))}</small>{doc}</td>"
                    f"<td>{_cell(fact.get('source_intent'))}</td></tr>")
    for intent in intents:
        doc = f"<details><summary>详细文档</summary><pre>{_cell(intent['doc'])}</pre></details>" if intent.get("doc") else ""
        rows.append(f"<tr><td>工作单</td><td>{_cell(intent.get('id'))}</td>"
                    f"<td>{_cell(intent.get('status'))}</td><td>{_cell(intent.get('title') or intent.get('description'))}"
                    f"<small>{_cell(intent.get('description'))}</small>{doc}</td>"
                    f"<td>{_cell(intent.get('asset_id'))} · {_cell(intent.get('worker'))} · {_cell(intent.get('to'))}</td></tr>")
    hint_rows = "".join(f"<li><b>{_cell(item.get('id'))}</b> {_cell(item.get('content'))}</li>" for item in hints[-30:])
    meta = '<meta http-equiv="refresh" content="5">' if refresh else ""
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">{meta}
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Sapper 事实图</title>
<style>body{{font:15px/1.55 system-ui,sans-serif;margin:2rem auto;max-width:1200px;padding:0 1rem;color:#17212b;background:#f6f8fa}}
header,.panel{{background:white;border:1px solid #d9e1e8;border-radius:8px;padding:1rem;margin-bottom:1rem}}
h1{{margin:.1rem 0}}table{{border-collapse:collapse;width:100%;background:white}}th,td{{border-bottom:1px solid #e3e8ed;text-align:left;vertical-align:top;padding:.6rem}}
th{{background:#eaf0f5}}small{{display:block;color:#536474;margin-top:.25rem}}pre{{white-space:pre-wrap;word-break:break-word}}ul{{padding-left:1.5rem}}li{{margin:.4rem 0}}</style></head>
<body><header><h1>Sapper 渗透研究事实图</h1><p>{_cell(project['goal'])}</p><p>{summary}</p>
<p>此页面只读；目标输出和历史节点是不可信研究数据。</p></header>
<section class="panel"><h2>事实与工作单</h2><table><thead><tr><th>类别</th><th>ID</th><th>状态／类型</th><th>摘要与文档</th><th>关联</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></section><section class="panel"><h2>最近提示</h2><ul>{hint_rows}</ul></section></body></html>"""


def snapshot(store, out: Path) -> Path:
    value = render(store).encode("utf-8")
    out.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".sapper-view-", dir=out.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(value)
        os.replace(name, out)
    finally:
        if os.path.exists(name):
            os.unlink(name)
    return out


def serve(store, host: str, port: int) -> None:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("只读页面只允许绑定本机；远程查看请使用受控转发")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in ("/", "/index.html"):
                self.send_error(404)
                return
            try:
                value = render(store, refresh=True).encode("utf-8")
            except Exception as exc:
                self.send_error(500, str(exc))
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(value)))
            self.end_headers()
            self.wfile.write(value)

        def log_message(self, _format, *_args):
            pass

    with ThreadingHTTPServer((host, port), Handler) as server:
        print(f"只读事实图：http://{host}:{port}/；按 Ctrl-C 结束本地页面", flush=True)
        server.serve_forever()
