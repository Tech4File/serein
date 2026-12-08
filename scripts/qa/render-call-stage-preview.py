#!/usr/bin/env python3
"""Render the real call stage into one self-contained HTML page for visual review.

Why this exists: the call surface is judged by eye, and a text diff of `index.html` cannot
show whether the dock sits at the bottom, whether the avatar is centred, or whether the light
theme is legible. This script pulls the **actual** call markup out of `frontend/web/index.html`
and the **actual** call CSS out of `frontend/web/style.css`, so a preview cannot silently
disagree with the shipped page.

It is a review aid, not a test: nothing here is asserted, and the page never loads a remote
resource (the repository ships no external CSS, fonts, or images).

    python3 scripts/qa/render-call-stage-preview.py agent/call_stage_preview.html
"""
import argparse
import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WEB = ROOT / 'frontend/web'


def call_css() -> str:
    """The call-stage rules, taken verbatim from the shipped stylesheet."""
    css = (WEB / 'style.css').read_text()
    keep = []
    for block in re.findall(r'[^{}]+\{[^{}]*\}|@media[^{]+\{(?:[^{}]+\{[^{}]*\})+\}', css):
        if re.search(r'call-stage|call-preview-dialog|call-preview-shell|call-terminal|call-video-stage|'
                     r'call-preview-minibar|call-preview-mini|call-preview-dismiss|call-preview-badge|'
                     r'call-preview-limit|call-preview-contact|call-preview-time|call-preview-note', block):
            keep.append(block.strip())
    return '\n'.join(keep)


def extract(html_text: str, dialog_id: str) -> str:
    """Pull one `<dialog id=...>` element out of the page, with its closing tag."""
    start = html_text.index(f'<dialog id="{dialog_id}"')
    # Dialog markup here is flat (no nested <dialog>), so the first close is the right one.
    end = html_text.index('</dialog>', start) + len('</dialog>')
    return html_text[start:end]


def minibar(html_text: str) -> str:
    start = html_text.index('<section id="callPreviewMinimized"')
    end = html_text.index('</section>', start) + len('</section>')
    return html_text[start:end]


def stage(dialog_markup: str, *, phase: str, name: str, status: str, note: str,
          timer: str, theme: str) -> str:
    """A copy of the real stage, pre-filled the way the app would fill it."""
    markup = dialog_markup.replace('<dialog ', '<dialog open ', 1)
    markup = markup.replace('data-call-phase="idle"', f'data-call-phase="{phase}"')
    markup = markup.replace('data-call-phase="ringing"', f'data-call-phase="{phase}"')
    replacements = {
        'id="callPreviewStatus"': ('id="callPreviewStatus"', status),
        'id="callPreviewTime"': ('id="callPreviewTime"', timer),
        'id="callPreviewContact"': ('id="callPreviewContact"', name),
        'id="callPreviewModeNote"': ('id="callPreviewModeNote"', note),
        'id="callPreviewInitials"': ('id="callPreviewInitials"', ''.join(p[0] for p in name.split()[:2]).upper()),
        'id="incomingCallName"': ('id="incomingCallName"', name),
        'id="incomingCallInitials"': ('id="incomingCallInitials"', ''.join(p[0] for p in name.split()[:2]).upper()),
    }
    for marker, (attr, text) in replacements.items():
        markup = re.sub(
            rf'({re.escape(attr)}[^>]*>)[^<]*',
            lambda m: m.group(1) + html.escape(text),
            markup,
        )
    return f'<div class="preview-cell" data-theme="{theme}">{markup}</div>'


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('out', nargs='?', default='agent/call_stage_preview.html')
    args = parser.parse_args()

    index = (WEB / 'index.html').read_text()
    tokens = (WEB / 'tokens.css').read_text()
    outgoing = extract(index, 'callReadinessDialog')
    incoming = extract(index, 'callIncomingDialog')
    bar = minibar(index)

    panels = []
    panels.append(('Dark · before the call starts', stage(
        outgoing, phase='ready', name='Priya Sharma', status='CALL NOT STARTED',
        note='Audio call · microphone off', timer='Not connected', theme='dark')))
    panels.append(('Dark · calling', stage(
        outgoing, phase='calling', name='Priya Sharma', status='CALLING · WAITING FOR HUB',
        note='Signed request sent. No microphone, camera, or media is active.', timer='00:00', theme='dark')))
    panels.append(('Dark · connected', stage(
        outgoing, phase='connected', name='Priya Sharma', status='CONNECTED · ENCRYPTED AUDIO',
        note='End-to-end encrypted · one peer', timer='04:12', theme='dark')))
    panels.append(('Dark · incoming', stage(
        incoming, phase='ringing', name='Priya Sharma', status='Ringing. Answering claims your account’s single seat.',
        note='Audio call request', timer='', theme='dark')))
    panels.append(('Light · connected', stage(
        outgoing, phase='connected', name='Priya Sharma', status='CONNECTED · ENCRYPTED AUDIO',
        note='End-to-end encrypted · one peer', timer='04:12', theme='light')))
    panels.append(('Light · incoming', stage(
        incoming, phase='ringing', name='Priya Sharma', status='Ringing. Answering claims your account’s single seat.',
        note='Audio call request', timer='', theme='light')))

    bar_html = bar.replace('hidden ', '').replace(' hidden>', '>')

    page = f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Serein call stage — visual review</title>
<style>
{tokens}
body{{margin:0;padding:24px;background:#f4f6f8;color:#17232b;font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}}
h1{{margin:0 0 4px;font-size:19px}}
.lede{{margin:0 0 20px;max-width:70ch;color:#5c6b74;font-size:13px;line-height:1.6}}
.preview-grid{{display:flex;flex-wrap:wrap;gap:22px;align-items:flex-start}}
.preview-cell{{padding:14px;border-radius:20px;background:#ffffff;box-shadow:0 8px 30px #1c2a3614}}
.preview-cell[data-theme="dark"]{{background:#161d22}}
.preview-cell>dialog{{position:static;inset:auto;margin:0;width:330px;height:660px;max-height:660px;border-radius:26px}}
.preview-cell>dialog[open]{{display:flex;flex-direction:column}}
.preview-label{{margin:8px 2px 0;color:#5c6b74;font-size:11px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}}
.preview-cell[data-theme="dark"] .preview-label{{color:#93a3ac}}
.bar-panel{{margin-top:26px;padding:16px;border-radius:18px;background:#ffffff;box-shadow:0 8px 30px #1c2a3614}}
.bar-panel h2{{margin:0 0 10px;font-size:13px;color:#5c6b74;letter-spacing:.08em;text-transform:uppercase}}
.call-preview-minibar{{margin:0;width:100%}}
{call_css()}
</style>
</head>
<body>
<h1>Serein call stage</h1>
<p class="lede">Rendered from the shipped markup and stylesheet — the same <code>&lt;dialog&gt;</code>
element and the same CSS rules the web client uses, opened statically and pre-filled with the
text the app writes at each phase. Panels are the real component at phone width; nothing here is
mocked. Video is intentionally absent from every state: this build places and answers video
requests as audio and never opens the camera.</p>
<div class="preview-grid">
{''.join(f'{panel}<p class="preview-label">{label}</p></div>' if False else f'<div style="display:grid;gap:0">{panel}<p class="preview-label">{label}</p></div>' for label, panel in panels)}
</div>
<div class="bar-panel">
<h2>The bar the chat keeps while a call runs (reference: “Tap to return to call”)</h2>
{bar_html}
</div>
</body>
</html>
"""
    out = Path(args.out)
    if not out.is_absolute():
        out = ROOT / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page)
    print(f'wrote {out} ({len(page)} bytes, {len(panels)} panels)')


if __name__ == '__main__':
    main()
