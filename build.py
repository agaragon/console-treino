"""Junta index.html, model.js e app.js em um único arquivo que abre offline."""
import re
from pathlib import Path

root = Path(__file__).parent
html = (root / "index.html").read_text(encoding="utf-8")
# Instalação e service worker só fazem sentido na versão hospedada.
html, n = re.subn(r"<!-- pwa -->.*?<!-- /pwa -->\n|<script src=\"pwa.js\"></script>\n", "", html, flags=re.S)
if n != 2:
    raise SystemExit("blocos do PWA não encontrados em index.html")
for name in ("model.js", "app.js"):
    tag = f'<script src="{name}"></script>'
    if tag not in html:
        raise SystemExit(f"tag de {name} não encontrada em index.html")
    html = html.replace(tag, "<script>\n" + (root / name).read_text(encoding="utf-8") + "</script>")
(root / "console-treino.html").write_text(html, encoding="utf-8")
