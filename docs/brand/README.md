# ProxyKeep logo

A shield with a padlock: what passes through the proxy stays protected. It belongs to the
same family as the AmberKeep drop (a two-tone shape with a shaded side and a dark, tilted
core with one accent).

| File | Use |
| --- | --- |
| `proxykeep-logo.svg` | The shield alone, vector (same as `proxykeep/web/static/logo.svg`) |
| `proxykeep-logo-256.png`, `-512.png`, `-1024.png` | The shield alone, transparent background |
| `proxykeep-wordmark-dark.svg` / `.png` | Shield and name, for dark backgrounds |
| `proxykeep-wordmark-light.svg` / `.png` | Shield and name, for light backgrounds |

Colours (as in the web UI, `proxykeep/web/static/proxykeep.css`):

| Name | Hex |
| --- | --- |
| Teal | `#22B8A6` |
| Teal, deep (shaded side) | `#12857A` |
| Ink (padlock) | `#0C1A19` |
| Name on dark: "Proxy" / "Keep" | `#E6F2F0` / `#4FD6C4` |
| Name on light: "Proxy" / "Keep" | `#0C1A19` / `#0F7A6E` |

The name is set in Bricolage Grotesque Bold (SIL Open Font License, see
`proxykeep/web/static/fonts/OFL-bricolage-grotesque.txt`); in the wordmark SVGs the
letters are converted to outlines, so they look the same without the font installed.

All files come from one source, `tools/brand.py`:

```sh
pip install fonttools brotli uharfbuzz
python3 tools/brand.py          # SVGs, and PNGs if rsvg-convert is installed
```
