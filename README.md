# AdsLists

Filter lists for the Aether network blocker, built from [EasyList](https://github.com/easylist/easylist) and EasyPrivacy.

`lists.lock.json` names the upstream files. EasyList does not commit the combined `easylist.txt`; the lock file points at the network sections (ad servers, general and specific blocks, third-party, tracking servers) and their allowlists. Hide, popup, cookie, and uBlock-only sections are left out. `generate.py` downloads them and writes `dist/`:

| File | Contents |
| --- | --- |
| `hosts.txt` | `\|\|host^` and `\|\|host^$third-party` only |
| `ads.txt` | other EasyList network rules |
| `privacy.txt` | other EasyPrivacy network rules |
| `exceptions.txt` | `@@` exceptions from both lists |
| `manifest.json` | sha256 and line counts |

Cosmetic rules (`##`), scriptlets, and options the browser does not implement are dropped. A daily workflow regenerates `dist/` when an upstream file changes.

```sh
python3 generate.py
```
