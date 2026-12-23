# ai-plugins

Universal Agent Skills and Antigravity plugins by [@unwarkz](https://github.com/unwarkz).

## Skills

| Skill | Path | Description |
| --- | --- | --- |
| **reach-migrator** | [`Skills/reach-migrator`](Skills/reach-migrator) | Inspect and convert encrypted [Reach](https://github.com/alexandrosnt/Reach) `.reachbackup` files, MobaXterm `.mxtsessions` exports, and OpenSSH `config` files (zero-dependency Node.js 25+ CLI). |

## Installation

### Universal Agent Skills CLI (Antigravity, Claude Code, Codex, Cursor, Gemini CLI)

```bash
npx skills add unwarkz/ai-plugins
```

### Antigravity Local Plugin

Copy `Skills/reach-migrator` into your Antigravity plugins directory (`~/.gemini/config/plugins/reach-migrator` on macOS/Linux or `%USERPROFILE%\.gemini\config\plugins\reach-migrator` on Windows) so that `plugin.json` is at the plugin root and `SKILL.md` is at `skills/reach-migrator/SKILL.md`.
