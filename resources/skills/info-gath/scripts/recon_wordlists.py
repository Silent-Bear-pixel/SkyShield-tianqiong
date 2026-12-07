"""Resolve application dictionaries without distribution-specific paths."""
from __future__ import annotations

import json
import os
from pathlib import Path

VARIABLES = {'subdomain': 'RECON_DNS_WORDLIST', 'resolver': 'RECON_RESOLVERS',
             'directory': 'RECON_WEB_WORDLIST'}


def dictionary_path(purpose):
    variable = VARIABLES[purpose]
    configured = os.getenv(variable)
    if configured:
        path = Path(configured).expanduser()
    else:
        # prepare_agent_wordlist stores a selector in the current session. No
        # ancestor search: another session's selection must not leak into this one.
        selector = Path.cwd() / '.wordlists' / (purpose + '.json')
        if selector.is_file():
            path = Path(json.loads(selector.read_text())['path'])
        else:
            # Standalone source checkout: resources/skills/info-gath/scripts ->
            # resources/wordlists. Product execution injects the catalog snapshot.
            root = Path(os.getenv('RECON_WORDLISTS_DIR') or
                        Path(__file__).resolve().parents[3] / 'wordlists')
            manifest = root / 'manifest.json'
            if not manifest.is_file():
                raise FileNotFoundError(f'未配置 {purpose} 字典；使用 prepare_agent_wordlist 或设置 {variable}')
            entries = [item for item in json.loads(manifest.read_text())['wordlists']
                       if 'default' in item.get('tags', []) and purpose in item.get('tags', [])]
            if len(entries) != 1:
                raise ValueError(f'{purpose} 默认字典不唯一或不存在，请明确选择平台字典')
            name = entries[0]['fileName']
            if Path(name).name != name or name in ('.', '..'):
                raise ValueError('字典清单中的文件名无效')
            path = root / name
    if not path.is_file() or path.stat().st_size == 0:
        raise FileNotFoundError(f'{purpose} 字典不存在或为空，请检查工具→字典中的选择（{variable}）')
    return path.resolve()
