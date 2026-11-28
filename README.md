# NPMRC & Yarnrc Auditor for VS Code

Inspect `.npmrc`, `.yarnrc.yml`, `.yarnrc`, `pnpm-workspace.yaml` and `.nvmrc` files in VS Code with zero network calls. Monorepo and CI package manager configs often hide hardcoded plaintext `_authToken` or `npmAuthToken` secrets, disabled TLS checks (`strict-ssl=false`, `enableStrictSsl: false`), insecure `http://` registries, `unsafe-perm=true` root script flags, missing scoped registry pins that invite dependency confusion and unpinned `.nvmrc` tags. This extension parses Node package manager configs statically in plain JavaScript without running npm, Yarn, pnpm or cloud services.

![NPMRC & Yarnrc Auditor showing parsed registries, auth checks, workspace globs and supply-chain findings](https://github.com/theluckystrike/zovo-npmrc-yarnrc-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- npm configuration files (`.npmrc`).
- Yarn Berry and classic Yarn configuration files (`.yarnrc.yml`, `.yarnrc`).
- pnpm workspace definitions (`pnpm-workspace.yaml`, `pnpm-workspace.yml`).
- Node version pin files (`.nvmrc`).

## The free part

- Summary bar shows config format, registry count, auth key count, workspace globs and security findings.
- Config table lists every parsed registry, auth entry, workspace glob and setting with scope, value and risk status.
- Registries & Auth view highlights registry URLs, scoped `@org:registry` pins and token interpolation posture.
- Settings view lists SSL, script execution, audit and linker policies.
- Findings view flags plaintext auth tokens, disabled `strict-ssl`, insecure HTTP registries, `unsafe-perm=true`, enabled lifecycle scripts, disabled audits, missing scoped registry pins and unpinned `.nvmrc` aliases.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown supply-chain, auth-token, SSL and registry audit for one config or a folder, compare two `.npmrc`, `.yarnrc.yml` or `pnpm-workspace.yaml` configs in Markdown, or export Markdown and CSV config inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Enterprise monorepos mix `.npmrc`, `.yarnrc.yml` and `pnpm-workspace.yaml` across packages and CI runners. A local auditor puts plaintext token leaks, TLS disables and dependency confusion risks on one screen without running package installs or sending secrets over the network.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-npmrc-yarnrc-auditor/](https://vscode.zovo.one/extensions/zovo-npmrc-yarnrc-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools include [Package.json Security Auditor](https://open-vsx.org/extension/zovo/zovo-package-json-auditor), [PNPM & Yarn Lockfile Viewer](https://open-vsx.org/extension/zovo/zovo-pnpm-yarn-lock-viewer) and [Secret & Credential Scanner](https://open-vsx.org/extension/zovo/zovo-secret-scanner).
