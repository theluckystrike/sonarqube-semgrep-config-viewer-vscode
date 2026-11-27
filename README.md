# SonarQube & Semgrep Viewer for VS Code

Inspect `sonar-project.properties`, `.semgrep.yml`, `.snyk` and `codeql-config.yml` files in VS Code without running `sonar-scanner`, `semgrep`, `snyk` or `codeql`. Security scanner configs often accumulate broad exclusions like `src/**` or `**/*.js`, disabled quality gates, plaintext `http://` server URLs, hardcoded `sonar.token` credentials, or `.snyk` wildcard ignores with no expiry date. This extension parses those manifests locally in plain JavaScript with zero network or CLI calls.

![SonarQube & Semgrep Viewer showing scanner properties, exclusion blind-spots and security findings](images/screenshot.png)

## What it opens

- `sonar-project.properties`: project key, organization, host URL, source/test roots, coverage and scan exclusions, quality gate wait flag, and credential checks.
- `.semgrep.yml` / `semgrep.yaml`: custom rule IDs, severities, target languages, pattern presence, `paths.exclude` globs, and CWE/OWASP severity alignment.
- `.snyk`: vulnerability ignore entries, affected paths, ignore reasons, expiration timestamps, and code exclusion patterns.
- `codeql-config.yml` / `codeql-config.yaml`: query suites, `paths-ignore` blind spots, and `disable-default-queries` checks.
- Any matching file via the Command Palette or Explorer context menu, with nothing to install and zero cloud or CLI calls.

## The free part

- Summary bar: shows format (`SonarQube Project Config`, `Semgrep Rule Config`, `Snyk Policy Config`, or `CodeQL Config`), line count, total entries, rules, exclusions, hygiene checks, and static findings.
- Entries table: lists every scanner property, SAST rule, exclusion, or ignore entry with scope, value, and finding status.
- Rules view: compares Semgrep rules and CodeQL suites with language, severity, and validation status.
- Exclusions view: highlights SonarQube exclusions, Semgrep `paths.exclude`, Snyk ignores, and CodeQL `paths-ignore` in one place.
- Hygiene Audit view: flags hardcoded `sonar.token` / `sonar.login` values, plaintext `http://` endpoints, `sonar.qualitygate.wait=false`, overly broad exclusions, Snyk wildcard ignores, and missing ignore expiry dates.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown SAST security and blind-spot audit for one file or a folder, compare two scanner configs in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Application security configs are spread across `sonar-project.properties`, `.semgrep.yml`, `.snyk` and `codeql-config.yml`, making it easy to miss a broad exclusion glob, a plaintext host URL, or a permanent wildcard Snyk ignore. A local inspector puts rules, exclusions and static findings in one table.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-sonarqube-semgrep-config-viewer/](https://vscode.zovo.one/extensions/zovo-sonarqube-semgrep-config-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
