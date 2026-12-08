#!/usr/bin/env node
'use strict';
// TinFoil Cross-Platform Local Scanner & Dataset/Rules-Sync Installer (macOS / Linux / Windows).
// Explicit, user-invoked installer for all 20 SAST, SCA, Secret, IaC, and DAST scanners
// in TinFoil's SCANNER_CATALOG plus offline exploit-intel datasets and pinned rule mirrors.
// Never invoked automatically by engine/runner.js or hooks during audits.
// Security invariants:
//   - shell: false everywhere (strict argument arrays, zero piped remote shell installers)
//   - scrubbed child environment (strips NODE_OPTIONS, LD_PRELOAD, DYLD_*, BASH_ENV, etc.)
//   - supports --dry-run, --check/--list, --category, --tools, --no-sudo, --json,
//     --datasets, --rules-sync, and --enclave

const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { SCANNER_CATALOG, detectScannerDbCache, findBinary } = require('../engine/runner');
const { inspectDatasets, isEnclaveMode } = require('../engine/datasets');
const { filterWindowsPathext, getHomeDir } = require('../lib/fs-safe');
const {
  CREW_GRAPH_GIT_URL,
  CREW_GRAPH_REPO_URL,
  FLASHMOB_OWNER,
  installCrewGraphPrebuilt,
  readGraphOwner,
  resolveCrewGraphReleaseAsset,
} = require('../lib/graph-owner');

const VALID_CATEGORIES = Object.freeze(new Set(['sast', 'sca', 'secrets', 'iac', 'dast', 'static', 'graph', 'all']));
const STATIC_CATEGORIES = Object.freeze(new Set(['sast', 'sca', 'secrets', 'iac']));
const COMPANION_TOOL_CATALOG = Object.freeze({
  'crew-graph': Object.freeze({
    id: 'crew-graph',
    name: 'CrewGraph',
    category: 'graph',
    binaries: Object.freeze(['crew-graph']),
    description: 'Standalone pure-Rust 25-language code-graph builder (AGPL-3.0-only) producing .crew/graph.json',
    homepage: CREW_GRAPH_REPO_URL,
  }),
});
const CORE_SYNC_DATASETS = Object.freeze(['cisa-kev-epss', 'osv-rustsec']);
const OPTIONAL_INTEL_DATASETS = Object.freeze(['mitre-cwe-capec']);
const RULES_MIRROR_DATASETS = Object.freeze(['semgrep-rules', 'nuclei-templates']);
const MAX_JSON_REPORT_BYTES = 8192;

const SCRUBBED_ENV_KEYS = Object.freeze(new Set([
  'NODE_OPTIONS',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'DYLD_LIBRARY_PATH',
  'GIT_SSH_COMMAND',
  'GIT_EXEC_PATH',
  'BASH_ENV',
  'ENV',
  'PROMPT_COMMAND',
]));

// Each recipe strategy has:
//   manager: key in PACKAGE_MANAGERS
//   args: argument array passed to the manager binary (shell: false)
//   needsRoot?: true when Linux system package manager requires root/sudo
//   note?: optional platform guidance
const TOOL_INSTALL_RECIPES = Object.freeze({
  semgrep: {
    homepage: 'https://semgrep.dev/docs/getting-started/',
    darwin: [
      { manager: 'brew', args: ['install', 'semgrep'] },
      { manager: 'uv', args: ['tool', 'install', 'semgrep'] },
      { manager: 'pipx', args: ['install', 'semgrep'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'semgrep'] },
    ],
    linux: [
      { manager: 'uv', args: ['tool', 'install', 'semgrep'] },
      { manager: 'pipx', args: ['install', 'semgrep'] },
      { manager: 'brew', args: ['install', 'semgrep'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'semgrep'] },
    ],
    win32: [
      { manager: 'uv', args: ['tool', 'install', 'semgrep'], note: 'Semgrep on Windows is recommended under WSL for full rule parity.' },
      { manager: 'pipx', args: ['install', 'semgrep'], note: 'Semgrep on Windows is recommended under WSL for full rule parity.' },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'semgrep'], note: 'Semgrep on Windows is recommended under WSL for full rule parity.' },
    ],
  },
  codeql: {
    homepage: 'https://github.com/github/codeql-cli-binaries/releases',
    darwin: [
      { manager: 'brew', args: ['install', '--cask', 'codeql'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', '--cask', 'codeql'] },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'GitHub.CodeQL', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'codeql'] },
      { manager: 'choco', args: ['install', 'codeql', '-y'] },
    ],
  },
  bandit: {
    homepage: 'https://bandit.readthedocs.io/',
    darwin: [
      { manager: 'brew', args: ['install', 'bandit'] },
      { manager: 'uv', args: ['tool', 'install', 'bandit'] },
      { manager: 'pipx', args: ['install', 'bandit'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'bandit'] },
    ],
    linux: [
      { manager: 'uv', args: ['tool', 'install', 'bandit'] },
      { manager: 'pipx', args: ['install', 'bandit'] },
      { manager: 'brew', args: ['install', 'bandit'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'bandit'] },
      { manager: 'apt', args: ['install', '-y', 'bandit'], needsRoot: true },
    ],
    win32: [
      { manager: 'uv', args: ['tool', 'install', 'bandit'] },
      { manager: 'pipx', args: ['install', 'bandit'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'bandit'] },
    ],
  },
  gosec: {
    homepage: 'https://github.com/securego/gosec',
    darwin: [
      { manager: 'brew', args: ['install', 'gosec'] },
      { manager: 'go', args: ['install', 'github.com/securego/gosec/v2/cmd/gosec@latest'] },
    ],
    linux: [
      { manager: 'go', args: ['install', 'github.com/securego/gosec/v2/cmd/gosec@latest'] },
      { manager: 'brew', args: ['install', 'gosec'] },
    ],
    win32: [
      { manager: 'scoop', args: ['install', 'gosec'] },
      { manager: 'choco', args: ['install', 'gosec', '-y'] },
      { manager: 'go', args: ['install', 'github.com/securego/gosec/v2/cmd/gosec@latest'] },
    ],
  },
  trivy: {
    homepage: 'https://trivy.dev/latest/getting-started/installation/',
    darwin: [
      { manager: 'brew', args: ['install', 'trivy'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'trivy'] },
      { manager: 'snap', args: ['install', 'trivy'], needsRoot: true },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'trivy'], needsRoot: true },
      { manager: 'dnf', args: ['install', '-y', 'trivy'], needsRoot: true },
      { manager: 'apt', args: ['install', '-y', 'trivy'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'AquaSecurity.Trivy', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'trivy'] },
      { manager: 'choco', args: ['install', 'trivy', '-y'] },
    ],
  },
  grype: {
    homepage: 'https://github.com/anchore/grype',
    darwin: [
      { manager: 'brew', args: ['install', 'grype'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'grype'] },
      { manager: 'go', args: ['install', 'github.com/anchore/grype/cmd/grype@latest'] },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'Anchore.Grype', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'grype'] },
      { manager: 'choco', args: ['install', 'grype', '-y'] },
      { manager: 'go', args: ['install', 'github.com/anchore/grype/cmd/grype@latest'] },
    ],
  },
  syft: {
    homepage: 'https://github.com/anchore/syft',
    darwin: [
      { manager: 'brew', args: ['install', 'syft'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'syft'] },
      { manager: 'go', args: ['install', 'github.com/anchore/syft/cmd/syft@latest'] },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'Anchore.Syft', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'syft'] },
      { manager: 'choco', args: ['install', 'syft', '-y'] },
      { manager: 'go', args: ['install', 'github.com/anchore/syft/cmd/syft@latest'] },
    ],
  },
  'osv-scanner': {
    homepage: 'https://google.github.io/osv-scanner/installation/',
    darwin: [
      { manager: 'brew', args: ['install', 'osv-scanner'] },
      { manager: 'go', args: ['install', 'github.com/google/osv-scanner/v2/cmd/osv-scanner@latest'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'osv-scanner'] },
      { manager: 'go', args: ['install', 'github.com/google/osv-scanner/v2/cmd/osv-scanner@latest'] },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'Google.OSVScanner', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'osv-scanner'] },
      { manager: 'go', args: ['install', 'github.com/google/osv-scanner/v2/cmd/osv-scanner@latest'] },
    ],
  },
  gitleaks: {
    homepage: 'https://github.com/gitleaks/gitleaks',
    darwin: [
      { manager: 'brew', args: ['install', 'gitleaks'] },
      { manager: 'go', args: ['install', 'github.com/zricethezav/gitleaks/v8@latest'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'gitleaks'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'gitleaks'], needsRoot: true },
      { manager: 'go', args: ['install', 'github.com/zricethezav/gitleaks/v8@latest'] },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'Gitleaks.Gitleaks', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'gitleaks'] },
      { manager: 'choco', args: ['install', 'gitleaks', '-y'] },
      { manager: 'go', args: ['install', 'github.com/zricethezav/gitleaks/v8@latest'] },
    ],
  },
  trufflehog: {
    homepage: 'https://github.com/trufflesecurity/trufflehog',
    darwin: [
      { manager: 'brew', args: ['install', 'trufflehog'] },
      { manager: 'go', args: ['install', 'github.com/trufflesecurity/trufflehog/v3@latest'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'trufflehog'] },
      { manager: 'go', args: ['install', 'github.com/trufflesecurity/trufflehog/v3@latest'] },
    ],
    win32: [
      { manager: 'scoop', args: ['install', 'trufflehog'] },
      { manager: 'choco', args: ['install', 'trufflehog', '-y'] },
      { manager: 'go', args: ['install', 'github.com/trufflesecurity/trufflehog/v3@latest'] },
    ],
  },
  checkov: {
    homepage: 'https://www.checkov.io/2.Basics/Installing%20Checkov.html',
    darwin: [
      { manager: 'brew', args: ['install', 'checkov'] },
      { manager: 'uv', args: ['tool', 'install', 'checkov'] },
      { manager: 'pipx', args: ['install', 'checkov'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'checkov'] },
    ],
    linux: [
      { manager: 'uv', args: ['tool', 'install', 'checkov'] },
      { manager: 'pipx', args: ['install', 'checkov'] },
      { manager: 'brew', args: ['install', 'checkov'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'checkov'] },
    ],
    win32: [
      { manager: 'uv', args: ['tool', 'install', 'checkov'] },
      { manager: 'pipx', args: ['install', 'checkov'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'checkov'] },
    ],
  },
  hadolint: {
    homepage: 'https://github.com/hadolint/hadolint',
    darwin: [
      { manager: 'brew', args: ['install', 'hadolint'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'hadolint'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'hadolint-bin'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'Hadolint.Hadolint', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'hadolint'] },
      { manager: 'choco', args: ['install', 'hadolint', '-y'] },
    ],
  },
  nuclei: {
    homepage: 'https://docs.projectdiscovery.io/tools/nuclei/install',
    darwin: [
      { manager: 'brew', args: ['install', 'nuclei'] },
      { manager: 'go', args: ['install', 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'nuclei'] },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'nuclei'], needsRoot: true },
      { manager: 'go', args: ['install', 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest'] },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'ProjectDiscovery.Nuclei', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'nuclei'] },
      { manager: 'choco', args: ['install', 'nuclei', '-y'] },
      { manager: 'go', args: ['install', 'github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest'] },
    ],
  },
  zap: {
    homepage: 'https://www.zaproxy.org/download/',
    darwin: [
      { manager: 'brew', args: ['install', '--cask', 'zap'] },
    ],
    linux: [
      { manager: 'snap', args: ['install', 'zaproxy', '--classic'], needsRoot: true },
      { manager: 'apt', args: ['install', '-y', 'zaproxy'], needsRoot: true },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'zaproxy'], needsRoot: true },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'OWASP.ZAP', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'extras/zap'] },
      { manager: 'choco', args: ['install', 'zap', '-y'] },
    ],
  },
  schemathesis: {
    homepage: 'https://schemathesis.readthedocs.io/en/stable/installation/',
    darwin: [
      { manager: 'uv', args: ['tool', 'install', 'schemathesis'] },
      { manager: 'pipx', args: ['install', 'schemathesis'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'schemathesis'] },
    ],
    linux: [
      { manager: 'uv', args: ['tool', 'install', 'schemathesis'] },
      { manager: 'pipx', args: ['install', 'schemathesis'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'schemathesis'] },
    ],
    win32: [
      { manager: 'uv', args: ['tool', 'install', 'schemathesis'] },
      { manager: 'pipx', args: ['install', 'schemathesis'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'schemathesis'] },
    ],
  },
  ffuf: {
    homepage: 'https://github.com/ffuf/ffuf',
    darwin: [
      { manager: 'brew', args: ['install', 'ffuf'] },
      { manager: 'go', args: ['install', 'github.com/ffuf/ffuf/v2@latest'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'ffuf'] },
      { manager: 'apt', args: ['install', '-y', 'ffuf'], needsRoot: true },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'ffuf'], needsRoot: true },
      { manager: 'go', args: ['install', 'github.com/ffuf/ffuf/v2@latest'] },
    ],
    win32: [
      { manager: 'scoop', args: ['install', 'ffuf'] },
      { manager: 'choco', args: ['install', 'ffuf', '-y'] },
      { manager: 'go', args: ['install', 'github.com/ffuf/ffuf/v2@latest'] },
    ],
  },
  dalfox: {
    homepage: 'https://github.com/hahwul/dalfox',
    darwin: [
      { manager: 'brew', args: ['install', 'dalfox'] },
      { manager: 'go', args: ['install', 'github.com/hahwul/dalfox/v2@latest'] },
    ],
    linux: [
      { manager: 'brew', args: ['install', 'dalfox'] },
      { manager: 'go', args: ['install', 'github.com/hahwul/dalfox/v2@latest'] },
    ],
    win32: [
      { manager: 'scoop', args: ['install', 'dalfox'] },
      { manager: 'go', args: ['install', 'github.com/hahwul/dalfox/v2@latest'] },
    ],
  },
  sqlmap: {
    homepage: 'https://sqlmap.org/',
    darwin: [
      { manager: 'brew', args: ['install', 'sqlmap'] },
      { manager: 'uv', args: ['tool', 'install', 'sqlmap'] },
      { manager: 'pipx', args: ['install', 'sqlmap'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'sqlmap'] },
    ],
    linux: [
      { manager: 'uv', args: ['tool', 'install', 'sqlmap'] },
      { manager: 'pipx', args: ['install', 'sqlmap'] },
      { manager: 'apt', args: ['install', '-y', 'sqlmap'], needsRoot: true },
      { manager: 'dnf', args: ['install', '-y', 'sqlmap'], needsRoot: true },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'sqlmap'], needsRoot: true },
      { manager: 'brew', args: ['install', 'sqlmap'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'sqlmap'] },
    ],
    win32: [
      { manager: 'winget', args: ['install', '--id', 'sqlmap.sqlmap', '-e', '--accept-package-agreements', '--accept-source-agreements'] },
      { manager: 'scoop', args: ['install', 'sqlmap'] },
      { manager: 'choco', args: ['install', 'sqlmap', '-y'] },
      { manager: 'uv', args: ['tool', 'install', 'sqlmap'] },
      { manager: 'pipx', args: ['install', 'sqlmap'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'sqlmap'] },
    ],
  },
  nikto: {
    homepage: 'https://github.com/sullo/nikto',
    darwin: [
      { manager: 'brew', args: ['install', 'nikto'] },
    ],
    linux: [
      { manager: 'apt', args: ['install', '-y', 'nikto'], needsRoot: true },
      { manager: 'dnf', args: ['install', '-y', 'nikto'], needsRoot: true },
      { manager: 'pacman', args: ['-S', '--noconfirm', 'nikto'], needsRoot: true },
      { manager: 'brew', args: ['install', 'nikto'] },
    ],
    win32: [
      { manager: 'choco', args: ['install', 'nikto', '-y'] },
    ],
  },
  wapiti: {
    homepage: 'https://wapiti-scanner.github.io/',
    darwin: [
      { manager: 'uv', args: ['tool', 'install', 'wapiti3'] },
      { manager: 'pipx', args: ['install', 'wapiti3'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'wapiti3'] },
    ],
    linux: [
      { manager: 'uv', args: ['tool', 'install', 'wapiti3'] },
      { manager: 'pipx', args: ['install', 'wapiti3'] },
      { manager: 'apt', args: ['install', '-y', 'wapiti'], needsRoot: true },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'wapiti3'] },
    ],
    win32: [
      { manager: 'uv', args: ['tool', 'install', 'wapiti3'] },
      { manager: 'pipx', args: ['install', 'wapiti3'] },
      { manager: 'pip', args: ['-m', 'pip', 'install', '--user', 'wapiti3'] },
    ],
  },
  'crew-graph': {
    homepage: CREW_GRAPH_REPO_URL,
    darwin: [
      {
        manager: 'prebuilt',
        args: ['--install-crew-graph-prebuilt'],
        note: 'Downloads SHA-256-verified prebuilt crew-graph binary from https://github.com/openasocket/crew-graph/releases/latest into ~/.local/bin.',
      },
      {
        manager: 'cargo',
        args: ['install', '--git', CREW_GRAPH_GIT_URL, '--locked', 'crew-graph'],
        note: 'Builds crew-graph (25 languages, zero C deps) from source into ~/.cargo/bin (requires Rust 1.80+).',
      },
    ],
    linux: [
      {
        manager: 'prebuilt',
        args: ['--install-crew-graph-prebuilt'],
        note: 'Downloads SHA-256-verified prebuilt crew-graph binary from https://github.com/openasocket/crew-graph/releases/latest into ~/.local/bin.',
      },
      {
        manager: 'cargo',
        args: ['install', '--git', CREW_GRAPH_GIT_URL, '--locked', 'crew-graph'],
        note: 'Builds crew-graph (25 languages, zero C deps) from source into ~/.cargo/bin (requires Rust 1.80+).',
      },
    ],
    win32: [
      {
        manager: 'prebuilt',
        args: ['--install-crew-graph-prebuilt'],
        note: 'Downloads SHA-256-verified prebuilt crew-graph binary from https://github.com/openasocket/crew-graph/releases/latest into %USERPROFILE%\\.local\\bin.',
      },
      {
        manager: 'cargo',
        args: ['install', '--git', CREW_GRAPH_GIT_URL, '--locked', 'crew-graph'],
        note: 'Builds crew-graph (25 languages, zero C deps) from source into %USERPROFILE%\\.cargo\\bin (requires Rust 1.80+).',
      },
    ],
  },
});

const PACKAGE_MANAGER_BINARIES = Object.freeze({
  brew: ['brew'],
  cargo: ['cargo'],
  uv: ['uv'],
  pipx: ['pipx'],
  pip: ['python3', 'python', 'py'],
  go: ['go'],
  apt: ['apt-get'],
  dnf: ['dnf'],
  pacman: ['pacman'],
  snap: ['snap'],
  winget: ['winget'],
  scoop: ['scoop'],
  choco: ['choco'],
  sudo: ['sudo'],
});

function scrubChildEnv(env = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(env || {})) {
    if (!SCRUBBED_ENV_KEYS.has(k.toUpperCase())) clean[k] = v;
  }
  return clean;
}

function getEnvCaseInsensitive(env, name) {
  if (!env || typeof env !== 'object') return undefined;
  if (Object.prototype.hasOwnProperty.call(env, name)) return env[name];
  const upper = String(name || '').toUpperCase();
  for (const [k, v] of Object.entries(env)) {
    if (k.toUpperCase() === upper) return v;
  }
  return undefined;
}

function findExecutable(binName, env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const isWin = platform === 'win32';
  const home = getHomeDir(env);
  const pathSep = isWin ? ';' : ':';
  const rawPathVal = getEnvCaseInsensitive(env, 'PATH');
  const rawDirs = String(rawPathVal || '').split(pathSep).filter(Boolean);
  const extraDirs = options.includeDefaultDirs === false
    ? []
    : (isWin
      ? [
        path.join(home, 'scoop', 'shims'),
        path.join(home, 'go', 'bin'),
        path.join(home, '.local', 'bin'),
        path.join(home, '.cargo', 'bin'),
      ]
      : [
        '/opt/homebrew/bin',
        '/usr/local/bin',
        '/home/linuxbrew/.linuxbrew/bin',
        path.join(home, '.local', 'bin'),
        path.join(home, '.cargo', 'bin'),
        path.join(home, 'go', 'bin'),
        '/Applications/ZAP.app/Contents/Java',
      ]);
  const dirs = [...new Set([...rawDirs, ...extraDirs])];
  const exts = isWin ? filterWindowsPathext(getEnvCaseInsensitive(env, 'PATHEXT')) : [''];

  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, isWin ? `${binName}${ext}` : binName);
      try {
        const st = fs.statSync(candidate);
        if (!st.isFile()) continue;
        if (!isWin) fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch { /* next */ }
    }
  }
  return null;
}

function detectPackageManagers(env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  const detected = {};
  for (const [mgr, bins] of Object.entries(PACKAGE_MANAGER_BINARIES)) {
    for (const bin of bins) {
      const found = findExecutable(bin, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
      if (found) {
        detected[mgr] = found;
        break;
      }
    }
  }
  return detected;
}

function getToolSpec(toolId) {
  return SCANNER_CATALOG[toolId] || COMPANION_TOOL_CATALOG[toolId] || null;
}

function detectScannerBinary(toolId, env = process.env, options = {}) {
  const spec = getToolSpec(toolId);
  if (!spec) return null;
  const targetPlatform = options.platform || process.platform;
  const sameHostPlatform = targetPlatform === process.platform;
  for (const bin of spec.binaries) {
    if (toolId === 'schemathesis' && bin === 'st') continue;
    const found = findExecutable(bin, env, options) || (sameHostPlatform ? findBinary(bin, env, options) : null);
    if (found) return found;
  }
  return null;
}

function normalizePlatform(rawPlatform) {
  const p = String(rawPlatform || process.platform).trim().toLowerCase();
  if (p === 'macos' || p === 'mac' || p === 'osx' || p === 'darwin') return 'darwin';
  if (p === 'linux') return 'linux';
  if (p === 'windows' || p === 'win' || p === 'win32') return 'win32';
  throw new Error(`Unsupported platform "${rawPlatform}". Expected darwin, linux, or win32.`);
}

function selectTargetTools({ tools = [], categories = [] } = {}) {
  const scannerIds = Object.keys(SCANNER_CATALOG);
  const companionIds = Object.keys(COMPANION_TOOL_CATALOG);
  const allValidIds = [...scannerIds, ...companionIds];
  if (tools.length > 0) {
    const unknown = tools.filter((id) => !getToolSpec(id));
    if (unknown.length > 0) {
      throw new Error(`Unknown scanner tool ID(s): ${unknown.join(', ')}. Valid IDs: ${allValidIds.join(', ')}`);
    }
    return [...new Set(tools)];
  }
  if (categories.length === 0 || categories.includes('all')) {
    return scannerIds;
  }
  const wantedCats = new Set();
  for (const cat of categories) {
    if (!VALID_CATEGORIES.has(cat)) {
      throw new Error(`Unknown category "${cat}". Valid categories: sast, sca, secrets, iac, dast, static, graph, all`);
    }
    if (cat === 'static') {
      for (const c of STATIC_CATEGORIES) wantedCats.add(c);
    } else {
      wantedCats.add(cat);
    }
  }
  return allValidIds.filter((id) => wantedCats.has(getToolSpec(id).category));
}

function resolveInstallCommand(toolId, {
  platform = process.platform,
  arch = process.arch,
  managers = {},
  noSudo = false,
  fromSource = false,
  isRoot = (typeof process.getuid === 'function' ? process.getuid() === 0 : false),
} = {}) {
  const plat = normalizePlatform(platform);
  const recipe = TOOL_INSTALL_RECIPES[toolId];
  if (!recipe) return null;
  const strategies = recipe[plat] || [];

  for (const strat of strategies) {
    if (strat.manager === 'prebuilt') {
      if (fromSource) continue;
      const release = resolveCrewGraphReleaseAsset(plat, arch);
      if (!release) continue;
      return {
        manager: 'prebuilt',
        binary: process.execPath,
        args: [__filename, '--install-crew-graph-prebuilt', '--platform', plat, '--arch', String(arch)],
        display: `prebuilt SHA-256 release (${release.asset})`,
        releaseAsset: release.asset,
        archiveUrl: release.archiveUrl,
        checksumsUrl: release.checksumsUrl,
        note: strat.note || null,
        homepage: recipe.homepage,
      };
    }

    const mgrBin = managers[strat.manager];
    if (!mgrBin) continue;

    if (strat.needsRoot && plat === 'linux' && !isRoot) {
      if (noSudo || !managers.sudo) continue;
      return {
        manager: strat.manager,
        binary: managers.sudo,
        args: [mgrBin, ...strat.args],
        display: `sudo ${path.basename(mgrBin)} ${strat.args.join(' ')}`,
        note: strat.note || null,
        homepage: recipe.homepage,
      };
    }

    return {
      manager: strat.manager,
      binary: mgrBin,
      args: [...strat.args],
      display: `${path.basename(mgrBin)} ${strat.args.join(' ')}`,
      note: strat.note || null,
      homepage: recipe.homepage,
    };
  }

  return {
    manager: null,
    binary: null,
    args: [],
    display: null,
    note: `No supported package manager found on PATH for ${toolId} on ${plat}. Install manually: ${recipe.homepage}`,
    homepage: recipe.homepage,
    suggestedManagers: [...new Set(strategies.map((s) => s.manager))],
  };
}

function buildDatasetSyncPlan({
  env = process.env,
  includeDatasets = false,
  includeRulesSync = false,
  includeWarmDb = false,
  enclave = undefined,
  platform = process.platform,
  includeDefaultDirs = undefined,
  includeMitreCweCapec = false,
} = {}) {
  const effectiveEnv = env || process.env;
  const plat = normalizePlatform(platform || process.platform);
  const enclaveActive = isEnclaveMode(effectiveEnv, { enclave });
  const crewBinary = findExecutable('crew', effectiveEnv, {
    platform: plat,
    includeDefaultDirs,
  });

  let inspection;
  let rootError = null;
  try {
    inspection = inspectDatasets(effectiveEnv, { enclave: enclaveActive });
  } catch (err) {
    const code = (err && err.code) || 'DATASET_INTEGRITY_ERROR';
    const safeMsg = String((err && err.message) || 'Dataset root integrity check failed')
      .replace(/(?:[A-Za-z]:\\|\/)(?:[^\s:'"`<>|/\\]+[/\\])+[^\s:'"`<>|]*/g, '<local-path>')
      .slice(0, 160);
    rootError = { code, message: safeMsg };
    inspection = {
      ok: false,
      enclave: enclaveActive,
      offlineOnly: true,
      datasets: {},
      installed: [],
      missing: [],
      tampered: [],
      notChecked: [`datasets-root (${code}: ${safeMsg})`],
    };
  }

  const items = [];

  if (includeDatasets) {
    const intelIds = [...CORE_SYNC_DATASETS, ...OPTIONAL_INTEL_DATASETS];
    const intelTampered = intelIds.filter((id) => inspection.tampered.includes(id));
    const intelIntegrityOk = !rootError && intelTampered.length === 0;
    const requestedDatasets = includeMitreCweCapec
      ? [...CORE_SYNC_DATASETS, ...OPTIONAL_INTEL_DATASETS]
      : [...CORE_SYNC_DATASETS];
    const optionalDatasets = includeMitreCweCapec ? [] : [...OPTIONAL_INTEL_DATASETS];

    if (enclaveActive) {
      items.push({
        id: 'datasets-intel',
        kind: 'datasets',
        datasets: requestedDatasets,
        optionalDatasets,
        action: 'enclave-offline-check-only',
        binary: null,
        args: [],
        command: null,
        integrityOk: intelIntegrityOk,
        note: intelIntegrityOk
          ? 'Enclave mode active (--enclave / CREW_ENCLAVE=1): remote dataset sync disabled; offline local SHA-256 verification only.'
          : `Enclave mode active: local dataset integrity check failed (${intelTampered.join(', ') || (rootError && rootError.code) || 'error'}); remote sync disabled.`,
      });
    } else if (rootError) {
      items.push({
        id: 'datasets-intel',
        kind: 'datasets',
        datasets: requestedDatasets,
        optionalDatasets,
        action: 'blocked-integrity',
        binary: null,
        args: [],
        command: null,
        integrityOk: false,
        note: `Blocked by dataset root integrity failure (${rootError.code}).`,
      });
    } else if (crewBinary) {
      const args = ['datasets', 'sync', '--dataset', 'cisa-kev-epss', '--dataset', 'osv-rustsec'];
      if (includeMitreCweCapec) {
        args.push('--dataset', 'mitre-cwe-capec');
      }
      items.push({
        id: 'datasets-intel',
        kind: 'datasets',
        datasets: requestedDatasets,
        optionalDatasets,
        action: 'sync',
        binary: crewBinary,
        args,
        command: `crew ${args.join(' ')}`,
        optionalCommand: includeMitreCweCapec ? null : 'crew datasets sync --dataset mitre-cwe-capec',
        integrityOk: intelIntegrityOk,
        note: 'Syncs offline exploit-intelligence datasets via Crew CLI (shell: false, scrubbed env). Built-in OWASP CWE->CAPEC fallback remains active if mitre-cwe-capec is unsynced.',
      });
    } else {
      items.push({
        id: 'datasets-intel',
        kind: 'datasets',
        datasets: requestedDatasets,
        optionalDatasets,
        action: 'manual-required',
        binary: null,
        args: [],
        command: null,
        integrityOk: intelIntegrityOk,
        note: 'crew CLI not found on PATH. Install the Crew CLI to run `crew datasets sync --dataset cisa-kev-epss --dataset osv-rustsec`, or mirror verified bundles with current.json SHA-256 manifests under $CREW_CONFIG_DIR/datasets/.',
      });
    }
  }

  if (includeRulesSync) {
    for (const mirrorId of RULES_MIRROR_DATASETS) {
      const info = (inspection.datasets && inspection.datasets[mirrorId]) || {
        id: mirrorId,
        kind: 'mirror',
        status: 'missing',
        version: null,
        fileCount: 0,
        manifestSha256: null,
      };
      const mirrorStatus = info.status || 'missing';
      const mirrorIntegrityOk = !rootError && mirrorStatus !== 'tampered' && mirrorStatus !== 'symlink-rejected';
      const baseItem = {
        id: mirrorId,
        kind: 'rules-mirror',
        datasets: [mirrorId],
        mirrorStatus,
        version: info.version || null,
        fileCount: Number(info.fileCount) || 0,
        manifestSha256: info.manifestSha256 || null,
        ...(info.errorCode ? { errorCode: info.errorCode } : {}),
        integrityOk: mirrorIntegrityOk,
      };

      if (enclaveActive) {
        items.push({
          ...baseItem,
          action: 'enclave-offline-check-only',
          binary: null,
          args: [],
          command: null,
          note: mirrorStatus === 'verified'
            ? `Enclave mode active: pinned local ${mirrorId} mirror SHA-256 verified (${baseItem.fileCount} file(s)); remote sync disabled.`
            : (mirrorIntegrityOk
              ? `Enclave mode active: local ${mirrorId} mirror is ${mirrorStatus} under $CREW_CONFIG_DIR/datasets/${mirrorId}; remote sync disabled.`
              : `Enclave mode active: local ${mirrorId} mirror failed integrity verification (${info.errorCode || (rootError && rootError.code) || 'error'}); remote sync disabled.`),
        });
      } else if (rootError) {
        items.push({
          ...baseItem,
          action: 'blocked-integrity',
          binary: null,
          args: [],
          command: null,
          note: `Blocked by dataset root integrity failure (${rootError.code}).`,
        });
      } else if (crewBinary) {
        const args = ['datasets', 'sync', '--dataset', mirrorId];
        items.push({
          ...baseItem,
          action: 'sync',
          binary: crewBinary,
          args,
          command: `crew ${args.join(' ')}`,
          note: `Syncs pinned local ${mirrorId} mirror under $CREW_CONFIG_DIR/datasets/${mirrorId} with SHA-256 current.json verification (shell: false).`,
        });
      } else if (mirrorStatus === 'verified') {
        items.push({
          ...baseItem,
          action: 'verified-local',
          binary: null,
          args: [],
          command: null,
          note: `Pinned local ${mirrorId} mirror verified via SHA-256 (${baseItem.fileCount} file(s)). Install crew CLI to refresh updates.`,
        });
      } else {
        items.push({
          ...baseItem,
          action: 'manual-required',
          binary: null,
          args: [],
          command: null,
          note: `crew CLI not found on PATH and local ${mirrorId} mirror is ${mirrorStatus}. Install crew CLI or mirror verified files with current.json SHA-256 digests under $CREW_CONFIG_DIR/datasets/${mirrorId}/.`,
        });
      }
    }
  }

  const scannerDbSpecs = [
    { id: 'trivy-db', toolId: 'trivy', args: ['image', '--download-db-only'], display: 'trivy image --download-db-only' },
    { id: 'grype-db', toolId: 'grype', args: ['db', 'update'], display: 'grype db update' },
  ];
  const scannerDbCaches = {};
  for (const spec of scannerDbSpecs) {
    const bin = detectScannerBinary(spec.toolId, effectiveEnv, { platform: plat, includeDefaultDirs });
    if (!bin) {
      scannerDbCaches[spec.toolId] = 'not-installed';
    } else {
      const cacheInfo = detectScannerDbCache(spec.toolId, effectiveEnv, plat);
      scannerDbCaches[spec.toolId] = cacheInfo && cacheInfo.initialized ? 'ready' : 'uninitialized';
    }
    if (includeWarmDb) {
      const cacheState = scannerDbCaches[spec.toolId];
      if (!bin) {
        items.push({
          id: spec.id,
          kind: 'scanner-db',
          datasets: [spec.id],
          dbCacheStatus: 'not-installed',
          action: 'manual-required',
          binary: null,
          args: [],
          command: null,
          integrityOk: true,
          note: `${spec.toolId} is not installed on PATH; install ${spec.toolId} before pre-warming its vulnerability DB.`,
        });
      } else if (enclaveActive) {
        items.push({
          id: spec.id,
          kind: 'scanner-db',
          datasets: [spec.id],
          dbCacheStatus: cacheState,
          action: 'enclave-offline-check-only',
          binary: null,
          args: [],
          command: null,
          integrityOk: true,
          note: cacheState === 'ready'
            ? `Enclave mode active: local ${spec.toolId} vulnerability DB cache is ready; remote DB update disabled.`
            : `Enclave mode active: local ${spec.toolId} vulnerability DB cache is uninitialized; remote DB update disabled.`,
        });
      } else {
        items.push({
          id: spec.id,
          kind: 'scanner-db',
          datasets: [spec.id],
          dbCacheStatus: cacheState,
          action: 'sync',
          binary: bin,
          args: [...spec.args],
          command: spec.display,
          integrityOk: true,
          note: `Pre-warms local ${spec.toolId} vulnerability DB cache (shell: false, scrubbed env) to avoid first-run scan timeouts.`,
        });
      }
    }
  }

  return {
    enabled: Boolean(includeDatasets || includeRulesSync || includeWarmDb),
    includeDatasets: Boolean(includeDatasets),
    includeRulesSync: Boolean(includeRulesSync),
    includeWarmDb: Boolean(includeWarmDb),
    enclave: enclaveActive,
    offlineOnly: enclaveActive,
    crewBinary: crewBinary || null,
    scannerDbCaches,
    ok: !rootError && Boolean(inspection.ok),
    rootError,
    inspection: {
      installed: inspection.installed,
      missing: inspection.missing,
      tampered: inspection.tampered,
      notChecked: inspection.notChecked,
    },
    datasets: inspection.datasets,
    items,
  };
}

function buildInstallPlan(options = {}) {
  const env = options.env || process.env;
  const platform = normalizePlatform(options.platform || process.platform);
  const enclave = isEnclaveMode(env, { enclave: options.enclave });
  const includeDatasets = Boolean(options.datasets || options.includeDatasets);
  const includeRulesSync = Boolean(options.rulesSync || options.includeRulesSync);
  const includeWarmDb = Boolean(options.warmDb || options.includeWarmDb);
  const managers = options.managers || detectPackageManagers(env, {
    platform,
    includeDefaultDirs: options.includeDefaultDirs,
  });
  const selectedIds = options.skipTools
    ? []
    : selectTargetTools({
      tools: options.tools || [],
      categories: options.categories || [],
    });
  const noSudo = Boolean(options.noSudo);
  const fromSource = Boolean(options.fromSource);
  const arch = options.arch || process.arch;
  const isRoot = typeof options.isRoot === 'boolean'
    ? options.isRoot
    : (typeof process.getuid === 'function' ? process.getuid() === 0 : false);
  const needsGraphOwnershipCheck = selectedIds.includes('crew-graph');
  const graphOwner = needsGraphOwnershipCheck
    ? readGraphOwner({ env, crewConfigDir: options.crewConfigDir })
    : null;

  const items = selectedIds.map((id) => {
    const spec = getToolSpec(id);
    const installedPath = options.skipDetectInstalled
      ? null
      : detectScannerBinary(id, env, { platform, includeDefaultDirs: options.includeDefaultDirs });
    if (id === 'crew-graph' && graphOwner && graphOwner.ownedByFlashmob) {
      return {
        id,
        category: spec.category,
        binaries: spec.binaries,
        installed: Boolean(installedPath),
        installedPath: installedPath || null,
        action: 'managed-by-flashmob',
        managedBy: FLASHMOB_OWNER,
        owner: FLASHMOB_OWNER,
        delegateCommand: 'crew-flashmob graph refresh',
        manager: null,
        binary: null,
        args: [],
        command: null,
        note: 'Graph tooling is owned by crew-flashmob ($CREW_CONFIG_DIR/graph-owner.json). Manage or refresh via `crew-flashmob graph build` / `crew-flashmob graph refresh`.',
        homepage: CREW_GRAPH_REPO_URL,
        suggestedManagers: [],
      };
    }
    const plan = resolveInstallCommand(id, { platform, arch, managers, noSudo, fromSource, isRoot });
    if (!installedPath && enclave) {
      return {
        id,
        category: spec.category,
        binaries: spec.binaries,
        installed: false,
        installedPath: null,
        action: 'enclave-offline-check-only',
        manager: null,
        binary: null,
        args: [],
        command: null,
        note: 'Enclave mode active (--enclave / CREW_ENCLAVE=1): remote scanner install disabled; offline local check only.',
        homepage: plan ? plan.homepage : null,
        suggestedManagers: [],
      };
    }
    return {
      id,
      category: spec.category,
      binaries: spec.binaries,
      installed: Boolean(installedPath),
      installedPath: installedPath || null,
      action: installedPath
        ? 'already-installed'
        : (plan && plan.binary ? 'install' : 'manual-required'),
      manager: plan ? plan.manager : null,
      binary: plan ? plan.binary : null,
      args: plan ? plan.args : [],
      command: plan ? plan.display : null,
      ...(plan && plan.releaseAsset ? { releaseAsset: plan.releaseAsset } : {}),
      note: plan ? plan.note : null,
      homepage: plan ? plan.homepage : null,
      suggestedManagers: (plan && plan.suggestedManagers) || [],
    };
  });

  const datasetSync = (includeDatasets || includeRulesSync || includeWarmDb)
    ? buildDatasetSyncPlan({
      env,
      includeDatasets,
      includeRulesSync,
      includeWarmDb,
      enclave,
      platform,
      includeDefaultDirs: options.includeDefaultDirs,
      includeMitreCweCapec: Boolean(options.includeMitreCweCapec),
    })
    : null;

  return {
    platform,
    enclave,
    managers: Object.keys(managers).sort(),
    totalSelected: items.length,
    alreadyInstalled: items.filter((i) => i.installed).length,
    toInstall: items.filter((i) => i.action === 'install').length,
    manualRequired: items.filter((i) => i.action === 'manual-required').length,
    ...(enclave ? { enclaveOfflineOnly: items.filter((i) => i.action === 'enclave-offline-check-only').length } : {}),
    items,
    ...(datasetSync ? { datasetSync } : {}),
  };
}

function resolveWindowsSafeInvocation(binary, args, env = process.env, options = {}) {
  const platform = options.platform || process.platform;
  if (platform !== 'win32' || typeof binary !== 'string') {
    return { binary, args };
  }
  const lower = binary.toLowerCase();
  if (!lower.endsWith('.cmd') && !lower.endsWith('.bat')) {
    return { binary, args };
  }
  // Prefer sibling .ps1 executed directly by pwsh/powershell (shell: false, avoids cmd.exe /c & CVE-2024-27980 EINVAL)
  const siblingPs1 = binary.slice(0, -4) + '.ps1';
  try {
    const st = fs.lstatSync(siblingPs1);
    if (st.isFile() && !st.isSymbolicLink()) {
      const pwsh = findExecutable('pwsh', env, { platform }) || findExecutable('powershell', env, { platform }) || 'powershell.exe';
      return {
        binary: pwsh,
        args: ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', siblingPs1, ...args],
      };
    }
  } catch { /* no regular sibling .ps1 */ }
  return { binary, args };
}

function executeInstallPlan(plan, options = {}) {
  const dryRun = Boolean(options.dryRun);
  const env = scrubChildEnv(options.env || process.env);
  const spawnFn = options.spawnFn || spawnSync;
  const failFast = Boolean(options.failFast);
  const timeoutMs = Math.max(10000, Number(options.timeoutMs) || 300000);
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
  const onDatasetProgress = typeof options.onDatasetProgress === 'function' ? options.onDatasetProgress : null;
  const enclaveActive = Boolean(plan.enclave) || isEnclaveMode(options.env || process.env, { enclave: options.enclave });

  const results = [];
  let aborted = false;
  for (const item of plan.items || []) {
    if (item.action === 'already-installed') {
      const rec = { ...item, status: 'skipped-installed', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'managed-by-flashmob') {
      const rec = { ...item, status: 'managed-by-flashmob', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'enclave-offline-check-only') {
      const rec = { ...item, status: 'enclave-offline-check-only', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (item.action === 'manual-required' || !item.binary) {
      const rec = { ...item, status: 'manual-required', ok: false };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (dryRun) {
      const rec = { ...item, status: 'would-install', ok: true };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }
    if (enclaveActive) {
      const rec = {
        ...item,
        status: 'enclave-offline-check-only',
        ok: true,
        note: 'Enclave mode active: refused remote scanner install.',
      };
      results.push(rec);
      if (onProgress) onProgress(rec);
      continue;
    }

    const inv = resolveWindowsSafeInvocation(item.binary, item.args, env, { platform: plan.platform });
    const res = spawnFn(inv.binary, inv.args, {
      env,
      encoding: 'utf8',
      timeout: timeoutMs,
      shell: false,
      stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
    });
    const ok = !res.error && res.status === 0;
    const rec = {
      ...item,
      status: ok ? 'installed' : 'failed',
      ok,
      exitCode: typeof res.status === 'number' ? res.status : -1,
      error: res.error ? res.error.message : (!ok ? String(res.stderr || res.stdout || '').trim().slice(0, 400) : null),
    };
    results.push(rec);
    if (onProgress) onProgress(rec);
    if (!ok && failFast) {
      aborted = true;
      break;
    }
  }

  let datasetSyncReport = null;
  if (plan.datasetSync && Array.isArray(plan.datasetSync.items)) {
    const dsPlan = plan.datasetSync;
    const dsEnclave = enclaveActive || Boolean(dsPlan.enclave);
    const dsResults = [];

    for (const dsItem of dsPlan.items) {
      if (aborted) break;

      if (dsItem.action === 'enclave-offline-check-only') {
        const rec = { ...dsItem, status: 'enclave-offline-check-only', ok: dsItem.integrityOk !== false };
        dsResults.push(rec);
        if (onDatasetProgress) onDatasetProgress(rec);
        continue;
      }
      if (dsItem.action === 'verified-local') {
        const rec = { ...dsItem, status: 'verified-local', ok: true };
        dsResults.push(rec);
        if (onDatasetProgress) onDatasetProgress(rec);
        continue;
      }
      if (dsItem.action === 'blocked-integrity') {
        const rec = { ...dsItem, status: 'blocked-integrity', ok: false };
        dsResults.push(rec);
        if (onDatasetProgress) onDatasetProgress(rec);
        continue;
      }
      if (dsItem.action === 'manual-required' || !dsItem.binary) {
        const rec = { ...dsItem, status: 'manual-required', ok: false };
        dsResults.push(rec);
        if (onDatasetProgress) onDatasetProgress(rec);
        continue;
      }
      if (dsEnclave) {
        const rec = {
          ...dsItem,
          status: 'enclave-offline-check-only',
          ok: dsItem.integrityOk !== false,
          note: 'Enclave mode active: refused remote dataset/rules sync.',
        };
        dsResults.push(rec);
        if (onDatasetProgress) onDatasetProgress(rec);
        continue;
      }
      if (dryRun) {
        const rec = { ...dsItem, status: 'would-sync', ok: true };
        dsResults.push(rec);
        if (onDatasetProgress) onDatasetProgress(rec);
        continue;
      }

      const inv = resolveWindowsSafeInvocation(dsItem.binary, dsItem.args, env, { platform: plan.platform });
      const res = spawnFn(inv.binary, inv.args, {
        env,
        encoding: 'utf8',
        timeout: timeoutMs,
        shell: false,
        stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
      });
      const ok = !res.error && res.status === 0;
      const rec = {
        ...dsItem,
        status: ok ? 'synced' : 'failed',
        ok,
        exitCode: typeof res.status === 'number' ? res.status : -1,
        error: res.error ? res.error.message : (!ok ? String(res.stderr || res.stdout || '').trim().slice(0, 400) : null),
      };
      dsResults.push(rec);
      if (onDatasetProgress) onDatasetProgress(rec);
      if (!ok && failFast) break;
    }

    const dsFailed = dsResults.filter((r) => r.status === 'failed').length;
    const dsBlocked = dsResults.filter((r) => r.status === 'blocked-integrity').length;
    datasetSyncReport = {
      enabled: true,
      includeDatasets: Boolean(dsPlan.includeDatasets),
      includeRulesSync: Boolean(dsPlan.includeRulesSync),
      includeWarmDb: Boolean(dsPlan.includeWarmDb),
      enclave: dsEnclave,
      offlineOnly: dsEnclave,
      crewBinary: dsPlan.crewBinary || null,
      ...(dsPlan.scannerDbCaches ? { scannerDbCaches: dsPlan.scannerDbCaches } : {}),
      ok: Boolean(dsPlan.ok) && dsFailed === 0 && dsBlocked === 0,
      rootError: dsPlan.rootError || null,
      installed: dsPlan.inspection ? dsPlan.inspection.installed : [],
      missing: dsPlan.inspection ? dsPlan.inspection.missing : [],
      tampered: dsPlan.inspection ? dsPlan.inspection.tampered : [],
      datasets: dsPlan.datasets || {},
      notChecked: dsPlan.inspection ? dsPlan.inspection.notChecked : [],
      summary: {
        total: dsResults.length,
        synced: dsResults.filter((r) => r.status === 'synced').length,
        wouldSync: dsResults.filter((r) => r.status === 'would-sync').length,
        verifiedLocal: dsResults.filter((r) => r.status === 'verified-local').length,
        enclaveOfflineOnly: dsResults.filter((r) => r.status === 'enclave-offline-check-only').length,
        manualRequired: dsResults.filter((r) => r.status === 'manual-required').length,
        blockedIntegrity: dsBlocked,
        failed: dsFailed,
      },
      results: dsResults,
    };
  }

  const installedCount = results.filter((r) => r.status === 'installed').length;
  const failedCount = results.filter((r) => r.status === 'failed').length;
  const manualCount = results.filter((r) => r.status === 'manual-required').length;
  const enclaveOnlyCount = results.filter((r) => r.status === 'enclave-offline-check-only').length;
  const managedByFlashmobCount = results.filter((r) => r.status === 'managed-by-flashmob').length;
  return {
    platform: plan.platform,
    dryRun,
    enclave: enclaveActive,
    managers: plan.managers,
    summary: {
      total: plan.totalSelected,
      alreadyInstalled: plan.alreadyInstalled,
      installed: installedCount,
      wouldInstall: results.filter((r) => r.status === 'would-install').length,
      failed: failedCount,
      manualRequired: manualCount,
      ...(enclaveOnlyCount > 0 ? { enclaveOfflineOnly: enclaveOnlyCount } : {}),
      ...(managedByFlashmobCount > 0 ? { managedByFlashmob: managedByFlashmobCount } : {}),
    },
    results,
    ...(datasetSyncReport ? { datasetSync: datasetSyncReport } : {}),
  };
}

function formatJsonReport(report, options = {}) {
  const maxBytes = Math.max(512, Number(options.maxBytes) || MAX_JSON_REPORT_BYTES);
  const byteLen = (str) => Buffer.byteLength(str, 'utf8');

  const pretty = `${JSON.stringify(report, null, 2)}\n`;
  if (byteLen(pretty) <= maxBytes) return pretty;

  const compactFull = `${JSON.stringify(report)}\n`;
  if (byteLen(compactFull) <= maxBytes) return compactFull;

  // Step 1: Slim verbose scanner result fields while keeping datasetSync intact (including exact argv)
  const slim = {
    platform: report.platform,
    dryRun: report.dryRun,
    enclave: Boolean(report.enclave),
    managers: report.managers,
    summary: report.summary,
    results: (report.results || []).map((r) => ({
      id: r.id,
      category: r.category,
      installed: r.installed,
      action: r.action,
      status: r.status,
      ok: r.ok,
      ...(r.manager ? { manager: r.manager } : {}),
      ...(r.command && !r.installed ? { command: r.command } : {}),
      ...(r.error ? { error: String(r.error).slice(0, 120) } : {}),
    })),
    ...(report.datasetSync ? { datasetSync: report.datasetSync } : {}),
  };

  let out = `${JSON.stringify(slim)}\n`;
  if (byteLen(out) <= maxBytes) return out;

  // Step 2: Slim scanner items further and trim verbose dataset notes/digests while preserving exact argv
  slim.results = (report.results || []).map((r) => ({
    id: r.id,
    category: r.category,
    installed: r.installed,
    status: r.status,
    ok: r.ok,
  }));
  if (slim.datasetSync) {
    const ds = slim.datasetSync;
    const slimDatasets = {};
    for (const [k, v] of Object.entries(ds.datasets || {})) {
      slimDatasets[k] = {
        status: v.status,
        version: v.version || null,
        ...(typeof v.fileCount === 'number' ? { fileCount: v.fileCount } : {}),
        ...(v.errorCode ? { errorCode: v.errorCode } : {}),
      };
    }
    slim.datasetSync = {
      enabled: ds.enabled,
      includeDatasets: ds.includeDatasets,
      includeRulesSync: ds.includeRulesSync,
      ...(ds.includeWarmDb ? { includeWarmDb: true } : {}),
      enclave: ds.enclave,
      offlineOnly: ds.offlineOnly,
      crewBinary: ds.crewBinary,
      ...(ds.scannerDbCaches ? { scannerDbCaches: ds.scannerDbCaches } : {}),
      ok: ds.ok,
      ...(ds.rootError ? { rootError: ds.rootError } : {}),
      installed: ds.installed,
      missing: ds.missing,
      tampered: ds.tampered,
      datasets: slimDatasets,
      notChecked: (ds.notChecked || []).map((s) => String(s).slice(0, 96)),
      summary: ds.summary,
      results: (ds.results || []).map((r) => ({
        id: r.id,
        kind: r.kind,
        datasets: r.datasets,
        action: r.action,
        status: r.status,
        ok: r.ok,
        binary: r.binary,
        args: r.args,
        command: r.command,
        ...(r.mirrorStatus ? { mirrorStatus: r.mirrorStatus } : {}),
        ...(r.errorCode ? { errorCode: r.errorCode } : {}),
      })),
    };
  }

  out = `${JSON.stringify(slim)}\n`;
  if (byteLen(out) <= maxBytes) return out;

  // Step 3: Defensive hard-cap trim preserving summary & datasetSync within maxBytes (O(log N) binary search)
  const shrinkJsonArray = (holder, key) => {
    if (!holder || !Array.isArray(holder[key]) || holder[key].length === 0) return;
    if (byteLen(`${JSON.stringify(slim)}\n`) <= maxBytes) return;
    const orig = holder[key];
    let lo = 0;
    let hi = orig.length;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      holder[key] = orig.slice(0, mid);
      if (byteLen(`${JSON.stringify(slim)}\n`) <= maxBytes) lo = mid;
      else hi = mid - 1;
    }
    let best = lo;
    holder[key] = orig.slice(0, best);
    while (best > 0 && byteLen(`${JSON.stringify(slim)}\n`) > maxBytes) {
      best -= 1;
      holder[key] = orig.slice(0, best);
    }
  };

  slim.truncated = true;
  shrinkJsonArray(slim, 'results');
  if (slim.datasetSync && Array.isArray(slim.datasetSync.notChecked)) {
    shrinkJsonArray(slim.datasetSync, 'notChecked');
  }
  if (slim.datasetSync && byteLen(`${JSON.stringify(slim)}\n`) > maxBytes) {
    if (typeof slim.datasetSync.crewBinary === 'string' && slim.datasetSync.crewBinary.length > 64) {
      slim.datasetSync.crewBinary = path.basename(slim.datasetSync.crewBinary);
    }
    if (Array.isArray(slim.datasetSync.results)) {
      slim.datasetSync.results = slim.datasetSync.results.map((r) => ({
        id: r.id,
        action: r.action,
        status: r.status,
        ok: r.ok,
        ...(Array.isArray(r.args) ? { args: r.args } : {}),
        ...(r.mirrorStatus ? { mirrorStatus: r.mirrorStatus } : {}),
        ...(r.errorCode ? { errorCode: r.errorCode } : {}),
      }));
      shrinkJsonArray(slim.datasetSync, 'results');
    }
  }
  if (slim.datasetSync && byteLen(`${JSON.stringify(slim)}\n`) > maxBytes) {
    slim.datasetSync = {
      enabled: slim.datasetSync.enabled,
      enclave: slim.datasetSync.enclave,
      ok: slim.datasetSync.ok,
      summary: slim.datasetSync.summary,
      truncated: true,
    };
  }
  out = `${JSON.stringify(slim)}\n`;
  if (byteLen(out) <= maxBytes) return out;

  // Step 4: Guaranteed minimal fallback strictly <= maxBytes
  const minimal = {
    platform: slim.platform,
    dryRun: slim.dryRun,
    enclave: slim.enclave,
    summary: slim.summary,
    ...(slim.datasetSync ? { datasetSyncOk: slim.datasetSync.ok } : {}),
    truncated: true,
  };
  out = `${JSON.stringify(minimal)}\n`;
  if (byteLen(out) <= maxBytes) return out;

  const tiny = { truncated: true, ok: Boolean(report.summary && report.summary.failed === 0 && (!report.datasetSync || report.datasetSync.ok)) };
  out = `${JSON.stringify(tiny)}\n`;
  return byteLen(out) <= maxBytes ? out : '{}\n';
}

function parseCliArgs(argv = []) {
  const opts = {
    dryRun: false,
    checkOnly: false,
    json: false,
    noSudo: false,
    failFast: false,
    datasets: false,
    rulesSync: false,
    warmDb: false,
    enclave: false,
    fromSource: false,
    installCrewGraphPrebuilt: false,
    help: false,
    platform: null,
    arch: null,
    categories: [],
    tools: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--check' || a === '--list') {
      opts.checkOnly = true;
      opts.dryRun = true;
    } else if (a === '--json') opts.json = true;
    else if (a === '--no-sudo') opts.noSudo = true;
    else if (a === '--fail-fast') opts.failFast = true;
    else if (a === '--datasets') opts.datasets = true;
    else if (a === '--rules-sync') opts.rulesSync = true;
    else if (a === '--warm-db') opts.warmDb = true;
    else if (a === '--enclave') opts.enclave = true;
    else if (a === '--from-source') opts.fromSource = true;
    else if (a === '--install-crew-graph-prebuilt') opts.installCrewGraphPrebuilt = true;
    else if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--platform' && argv[i + 1]) opts.platform = argv[++i];
    else if (a.startsWith('--platform=')) opts.platform = a.slice('--platform='.length);
    else if (a === '--arch' && argv[i + 1]) opts.arch = argv[++i];
    else if (a.startsWith('--arch=')) opts.arch = a.slice('--arch='.length);
    else if ((a === '--category' || a === '--categories') && argv[i + 1]) {
      opts.categories.push(...argv[++i].split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
    } else if (a.startsWith('--category=') || a.startsWith('--categories=')) {
      const val = a.slice(a.indexOf('=') + 1);
      opts.categories.push(...val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
    } else if ((a === '--tool' || a === '--tools') && argv[i + 1]) {
      opts.tools.push(...argv[++i].split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
    } else if (a.startsWith('--tool=') || a.startsWith('--tools=')) {
      const val = a.slice(a.indexOf('=') + 1);
      opts.tools.push(...val.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean));
    } else {
      throw new Error(`Unknown option: ${a}`);
    }
  }
  return opts;
}

function printUsage() {
  console.log([
    'TinFoil Cross-Platform Local Scanner & Dataset/Rules-Sync Installer (macOS / Linux / Windows)',
    '',
    'Usage: node scripts/install-tools.js [options]  (or: npm run install:tools -- [options])',
    '',
    'Options:',
    '  --dry-run                       Preview exact install/sync plan without executing subprocesses',
    '  --check, --list                 Show installed vs. missing status for all 20 scanners',
    '  --category <list>               Filter by category: sast,sca,secrets,iac,dast,static,graph,all',
    '  --tools <id[,id...]>            Install specific tool IDs only (comma-separated, incl. crew-graph)',
    '  --platform <darwin|linux|win32> Override OS target for --dry-run inspection',
    '  --from-source                   Build crew-graph from source via cargo instead of prebuilt release binary',
    '  --no-sudo                       Skip Linux root package managers (use user-space managers only)',
    '  --fail-fast                     Stop on first install/sync failure (default: continue remaining)',
    '  --datasets                      Check/plan/sync offline exploit-intel datasets (cisa-kev-epss, osv-rustsec)',
    '  --rules-sync                    Verify/plan/sync pinned local Semgrep & Nuclei rules mirrors',
    '  --warm-db                       Pre-warm local Trivy & Grype vulnerability DB caches (avoids first-run timeouts)',
    '  --enclave                       Air-gapped enclave mode: refuse remote installs/syncs, verify local state only',
    '  --json                          Output compact machine-readable JSON summary (<= 8 KiB)',
    '  -h, --help                      Show this help text',
    '',
    'Supported scanners (20):',
    `  ${Object.keys(SCANNER_CATALOG).join(', ')}`,
    '',
    'Note: TinFoil NEVER silently installs scanners or syncs datasets during audits; this script is strictly opt-in.',
  ].join('\n'));
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    console.error(`[tinfoil-install-tools] ${err.message}`);
    process.exit(1);
  }
  if (opts.help) {
    printUsage();
    process.exit(0);
  }
  if (opts.installCrewGraphPrebuilt) {
    if (isEnclaveMode(process.env, { enclave: opts.enclave ? true : undefined })) {
      console.error('[tinfoil-install-tools] Refusing remote crew-graph release download in enclave mode.');
      process.exit(1);
    }
    installCrewGraphPrebuilt({
      env: process.env,
      platform: opts.platform || process.platform,
      arch: opts.arch || process.arch,
    })
      .then((res) => {
        if (opts.json) process.stdout.write(`${JSON.stringify({ ok: true, ...res })}\n`);
        else console.log(`[tinfoil-install-tools] Installed crew-graph (${res.asset}, sha256=${res.sha256.slice(0, 12)}...) to ${res.installedPath}`);
      })
      .catch((err) => {
        console.error(`[tinfoil-install-tools] ${err.message}`);
        process.exit(1);
      });
    return;
  }

  let plan;
  try {
    plan = buildInstallPlan({
      platform: opts.platform || process.platform,
      arch: opts.arch || process.arch,
      categories: opts.categories,
      tools: opts.tools,
      noSudo: opts.noSudo,
      fromSource: opts.fromSource,
      datasets: opts.datasets,
      rulesSync: opts.rulesSync,
      warmDb: opts.warmDb,
      enclave: opts.enclave ? true : undefined,
    });
  } catch (err) {
    console.error(`[tinfoil-install-tools] ${err.message}`);
    process.exit(1);
  }

  if (!opts.json) {
    console.log(
      `TinFoil Scanner Installer (${plan.platform}${plan.enclave ? ', enclave' : ''}) — detected package managers: ${plan.managers.join(', ') || 'none'}`
    );
  }

  let printedDatasetHeader = false;
  const report = executeInstallPlan(plan, {
    dryRun: opts.dryRun,
    failFast: opts.failFast,
    enclave: opts.enclave ? true : undefined,
    inheritStdio: !opts.json && !opts.dryRun,
    onProgress: (rec) => {
      if (opts.json) return;
      if (rec.status === 'skipped-installed') {
        console.log(`  [ok]      ${rec.id.padEnd(13)} (${rec.category.padEnd(7)}) already installed at ${rec.installedPath}`);
      } else if (rec.status === 'managed-by-flashmob') {
        console.log(`  [owner]   ${rec.id.padEnd(13)} (${rec.category.padEnd(7)}) managed by crew-flashmob (use \`crew-flashmob graph refresh\`)`);
      } else if (rec.status === 'would-install') {
        console.log(`  [plan]    ${rec.id.padEnd(13)} (${rec.category.padEnd(7)}) -> ${rec.command}`);
      } else if (rec.status === 'enclave-offline-check-only') {
        console.log(`  [enclave] ${rec.id.padEnd(13)} (${rec.category.padEnd(7)}) not installed (remote install disabled in enclave mode)`);
      } else if (rec.status === 'installed') {
        console.log(`  [added]   ${rec.id.padEnd(13)} (${rec.category.padEnd(7)}) installed via ${rec.manager}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(13)} (${rec.category.padEnd(7)}) ${rec.note}`);
      } else {
        console.log(`  [failed]  ${rec.id.padEnd(13)} (${rec.category.padEnd(7)}) ${rec.command} -> ${rec.error || `exit ${rec.exitCode}`}`);
      }
    },
    onDatasetProgress: (rec) => {
      if (opts.json) return;
      if (!printedDatasetHeader) {
        printedDatasetHeader = true;
        console.log('');
        console.log(
          `Dataset & Rules-Mirror Sync (enclave=${plan.datasetSync.enclave ? 'on' : 'off'}, crew=${plan.datasetSync.crewBinary || 'not found'}):`
        );
      }
      if (rec.status === 'verified-local') {
        console.log(`  [ok]      ${rec.id.padEnd(16)} ${rec.note}`);
      } else if (rec.status === 'synced') {
        console.log(`  [synced]  ${rec.id.padEnd(16)} -> ${rec.command}`);
      } else if (rec.status === 'would-sync') {
        console.log(`  [plan]    ${rec.id.padEnd(16)} -> ${rec.command}`);
      } else if (rec.status === 'enclave-offline-check-only') {
        console.log(`  [enclave] ${rec.id.padEnd(16)} ${rec.note}`);
      } else if (rec.status === 'manual-required') {
        console.log(`  [manual]  ${rec.id.padEnd(16)} ${rec.note}`);
      } else if (rec.status === 'blocked-integrity') {
        console.log(`  [blocked] ${rec.id.padEnd(16)} ${rec.note}`);
      } else {
        console.log(`  [failed]  ${rec.id.padEnd(16)} ${rec.command || ''} -> ${rec.error || `exit ${rec.exitCode}`}`);
      }
    },
  });

  if (opts.json) {
    process.stdout.write(formatJsonReport(report, { maxBytes: MAX_JSON_REPORT_BYTES }));
  } else {
    const s = report.summary;
    console.log('');
    console.log(
      `Summary: total=${s.total} installed=${s.alreadyInstalled + s.installed} `
      + (opts.dryRun ? `wouldInstall=${s.wouldInstall} ` : `newlyInstalled=${s.installed} failed=${s.failed} `)
      + `manualRequired=${s.manualRequired}`
      + (s.enclaveOfflineOnly ? ` enclaveOfflineOnly=${s.enclaveOfflineOnly}` : '')
    );
    if (report.datasetSync) {
      const ds = report.datasetSync;
      const dss = ds.summary;
      console.log(
        `Datasets: verified=${ds.installed.length} missing=${ds.missing.length} tampered=${ds.tampered.length} `
        + `| actions: synced=${dss.synced} wouldSync=${dss.wouldSync} verifiedLocal=${dss.verifiedLocal} `
        + `enclaveOnly=${dss.enclaveOfflineOnly} manual=${dss.manualRequired} failed=${dss.failed}`
      );
    }
    if (!opts.dryRun && s.installed > 0) {
      const hint = plan.platform === 'win32'
        ? 'Ensure %USERPROFILE%\\go\\bin, %USERPROFILE%\\.local\\bin, and %USERPROFILE%\\scoop\\shims are on PATH.'
        : 'Ensure ~/.local/bin and ~/go/bin are on PATH, then run `tinfoil tools` to verify.';
      console.log(`Tip: ${hint}`);
    }
  }

  const dsFailed = report.datasetSync ? report.datasetSync.summary.failed : 0;
  const dsIntegrityBad = Boolean(
    report.datasetSync
    && (report.datasetSync.ok === false || (Array.isArray(report.datasetSync.tampered) && report.datasetSync.tampered.length > 0))
  );
  if (!opts.dryRun && (report.summary.failed > 0 || dsFailed > 0 || dsIntegrityBad)) {
    process.exit(1);
  }
}

if (require.main === module) {
  main();
}

module.exports = {
  COMPANION_TOOL_CATALOG,
  TOOL_INSTALL_RECIPES,
  PACKAGE_MANAGER_BINARIES,
  VALID_CATEGORIES,
  SCRUBBED_ENV_KEYS,
  CORE_SYNC_DATASETS,
  OPTIONAL_INTEL_DATASETS,
  RULES_MIRROR_DATASETS,
  MAX_JSON_REPORT_BYTES,
  scrubChildEnv,
  findExecutable,
  detectPackageManagers,
  detectScannerBinary,
  normalizePlatform,
  selectTargetTools,
  resolveInstallCommand,
  resolveWindowsSafeInvocation,
  buildDatasetSyncPlan,
  buildInstallPlan,
  executeInstallPlan,
  formatJsonReport,
  parseCliArgs,
  printUsage,
};
