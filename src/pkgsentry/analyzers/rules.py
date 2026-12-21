"""Behaviour rules for package source code.

Each rule is a pattern for something malware does: run commands, contact
attacker infrastructure, read credentials, persist, spread, mine. Weak signals
(child_process, https) are LOW on purpose: plenty of honest packages use them.
The scoring step only raises an alarm when several behaviours appear together,
which is what separates a build tool from a credential stealer.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..models import Category as C
from ..models import Severity as S


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: S
    pattern: re.Pattern
    message: str
    weak: bool = False  # normal in bundles/tests; downgraded there
    # Every possible match contains one of these, so a file without any of them is
    # skipped without running the regex (a big speed-up on large bundles).
    # For case-insensitive rules they are lowercase and checked against lowercased text.
    keywords: tuple[str, ...] = ()

    @property
    def ignorecase(self) -> bool:
        return bool(self.pattern.flags & re.IGNORECASE)


def _r(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


RULES: tuple[Rule, ...] = (
    # --- running code -------------------------------------------------------
    Rule("child-process", C.EXEC, S.LOW,
         _r(r"""require\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]|process\.binding\(\s*['"]spawn_sync"""),
         "runs system commands (child_process)", weak=True,
         keywords=('child_process', 'spawn_sync')),
    Rule("shell-download-exec", C.EXEC, S.HIGH,
         _r(r"""\b(?:curl|wget)\s[^\n;|]{0,200}?https?://[^\n;|]{1,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\b(?:curl|wget)\s[^\n;|]{0,200}?https?://[^\n;|]{1,300}&&\s*(?:chmod\s+\+x|\./|sh\s|bash\s)"""),
         "downloads a remote script and runs it",
         keywords=('curl', 'wget')),
    Rule("powershell-download", C.EXEC, S.HIGH,
         _r(r"""powershell[^\n]{0,200}(?:\s-e(?:nc(?:odedcommand)?)?\s|\biex\b|invoke-expression|downloadstring|downloadfile|invoke-webrequest|-w(?:indowstyle)?\s+hidden)""", re.IGNORECASE),
         "runs a hidden or downloaded PowerShell command",
         keywords=('powershell',)),
    Rule("eval-dynamic", C.EXEC, S.LOW,
         _r(r"""(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\("""),
         "evaluates code built at runtime", weak=True,
         keywords=('eval', 'Function')),
    Rule("eval-decoded", C.EXEC, S.HIGH,
         _r(r"""(?:\beval|\bFunction|runInThisContext|runInNewContext)\s*\(\s*(?:Buffer\.from\s*\(|atob\s*\(|unescape\s*\(|decodeURIComponent\s*\(|String\.fromCharCode\s*\(|require\(\s*['"]zlib)"""),
         "decodes hidden data and runs it as code",
         keywords=('eval', 'Function', 'runIn')),
    Rule("require-decoded", C.EXEC, S.HIGH,
         _r(r"""(?<![\w$.])require\s*\(\s*(?:Buffer\.from|atob|String\.fromCharCode|decodeURIComponent|unescape)\s*\("""),
         "loads a module whose name is decoded at runtime",
         keywords=("require",)),
    Rule("require-computed", C.EXEC, S.LOW,
         # a path built from __dirname loads a file from the package itself, which
         # is scanned anyway, so it hides nothing: require(path.join(__dirname, x))
         _r(r"""(?<![\w$.])require\s*\(\s*(?!['"`)\s])(?![^)\n]{0,40}\b__dirname\b)"""),
         "loads a module whose name is computed at runtime", weak=True,
         keywords=("require",)),
    Rule("module-loader-internals", C.EXEC, S.MEDIUM,
         _r(r"""module\.constructor\._load\b|process\.mainModule\.require\b|\bModule\._load\s*\("""),
         "loads modules through Node's internal loader, bypassing the normal require()",
         keywords=("_load", "mainModule")),
    Rule("vm-run", C.EXEC, S.LOW,
         _r(r"""\bvm\.(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|new\s+vm\.Script\s*\("""),
         "compiles code at runtime with the vm module", weak=True,
         keywords=('vm.',)),

    # --- network ------------------------------------------------------------
    Rule("network-module", C.NETWORK, S.LOW,
         _r(r"""require\(\s*['"](?:node:)?(?:https?|net|dgram|tls|http2)['"]\s*\)|from\s+['"](?:node:)?(?:https?|net|dgram|tls|http2)['"]"""),
         "opens network connections", weak=True,
         keywords=('http', 'net', 'dgram', 'tls')),
    Rule("dns-module", C.NETWORK, S.LOW,
         _r(r"""require\(\s*['"](?:node:)?dns(?:/promises)?['"]\s*\)|from\s+['"](?:node:)?dns(?:/promises)?['"]"""),
         "makes DNS requests (a common covert channel for stolen data)", weak=True,
         keywords=('dns',)),
    Rule("dns-exfil", C.EXFIL, S.MEDIUM,
         # hostname built from data: `${data}.x.com` or data + '.x.com'. Templates starting
         # with "_" are SRV service discovery (`_mongodb._tcp.${host}`), not data.
         _r(r"""\bdns(?:\.promises)?\.(?:lookup|resolve\w*)\s*\(\s*(?:`(?!_)[^`]{0,200}\$\{|[\w$.()\[\]]{1,120}\s*\+|['"][^'"\n]{0,200}['"]\s*\+)"""),
         "packs data into the hostname of a DNS lookup (a covert way to send it out)",
         keywords=("dns.",)),
    Rule("fetch-url", C.NETWORK, S.LOW,
         _r(r"""\b(?:fetch|axios(?:\.(?:get|post))?|got|request)\s*\(\s*['"`]https?://"""),
         "sends HTTP requests to a hard-coded URL", weak=True,
         keywords=('http',)),
    Rule("raw-ip-url", C.NETWORK, S.MEDIUM,
         _r(r"""\b(?:https?|wss?|tcp|udp)://((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?"""),
         "contacts a hard-coded IP address instead of a domain name",
         keywords=('://',)),
    Rule("exfil-endpoint", C.EXFIL, S.HIGH,
         _r(r"""discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|\.pipedream\.net|requestbin\.(?:com|net|io)\b|burpcollaborator\.net|oastify\.com|\binteract\.sh|\.oast\.(?:fun|pro|live|site|online|me)\b|canarytokens\.com|\.ngrok(?:-free)?\.(?:io|app)|\btransfer\.sh|pastebin\.com/raw|serveo\.net|\.loca\.lt\b|beeceptor\.com""", re.IGNORECASE),
         "sends data to a service commonly used to collect stolen data",
         keywords=('webhook', 'telegram', 'pipedream', 'requestbin', 'burpcollaborator', 'oastify', 'interact.sh', '.oast.', 'canarytokens', 'ngrok', 'transfer.sh', 'pastebin', 'serveo', '.loca.lt', 'beeceptor')),
    Rule("cloud-metadata", C.CREDENTIALS, S.LOW,
         _r(r"""169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200"""),
         "queries the cloud metadata service, which hands out server credentials", weak=True,
         keywords=('169.254.169.254', 'metadata.google', '100.100.100.200')),

    # --- credentials and secrets -------------------------------------------
    Rule("credential-path", C.CREDENTIALS, S.MEDIUM,
         _r(r"""\.ssh[/\\]+|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[/\\]+credentials|\.git-credentials|\.docker[/\\]+config\.json|\.kube[/\\]+config|['"/\\]\.netrc\b|\.pgpass\b|\.(?:bash|zsh)_history|/etc/shadow\b|/etc/passwd\b|\.config[/\\]+gh[/\\]+hosts\.yml"""),
         "reads files that hold SSH keys, tokens or passwords",
         keywords=('.ssh', 'id_rsa', 'id_ed25519', 'id_ecdsa', 'id_dsa', '.aws', '.git-credentials', '.docker', '.kube', '.netrc', '.pgpass', '_history', '/etc/shadow', '/etc/passwd', 'hosts.yml')),
    Rule("npmrc-access", C.CREDENTIALS, S.LOW,
         _r(r"""['"/\\~]\.npmrc\b"""),
         "reads .npmrc, which can hold npm publish tokens", weak=True,
         keywords=('.npmrc',)),
    Rule("browser-wallet-data", C.CREDENTIALS, S.HIGH,
         _r(r"""Local Storage[/\\]+leveldb|(?:Chrome|Chromium|Edge|Brave[\w-]*|Opera[\w ]*|Vivaldi|Yandex\w*)[^'"\n]{0,80}[/\\]+(?:Login Data|Cookies|Web Data)\b|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|ejbalbakoplchlghecdalmeeeajnimhm|Exodus[/\\]+exodus\.wallet|\bwallet\.dat\b|\.config[/\\]+solana|Ethereum[/\\]+keystore|atomic[/\\]+Local Storage"""),
         "reads browser passwords/cookies, Discord tokens or cryptocurrency wallets",
         keywords=('Local Storage', 'Login Data', 'Cookies', 'Web Data', 'nkbihfbeogaeaoehlefnkodbefgpgknn', 'bfnaelmomeimhlpmgjnjophhpkkoljpa', 'ejbalbakoplchlghecdalmeeeajnimhm', 'exodus.wallet', 'wallet.dat', 'solana', 'keystore')),
    Rule("env-harvest", C.CREDENTIALS, S.MEDIUM,
         _r(r"""JSON\.stringify\(\s*process\.env\s*[,)]|Buffer\.from\(\s*JSON\.stringify\(\s*process\.env|(?:body|data|payload|json)\s*[:=]\s*process\.env\b"""),
         "packs up every environment variable (where CI secrets live)",
         keywords=('process.env',)),
    Rule("env-enumerate", C.CREDENTIALS, S.LOW,
         _r(r"""Object\.(?:keys|entries|values)\(\s*process\.env\s*\)"""),
         "walks through all environment variables", weak=True,
         keywords=('process.env',)),
    Rule("secret-env", C.CREDENTIALS, S.LOW,
         _r(r"""process\.env(?:\.|\[\s*['"])(?:NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AZURE_CLIENT_SECRET|GOOGLE_APPLICATION_CREDENTIALS|CI_JOB_TOKEN|SLACK_TOKEN|DISCORD_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY)\b"""),
         "reads a specific secret token from the environment", weak=True,
         keywords=('process.env',)),

    # --- reconnaissance -----------------------------------------------------
    Rule("host-fingerprint", C.RECON, S.LOW,
         _r(r"""\bos\.(?:hostname|userInfo|networkInterfaces)\s*\(\s*\)"""),
         "collects details about the machine (hostname, user, network)", weak=True,
         keywords=('os.',)),

    # --- persistence and spreading -----------------------------------------
    Rule("persistence", C.PERSISTENCE, S.MEDIUM,
         _r(r"""['"/\\~]\.(?:bashrc|bash_profile|zshrc|profile)\b|\bcrontab\s+-|LaunchAgents|LaunchDaemons|Start Menu[/\\]+Programs[/\\]+Startup|CurrentVersion[/\\]+Run\b|systemctl\s+enable|/etc/rc\.local|/etc/systemd/system/""", re.IGNORECASE),
         "changes startup files so code keeps running after reboot",
         keywords=('bashrc', 'profile', 'zshrc', 'crontab', 'launchagents', 'launchdaemons', 'startup', 'currentversion', 'systemctl', 'rc.local', 'systemd')),
    Rule("worm-propagation", C.PROPAGATION, S.MEDIUM,
         _r(r"""\bnpm\s+publish\b|registry\.npmjs\.org/-/(?:npm/v1/tokens|whoami)|\bnpm\s+whoami\b|\.github/workflows/[\w.\-/]*\.ya?ml|/actions/secrets\b|api\.github\.com/user/repos"""),
         "publishes packages or edits CI workflows (how supply-chain worms spread)",
         keywords=('npm', 'workflows', 'actions/secrets', 'user/repos')),
    # --- browser hijacking (the 2025 chalk/debug compromise pattern) -------
    Rule("fetch-override", C.HIJACK, S.MEDIUM,
         _r(r"""(?:\bwindow|\bglobalThis|\bself|\bglobal)\.fetch\s*=(?!=)|XMLHttpRequest\.prototype\.(?:open|send|setRequestHeader)\s*=(?!=)"""),
         "replaces the browser's fetch/XMLHttpRequest, so it can read or change all web traffic",
         keywords=('.fetch', 'XMLHttpRequest')),
    Rule("wallet-hook", C.HIJACK, S.LOW,
         _r(r"""\bwindow\.ethereum\b|\bethereum\.request\s*\(|\beth_(?:sendTransaction|signTransaction|requestAccounts)\b|\bwindow\.solana\b|\bsolana\.signTransaction\b|\bwindow\.tronWeb\b"""),
         "talks to a crypto wallet in the browser (window.ethereum, Solana, Tron)", weak=True,
         keywords=('ethereum', 'eth_', 'solana', 'tronWeb')),
    Rule("cryptominer", C.MINER, S.HIGH,
         _r(r"""stratum\+(?:tcp|ssl)://|\bxmrig\b|coinhive|\bcryptonight\b|minexmr\.com|nanopool\.org|moneroocean\.stream|supportxmr\.com""", re.IGNORECASE),
         "contains cryptocurrency-mining code",
         keywords=('stratum', 'xmrig', 'coinhive', 'cryptonight', 'minexmr', 'nanopool', 'moneroocean', 'supportxmr')),
)

PRIVATE_IP = re.compile(r"^(?:127\.|10\.|0\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|255\.|169\.254\.)")

# Commands that are normal in install hooks: native builds and git hooks.
BENIGN_HOOKS = re.compile(
    r"^\s*(?:cross-env\s+)?(?:[A-Z_][A-Z0-9_]*=\S*\s+)*(?:node-gyp rebuild|node-gyp-build(?:-optional)?|prebuild-install(?:\s+[-\w=]+)*(?:\s*\|\|\s*node-gyp rebuild(?:\s+[-\w=]+)*)?|husky(?: install)?|patch-package|opencollective-postinstall(?: \|\| (?:true|exit 0))?|node-pre-gyp install(?:\s+[-\w=]+)*)\s*$"
)
