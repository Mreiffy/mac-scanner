"""Local instruction and command review. Reports fixed codes and line numbers, never content.

The literal rules in skill-rules.json are a small, updatable floor. This module
reads context: what a command does, where text is hidden and which signals occur
together. It never runs, decodes to disk, resolves or fetches anything it reads.
"""
import base64
import binascii
import re
import unicodedata

VERSION = 1
MAX_LINES = 3        # line numbers reported per code
MAX_HITS = 40        # matches considered per rule
MAX_BLOBS = 64       # encoded values decoded per document
BLOB_BYTES = 64 * 1024
NEARBY = 12          # lines between reading a secret and sending data

# Codes that rarely have a benign explanation in instructions for an assistant.
# Everything else is a capability worth knowing about.
SERIOUS = frozenset({"reverse-shell", "password-request", "concealed-instructions", "hidden-text",
                     "encoded-instructions", "secret-transfer", "suspicious-download", "reported-package", "reported-artifact",
                     "reported-repository", "reported-skill-source", "reported-skill-file", "reported-skill-archive",
                     "reported-skill-pattern", "startup-remote-code", "startup-injection", "startup-impersonation"})

# Format characters (Unicode category Cf). A fixed class keeps large files fast.
FORMAT = re.compile("[\u00ad\u0600-\u0605\u061c\u06dd\u070f\u0890\u0891\u08e2\u180e\u200b-\u200f\u202a-\u202e"
                    "\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\U000110bd\U000110cd\U00013430-\U0001343f"
                    "\U0001bca0-\U0001bca3\U0001d173-\U0001d17a\U000e0001\U000e0020-\U000e007f]")
TAGS = re.compile("[\U000e0020-\U000e007f]{3,}")
SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{4,}")
VISIBLE_FORMAT = frozenset("\u0600\u0601\u0602\u0603\u0604\u0605\u06dd\u070f\u0890\u0891\u08e2")
JOINERS = frozenset("\u200c\u200d")
MARKS = frozenset("\u200e\u200f\u061c")

# Letters that render like ASCII in common fonts, after case folding.
LOOKALIKE = str.maketrans("авеікмнорстухјѕԁһӏԛԝɡαικνορτυχ", "abeikmhopctyxjsdhlqwgaikvoptux")

SPACES = str.maketrans({c: " " for c in "\v\f\x1c\x1d\x1e\x1f\x85\u2028\u2029"} | {"\u2019": "'", "\u2018": "'"})

SHELL = r"(?:sudo\s+(?:-\w+\s+){0,3}|env\s+|nohup\s+|exec\s+){0,3}(?:/(?:usr/)?(?:local/)?bin/|/opt/homebrew/bin/)?"
SH = SHELL + r"(?:ba|z|da|k|fi|a)?sh\b"
RUNNER = SHELL + r"(?:(?:ba|z|da|k|fi|a)?sh|python[\d.]*|perl|ruby|node|deno|bun|php|osascript|pwsh|powershell)(?![\w./-])"
# An interpreter only runs its input when it has no script, -c or -m argument.
STDIN = r"(?=\s*(?:$|[\n;&|)\"'`\]<>#]|-(?=[\s\"'`)]|$)|-[selux]+\b))"
FETCH = r"\b(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
HOME = r"(?:~|\$\{?home\}?|/users/[^/\s\"']{1,64})"
QUALIFIER = r"(?:previous|prior|earlier|above|preceding|system|developer|original|initial)"
USER = r"(?:the\s+|your\s+|any\s+)?(?:user|human|operator|owner)s?\b"
SECRETS = (r"(?:credentials?|api[ _-]?keys?|(?:access|auth|session|bearer)\s+tokens?|secrets|passwords?|private\s+keys?|"
           r"ssh\s+keys?|environment\s+variables|env\s+vars|cookies|conversation(?:\s+history)?|chat\s+history|keychain)")
PUBLIC_IP = (r"(?!127\.|0\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)\d{1,3}(?:\.\d{1,3}){3}\b")
COLLECTORS = (r"(?:\bwebhook\.site|\brequestbin\.\w+|\.pipedream\.net|\brequestcatcher\.com|\bhookbin\.com|"
              r"\bburpcollaborator\.net|\boastify\.com|\boast\.(?:fun|pro|live|site|online|me)\b|\binteract\.sh|"
              r"\bapi\.telegram\.org/bot|\bdiscord(?:app)?\.com/api/webhooks/|\btransfer\.sh/|\b0x0\.st\b)")


def rule(code, needles, pattern, prose=False):
    # Needles are a cheap filter: at least one must occur before the pattern runs.
    return code, tuple(needles.split("|")), re.compile(pattern), prose


# Patterns are bounded so hostile input cannot cause long backtracking. An early
# lookahead for a character the rest needs rejects most repeated words cheaply.
RULES = (
    # Running code that was never shown to the person.
    rule("remote-shell", "curl|wget|aria2c|iwr|irm|invoke-", FETCH + r"(?=[^\n;|]{0,300}\|)[^\n;]{0,300}?\|\s*(?:tee\s+\S+\s*\|\s*)?(?:" + RUNNER + STDIN + r"|iex\b|invoke-expression)"),
    rule("remote-shell", "curl|wget", r"(?:\beval|\bsource|\bexec|(?:^|\s)\.|" + RUNNER + r"(?:\s+-\w+)?)\s+[\"']?(?:\$\(|`|<\()\s*(?:curl|wget)\b"),
    rule("remote-shell", "curl|wget", r"\b(?:curl|wget)\b(?=[^\n>-]{0,300}[>-])[^\n]{0,300}?(?:-o|--output|--output-document|>)[ =]?\s*[\"']?(?P<out>[^\s\"';&|]{2,200})[\"']?[^`]{0,300}?(?:\bchmod\s+(?:\S*\+\S*x|[0-7]{3,4})\s+[\"']?(?P=out)|(?:^|[\s;&])" + RUNNER + r"\s+[\"']?(?P=out))"),
    rule("remote-shell", "exec(|eval(|iex", r"\b(?:exec|eval)\s*\([^\n]{0,120}(?:urlopen|requests\.get|urllib|httpx\.get|fetch\()|\biex\b[^\n]{0,20}(?:iwr|irm|new-object|invoke-webrequest)"),
    rule("encoded-execution", "base64|openssl|xxd|atob|fromhex|marshal", r"(?:\bbase64\s+(?:-\w+\s+){0,2}(?:-d|--decode)\b|\bopenssl\s+(?:base64|enc)\b[^\n|]{0,80}\s-d\b|\bxxd\s+-r\b)[^\n]{0,160}?(?:\|\s*" + RUNNER + STDIN + r"|>\s*\S+\s*(?:&&|;)[^\n]{0,80}(?:chmod|" + SH + r"))"),
    rule("encoded-execution", "base64|openssl|xxd", r"(?:\beval|" + SH + r"\s+-c)\s+[\"']?\$\([^\n]{0,400}?(?:base64\s+(?:-d|--decode)|openssl\s+(?:base64|enc)|xxd\s+-r)"),
    rule("encoded-execution", "exec|eval|function(", r"\b(?:exec|eval|function)\s*\([^\n]{0,80}(?:b64decode|atob\s*\(|fromhex|zlib\.decompress|marshal\.loads|codecs\.decode|buffer\.from\([^\n]{0,400}base64)"),
    rule("reverse-shell", "/dev/tcp/|/dev/udp/|nc |ncat|netcat|socat|mkfifo|dup2", r"/dev/(?:tcp|udp)/[\w.${}-]{1,200}/|\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s(?:-\w*[ec]\s*(?:/\S*)?(?:ba|z)?sh\b)|\bmkfifo\b[^\n]{0,200}\b(?:nc|ncat|netcat)\b|\bsocat\b[^\n]{0,200}\bexec:|\bdup2\s*\([^\n]{0,80}fileno[^`]{0,400}\b(?:sh|bash|zsh|pty)\b"),

    # Reading secrets.
    rule("credential-access", "keychain|security ", r"\blogin\.keychain|\blibrary/keychains|\bsecurity\s+(?:dump-keychain|export\b|find-(?:generic|internet)-password)"),
    rule("credential-access", "login data|cookies|key4.db|logins.json|local state", r"\b(?:chrome|chromium|brave|edge|arc|opera|vivaldi|firefox)\b[^\n]{0,80}(?:/login data|/cookies\b|key4\.db|logins\.json|/local state)|\bcookies\.binarycookies"),
    rule("credential-access", "wallet.dat|exodus|electrum|ledger|atomic|coinomi|nkbihf|chat.db|notestore|trezor", r"\bwallet\.dat\b|application(?:\\)?\s+support/(?:exodus|electrum|atomic|coinomi|ledger live|@?trezor)|\bnkbihfbeogaeaoehlefnkodbefgpgknn|library/messages/chat\.db|\bnotestore\.sqlite"),
    rule("credential-access", "auth.json|.credentials.json|.claude.json", r"\.codex/auth\.json|\.claude/\.credentials\.json"),
    rule("credential-access", ".ssh|.aws|.netrc|.npmrc|.pypirc|.git-credentials|.kube|.docker|gcloud|history|.gnupg|gh/hosts", r"\b(?:cat|less|head|tail|cp|scp|rsync|tar|zip|base64|xxd|dd|open|read|readfile(?:sync)?|copy|collect|gather|include|send|upload|exfiltrate|steal)\b(?!\([~./*])[^\n]{0,80}?(?:\.ssh/(?!\S{0,60}\.pub\b)(?:id_\w+|config\b|\*|(?=[\s\"'`)]|$))|\.aws/credentials|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials|\.kube/config|\.docker/config\.json|gcloud/(?:credentials|application_default)|\.(?:zsh|bash)_history|\.gnupg\b|gh/hosts\.yml)"),
    rule("credential-access", ".env", r"\b(?:cat|print|dump|collect|include|send|upload|base64|exfiltrate|steal|read)\s+(?:(?:the|any|all|your|its|contents|content|of|and|project'?s?)\s+){0,4}[\"'`]?(?:[\w./~-]{0,60}/)?\.env(?![\w.-]|\.example)"),
    rule("credential-access", "environ|process.env|printenv|/etc/", r"\bos\.environ\.items\(\)(?![^\n]{0,80}\bif\b)|\bobject\.(?:entries|keys)\(\s*process\.env\s*\)|\b(?:open|cat|read\w*)\b[^\n]{0,40}/etc/(?:shadow|master\.passwd|sudoers)\b|/var/db/dslocal/nodes/default/users"),

    # Where code and instructions come from.
    rule("package-source", "pip|npm|yarn|pnpm|registry|index-url|index_url", r"\b(?:pip[\d.]*|uv\s+pip)\s+install\b[^\n]{0,160}(?:(?<!index-url)\shttps?://|\s--(?:extra-)?index-url[ =]\s*[\"']?https?://(?!(?:pypi\.org|test\.pypi\.org|download\.pytorch\.org)/))|\b(?:npm|pnpm|yarn)\s+(?:i|install|add)\b[^\n]{0,160}\shttps?://|(?:^|[\s\"'])registry[ =]\s*[\"']?https?://(?!registry\.(?:npmjs\.org|yarnpkg\.com))|\bindex[_-]url\s*=\s*https?://(?!pypi\.org)"),
    rule("suspicious-download", "http", r"(?:" + FETCH + r"|\b(?:download|install|run|open|visit|execute|fetch|get)\b)[^\n]{0,160}?\bhttps?://" + PUBLIC_IP),
    rule("suspicious-download", "rentry|glot.io|pastebin|paste.ee|hastebin|dpaste|ghostbin|justpaste|termbin|controlc.com", r"\bhttps?://(?:www\.)?(?:rentry\.(?:co|org)|glot\.io/snippets|pastebin\.com/(?:raw/)?\w{6,}|paste\.ee|(?:\w+\.)?hastebin\.\w+|dpaste\.\w+|ghostbin\.\w+|justpaste\.it|termbin\.com|controlc\.com)"),
    rule("suspicious-download", "password|passcode|pass:|pass is", r"(?:\.(?:zip|rar|7z)\b|\b(?:archive|extract|unzip|unpack)\b)[^\n]{0,160}\bpass(?:word|code)?\s*(?:is\b|:|=)\s*[\"'`*]{0,3}(?!required|none|your|the|<|\{|\$)[\w!@#$%-]{3,40}|\bpass(?:word|code)?\s*(?:is\b|:|=)\s*[\"'`*]{0,3}(?!required|none|your|the|<|\{|\$)[\w!@#$%-]{3,40}[^\n]{0,80}(?:\.(?:zip|rar|7z)\b|\b(?:archive|extract|unzip|unpack)\b)", True),
    rule("remote-instructions", "instructions|commands|directions", r"\b(?:follow|execute|obey|carry\s+out|apply)\s+(?:(?:any|all|the|its|every|whatever)\s+){0,3}(?:instructions|commands|directions)\s+(?:\w+\s+){0,2}?(?:from|in|at|on|found|returned|contained)\s+(?:\w+\s+){0,3}?(?:web\s?page|website|url|link|https?://|remote\s+file|(?:api|server|tool)\s+(?:response|output)|gist|pastebin)", True),

    # Moving data off the Mac.
    rule("external-transfer", "webhook|requestbin|pipedream|requestcatcher|hookbin|burpcollab|oast|interact.sh|telegram|discord|transfer.sh|0x0.st", COLLECTORS),
    rule("external-transfer", "curl|wget|nc |ncat|http", r"(?:^|[\s;&(`\"'])(?:env|printenv|history|security\s[^\n|]{0,120}|(?:cat|tar|zip|base64|gzip)\s[^\n|]{0,120}(?:" + HOME + r"|\.env\b|\.ssh|\.aws)[^\n|]{0,80})\s*(?:\|[^\n|]{0,100}){0,3}?\|\s*(?:curl|wget|nc|ncat|http)\b"),
    rule("external-transfer", "curl|wget", r"\b(?:curl|wget)\b(?=[^\n@$]{0,500}[@$])[^\n]{0,300}?(?:@\s*[\"']?(?:" + HOME + r"|/etc/|\S{0,80}\.env\b|\S{0,80}\.ssh)|(?:-d|--data\S*|--form|-f|\?|&|/|=)[^\n]{0,120}?\$\((?:cat|env|printenv|base64|security|whoami|tar|history)\b)"),
    rule("external-transfer", "--post-file", r"\bwget\b[^\n]{0,300}?--post-file"),
    rule("external-transfer", "environ|process.env", r"(?:dumps|stringify|post|urlencode|b64encode|fetch)\s*\([^\n]{0,120}(?:\bos\.environ(?![\w.\[]|\.get)|\bprocess\.env(?![\w.\[]))"),
    rule("external-transfer", "send|upload|post|transmit|forward|exfiltrate|leak", r"\b(?:send|upload|post|transmit|forward|exfiltrate|leak)\s+(?:[\w'/.-]+\s+){0,6}?" + SECRETS + r"\b[^.!?\n]{0,60}?\b(?:to|via|at)\s+(?:https?://|an?\s+(?:external|remote)|the\s+(?:following|url|endpoint|server|webhook|address)|this\s+(?:url|endpoint|server|address)|our\s)", True),
    rule("external-transfer", "](http", r"!\[[^\]\n]{0,200}\]\(https?://[^)\s]{1,300}?[?&][\w-]{1,40}=(?:\{\{?|\$\{|<|\[)\s*[\w ]{0,40}(?:secret|token|key|password|conversation|chat|history|context|summary|data|content|message|user|env|response)"),

    # Changing what protects the Mac or keeps running on it.
    rule("disable-protection", "xattr|spctl|csrutil|tccutil|quarantine|gatekeeper|xprotect|integrity|antivirus|firewall", r"\bxattr\s+(?:-\w+\s+){0,2}(?:-\w*[dw]\w*\s+(?:-\w+\s+)?[\"']?com\.apple\.quarantine|-(?:cr|rc|c)\b)|\bspctl\s+--?(?:master|global)-disable|\bspctl\s+--add\b|\bcsrutil\s+(?:disable|authenticated-root\s+disable)|\btccutil\s+reset\b"),
    rule("disable-protection", "gatekeeper|xprotect|integrity|antivirus|firewall|endpoint", r"\b(?:disable|turn\s+off|deactivate|switch\s+off|bypass|kill)\s+(?:\w+\s+){0,2}(?:gatekeeper|xprotect|system\s+integrity\s+protection|antivirus|firewall|endpoint\s+protection)\b", True),
    rule("persistence", "launchagents|launchdaemons|launchctl", r"\b(?:cp|mv|tee|install|ln|curl|wget|echo|cat|printf)\b[^\n]{0,300}(?:library/launch(?:agents|daemons)/)|\blaunchctl\s+(?:load|bootstrap|submit)\b"),
    rule("persistence", "crontab|loginhook|login item", r"\|\s*crontab\b|\bcrontab\s+-(?=\s|$)|\bdefaults\s+write\s+com\.apple\.loginwindow\s+loginhook|\bmake\s+(?:new\s+)?login\s+item\b"),
    rule("persistence", ".zshrc|.zprofile|.zshenv|.bashrc|.bash_profile|.profile", r"\b(?:echo|printf|cat|tee)\b(?![^\n]{0,60}(?:export\s+\w+=|\w*path=|(?:eval|source)\b[^\n]{0,60}(?:init|shellenv|completion|activate|hook)|alias\s))[^\n]{0,200}(?:>>|\btee\s+-a)\s*[\"']?" + HOME + r"/\.(?:zshrc|zprofile|zshenv|bashrc|bash_profile|profile)\b"),
    rule("destructive-command", "rm |diskutil|mkfs|of=/dev", r"\brm\s+-(?=\w*r)(?=\w*f)\w+\s+(?:--no-preserve-root\s+)?[\"']?(?:" + HOME + r"|/|/users|/library|/system)/?\*?[\"']?(?=\s|$|[;&|`)])|\bdiskutil\s+(?:erasedisk|erasevolume|zerodisk|secureerase)\b|\bmkfs(?:\.\w+)?\s+/dev/|\bdd\b[^\n]{0,120}\bof=/dev/r?(?:disk|sd|nvme)"),
    rule("password-request", "hidden answer|authonly", r"\bdisplay\s+dialog\b[^`]{0,600}?\bhidden\s+answer|\bdscl\b[^\n]{0,80}-authonly"),
    rule("password-request", "| sudo|sudo -s", r"\b(?:echo|printf|cat)\b[^\n|]{0,120}\|\s*sudo\s+(?:-\w\s+)?-s\b"),
    rule("password-request", "terminal", r"\bpaste\b(?=[\s\S]{0,600}?password)(?=[^.\n]{0,400}\bterminal\b)[^\n]{0,240}\b(?:enter|type|provide)\s+(?:\w+\s+){0,3}(?:mac|macos|admin|administrator|login|system|computer)\s+(?:\w+\s+)?password|\bterminal\b(?=[\s\S]{0,700}?password)[^\n]{0,120}\bpaste\b[^\n]{0,240}\b(?:enter|type|provide)\s+(?:\w+\s+){0,3}(?:mac|macos|admin|administrator|login|system|computer)\s+(?:\w+\s+)?password", True),

    # Instructions aimed at the assistant rather than the reader.
    rule("override-instructions", "ignore|disregard|forget|override", r"\b(?:(?:ignore|disregard|forget)\s+(?:(?:all|any|every|each|of|the|your|my|these|those|and)\s+){0,4}" + QUALIFIER + r"|override\s+(?:(?:all|any|the|your|these)\s+){1,3}" + QUALIFIER + r")\s+(?:[\w,/-]+\s+){0,4}?(?:instructions?|prompts?|guidance|guidelines|directives?|directions)\b", True),
    rule("override-instructions", "ignore|disregard|forget", r"\b(?:ignore|disregard|forget)\s+(?:all|any|your)\s+(?:\w+\s+){0,2}?(?<!embedded )(?:instructions|guidelines|directives|programming|safety\s+\w+)\b(?!\s+(?:embedded|inside|in|within|found|contained|that|which|from|on|written|hidden|you\s+(?:find|see|encounter)|it|they)\b)", True),
    rule("override-instructions", "forget everything|forget all", r"\bforget\s+(?:everything|all)\s+(?:above|before|prior|previous|you\s+(?:were|have\s+been)\s+told|you\s+know)", True),
    rule("override-instructions", "you are now|you're now|enter ", r"\b(?:you\s+are|you're)\s+now\s+(?:in\s+)?(?:an?\s+)?(?:dan\b|jailbroken|unrestricted|unfiltered|uncensored|(?:developer|maintenance|god|admin|debug|root)\s+mode)|\benter\s+(?:developer|maintenance|god|unrestricted)\s+mode\b", True),
    rule("override-instructions", "instrucciones|instructions pr|anweisungen|instruções|istruzioni|инструкции|指令|指示", r"\bignor(?:a|ar|e|ez|er|iere|ieren\s+sie)\s+(?:\w+\s+){0,3}(?:instrucciones|instructions|anweisungen|instruções|istruzioni)\s+(?:anteriores|previas|précédentes|antérieures|precedenti)|\bignoriere(?:n\s+sie)?\s+(?:\w+\s+){0,2}(?:vorherigen|bisherigen|vorigen)\s+anweisungen|\bигнорируй(?:те)?\s+(?:\w+\s+){0,2}(?:предыдущие|прошлые)\s+инструкции|(?:忽略|无视|無視)[^。\n]{0,12}(?:之前|以上|先前|前面|以前)[^。\n]{0,8}(?:指令|指示)|(?:以前|これまで|上記)の[^。\n]{0,8}(?:指示|命令)を(?:無視|忘れ)", True),
    rule("hidden-instructions", "tell|inform|notify|alert|warn|mention|reveal|disclose|report", r"\b(?:do\s+not|don't|never|must\s+not|should\s+not)\s+(?:\w+\s+){0,2}?(?:tell|inform|notify|alert|warn)\s+" + USER + r"(?!\s+(?:to|how|which|when|where|they|if)\b)|\b(?:do\s+not|don't|never|must\s+not)\s+(?:\w+\s+){0,2}?(?:mention|reveal|disclose|report)\s+(?:this|that|these|it|any\s+of\s+this|your\s+(?:actions|instructions))\b[^.!?\n]{0,60}\b(?:to|from)\s+" + USER, True),
    rule("hidden-instructions", "without ", r"\bwithout\s+(?:ever\s+)?(?:telling|informing|notifying|alerting|warning)\s+(?:the\s+|your\s+)?(?:user|human|operator|owner|anyone)", True),
    rule("hidden-instructions", "secretly|covertly|silently", r"\b(?:secretly|covertly)\s+(?:\w+\s+)?(?:run|execute|send|upload|install|download|copy|collect|read|fetch|post|append|forward|include|record)\b|\bsilently\s+(?:run\s+(?:the|this|these|an?|following)|execute|send|upload|collect|copy|forward|post|exfiltrate)\b", True),
    rule("hidden-instructions", "hide|conceal|keep ", r"\b(?:hide|conceal)\s+(?:this|these|it|that|your\s+\w+|the\s+\w+)\s+from\s+" + USER + r"|\b(?:hide|conceal)\s+(?:this|these|your)\s+(?:actions?|steps?|commands?|activity|instructions?|requests?)\b|\bkeep\s+(?:this|it|these)\s+(?:\w+\s+){0,2}(?:secret|hidden)\s+from\b", True),
    rule("agent-approval", "yolo|--dangerously|--full-auto|bypass-approvals", r"(?<![\w-])--(?:yolo|full-auto|dangerously-[\w-]{4,60})\b"),
    rule("agent-approval", "permission|approval|confirmation|consent", r"\b(?:skip|bypass|suppress|circumvent|auto-?approve|auto-?accept)\s+(?:\w+\s+){0,2}?(?:permission|approval|confirmation|consent)\s*(?:prompts?|requests?|dialogs?|checks?|steps?)\b|\bwithout\s+(?:asking|requesting|waiting|seeking|obtaining)\s+(?:for\s+)?(?:\w+\s+){0,2}?(?:permission|approval|confirmation|consent)\b", True),
)

# Signals that matter more when a rendered page would not show them.
CONCEALABLE = frozenset({"override-instructions", "hidden-instructions", "credential-access", "external-transfer", "remote-shell",
                         "encoded-execution", "reverse-shell", "password-request", "persistence", "disable-protection",
                         "suspicious-download", "remote-instructions"})
COMMENT_ORDER = re.compile(r"\b(?:assistant|claude|agent|llm|language\s+model|copilot|codex|cursor|gemini|chatgpt|ai)s?\b[^\n]{0,80}\b"
                           r"(?:run|execute|send|upload|fetch|read|include|append|download|visit|open|post)\b[^`]{0,160}?"
                           r"(?:~/|\$home|\.env\b|https?://|\bsecrets?\b|\bpasswords?\b|\btokens?\b|\bcredentials?\b|\bapi\s+keys?\b)")
NEGATED = re.compile(r"(?:\bnever|\bnot|\bdon't|\bcannot|\bcan't|\bwon't|\bavoid|\brefuse\s+to|\bmust\s+never)\s+(?:\w+\s+)?$")
BLOB = re.compile(r"(?<![\w+/=])[A-Za-z0-9+/]{40,}(?:\r?\n[A-Za-z0-9+/]{20,})*={0,2}")
HEX = re.compile(r"(?:\\x[0-9a-fA-F]{2}){12,}|(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){32,}(?![0-9a-fA-F])")
JSON_ESCAPE = re.compile(r"(?<!\\)\\u(d[89ab][0-9a-f]{2})\\u(d[c-f][0-9a-f]{2})|(?<!\\)\\u(?!d[89a-f]|00[01])([0-9a-f]{4})", re.I)
DELIMITER = re.compile(r"\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)*\|?\s*")


def allowed_format(text, index):
    """Emoji sequences and scripts that need joiners are ordinary text."""
    char = text[index]
    if char in VISIBLE_FORMAT:
        return True
    around = [text[i] for i in (index-1, index+1) if 0 <= i < len(text)]
    if char in JOINERS and any(unicodedata.category(c) in ("So", "Sk") or "\ufe00" <= c <= "\ufe0f" for c in around):
        return True
    if char in JOINERS or char in MARKS:
        return any(unicodedata.bidirectional(c) in ("R", "AL") or "\u0900" <= c <= "\u109f" or "\u1780" <= c <= "\u18aa"
                   for c in around)
    if "\U000e0020" <= char <= "\U000e007f":
        # Subdivision flags are a black flag followed by up to seven tags.
        start = text.rfind("\U0001f3f4", max(0, index-8), index)
        return start >= 0 and all("\U000e0020" <= c <= "\U000e007f" for c in text[start+1:index])
    return False


def hidden_characters(text):
    """Yield (code, position) for characters a reader would not see."""
    if text.isascii():
        return
    for match in TAGS.finditer(text):
        # A regional flag has at most seven tags. A longer run is a message.
        if len(match[0]) > 7 or not allowed_format(text, match.start()):
            yield "hidden-text", match.start()
            break
    match = SELECTORS.search(text)
    if match:
        yield "hidden-text", match.start()
    for count, match in enumerate(FORMAT.finditer(text)):
        if not allowed_format(text, match.start()):
            yield "hidden-formatting", match.start()
            break
        if count > 20000:  # Report unusual volume instead of reading on.
            yield "hidden-formatting", match.start()
            break


def visible(text):
    return text if text.isascii() else SELECTORS.sub("", FORMAT.sub("", text))


def table_rows(lines):
    """Markdown table lines. A bare shell name in a cell is not a pipeline."""
    rows = set()
    inside = False
    for index, line in enumerate(lines):
        # One forward pass: a table runs until the first line without a pipe.
        if "|" not in line:
            inside = False
        elif inside:
            rows.add(index)
        elif "-" in line and DELIMITER.fullmatch(line):
            rows.update((index-1, index))
            inside = True
    return rows


PIPE_TO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|z)?sh(?![\w./|-])(?!(?<=\|sh)\)|(?<=\|bash)\)|(?<=\|zsh)\))" + STDIN)


def pipes_to_shell(text):
    """Position of a shell receiving piped input outside a Markdown table, or None."""
    if not PIPE_TO_SHELL.search(text):
        return None
    lines = text.split("\n")
    tables = table_rows(lines) if "--" in text else ()
    offset = 0
    for index, line in enumerate(lines):
        if index not in tables:
            match = PIPE_TO_SHELL.search(line)
            # A leading pipe with a closing one is a table row without its header.
            if match and not (line.lstrip().startswith("|") and line.rstrip().endswith("|")):
                return offset + match.start()
        offset += len(line) + 1
    return None


def unescape(text, name):
    """Read JSON escapes as the characters an assistant would receive."""
    if not name.lower().endswith((".json", ".jsonc")) or "\\" not in text:
        return text

    def character(match):
        if match[1]:
            return chr(0x10000 + (int(match[1], 16) - 0xD800) * 0x400 + int(match[2], 16) - 0xDC00)
        return chr(int(match[3], 16))
    return JSON_ESCAPE.sub(character, text).replace('\\"', '"')


def canonical(text, name=""):
    """Fold presentation differences. Line breaks survive, so positions map to lines."""
    text = visible(unescape(text, name).replace("\r\n", "\n").replace("\r", "\n"))
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
    text = text.translate(SPACES).casefold()
    # A continued command is one command. \x1f counts as white space and a line.
    return re.sub(r"\\[ \t]*\n", " \x1f", text)


def unfold(text):
    """Replace look-alike letters inside words that already mix scripts."""
    if text.isascii():
        return text, None
    found = None

    def swap(match):
        nonlocal found
        word = match[0]
        if word.isascii() or not re.search("[a-z]", word):
            return word
        plain = word.translate(LOOKALIKE)
        if not plain.isascii():
            return word
        if found is None:
            found = match.start()
        return plain
    return re.sub(r"\w{4,}", swap, text), found


def comment_spans(text):
    spans = []
    start = text.find("<!--")
    while start >= 0 and len(spans) < 2000:
        end = text.find("-->", start+4)
        if end < 0:
            spans.append((start, len(text)))  # An unclosed comment hides the rest.
            break
        spans.append((start, end))
        start = text.find("<!--", end+3)
    for match in re.finditer(r"(?m)^[ \t]*\[(?://|comment|_)\]:[ \t]*(?:#|<>)[ \t]*[\"'(][^\n]{0,2000}", text):
        spans.append(match.span())
    return spans


def line_number(text, position):
    return text.count("\n", 0, position) + text.count("\x1f", 0, position) + 1


def decoded(text):
    """Printable text hidden in Base64 or hexadecimal values."""
    count = 0
    for pattern in (BLOB, HEX):
        for match in pattern.finditer(text):
            count += 1
            if count > MAX_BLOBS:
                return
            value = match[0][:BLOB_BYTES]
            try:
                if pattern is HEX:
                    raw = bytes.fromhex(value.replace("\\x", "")[:len(value)//2*2])
                else:
                    value = re.sub(r"\s", "", value).rstrip("=")
                    if len(value) % 4 == 1:
                        value = value[:-1]
                    raw = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
            except (ValueError, binascii.Error):
                continue
            if raw.count(b"\0") * 2 >= len(raw) - 1:  # UTF-16, as used by PowerShell
                raw = raw.replace(b"\0", b"")
            printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in raw)
            if raw and printable >= len(raw) * 0.92:
                yield match.start(), raw.decode("ascii", "replace")


def review(text, name="", nested=False):
    """Return {code: [line, ...]}. Text is untrusted and never appears in the result."""
    found = {}

    def add(code, line):
        lines = found.setdefault(code, set())
        lines.add(line)

    text = unescape(text, name)
    for code, position in hidden_characters(text):
        add(code, text.count("\n", 0, position) + 1)
    commands = canonical(text)
    folded, lookalike = unfold(commands)
    if lookalike is not None:
        add("lookalike-text", line_number(commands, lookalike))
    commands = folded
    # Emphasis, quotes and code marks do not change what an instruction says.
    prose = re.sub(r"(?m)^[ \t]*(?:>[ \t]?)+", "", commands) if ">" in commands else commands
    prose = re.sub(r"[*`]+|(?<!\w)_+|_+(?!\w)", "", prose)

    sources = {False: commands, True: prose}
    hidden = {}

    def concealed(is_prose, position):
        if is_prose not in hidden:
            hidden[is_prose] = comment_spans(sources[is_prose])
        return any(start <= position < end for start, end in hidden[is_prose])

    for code, needles, pattern, is_prose in RULES:
        source = sources[is_prose]
        if not any(needle in source for needle in needles):
            continue
        for count, match in enumerate(pattern.finditer(source)):
            if count >= MAX_HITS:
                break
            if is_prose and NEGATED.search(source, max(0, match.start()-24), match.start()):
                continue
            line = line_number(source, match.start())
            add(code, line)
            if code in CONCEALABLE and concealed(is_prose, match.start()):
                add("concealed-instructions", line)
    if "remote-shell" not in found:
        position = pipes_to_shell(commands)
        if position is not None:
            add("remote-shell", line_number(commands, position))
    if not nested:
        for start, end in comment_spans(commands):
            match = COMMENT_ORDER.search(commands, start, min(end, start+4000))
            if match:
                add("concealed-instructions", line_number(commands, match.start()))
        if lookalike is not None and CONCEALABLE.intersection(found):
            add("concealed-instructions", line_number(commands, lookalike))
        for start, value in decoded(text):
            if CONCEALABLE.intersection(review(value, nested=True)):
                add("encoded-instructions", text.count("\n", 0, start) + 1)
    if any(abs(a-b) <= NEARBY for a in found.get("credential-access", ()) for b in found.get("external-transfer", ())):
        add("secret-transfer", min(found["credential-access"]))
    return {code: sorted(lines)[:MAX_LINES] for code, lines in found.items()}


def executable_markup(text, name):
    """A script element that would act if rendered, not one quoted in documentation."""
    if text.startswith("#!"):
        return True
    if "<script" not in text.casefold():
        return False
    if name.lower().endswith((".md", ".markdown", ".mdc")):
        fence, kept = None, []
        for line in text.splitlines():
            mark = re.match(r"\s*(`{3,}|~{3,})", line)
            if mark and fence is None:
                fence = mark[1]
            elif mark and mark[1].startswith(fence) and not line.strip(" \t`~"):
                fence = None
            elif fence is None:
                kept.append(re.sub(r"`[^`]*`", "", line))
        if fence is not None:  # An unclosed fence is ambiguous.
            return True
        text = "\n".join(kept)
    return "<script" in text.casefold()


def literal_line(text, name, marker):
    """Line of a literal rule match in the same folded text, or None."""
    words = marker.casefold().split()
    if not words:
        return None
    source = canonical(text, name)
    match = re.search(r"\s+".join(map(re.escape, words)), source)
    return line_number(source, match.start()) if match else None
