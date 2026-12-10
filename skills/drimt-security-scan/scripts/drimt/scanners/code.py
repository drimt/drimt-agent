"""Lightweight, line-based application code patterns (fallback when Semgrep is absent)."""
from __future__ import annotations

import re

from ..catalog import make_finding

LANGS = {
    ".py": "py", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".cjs": "js",
    ".vue": "js", ".java": "java", ".kt": "java", ".go": "go", ".php": "php", ".rb": "rb", ".cs": "cs",
    ".html": "html", ".jinja": "html", ".j2": "html",
}
USER = r"(?:request\.(?:args|form|values|json|data|GET|POST|query_params|params|files|cookies|headers)|req\.(?:query|body|params|headers|cookies)|\$_(?:GET|POST|REQUEST|COOKIE)|params\[|user_input|userInput)"
LLM_OUT = r"(?:completion|response\.choices|choices\[0\]|\.message\.content|llm_output|llm_response|model_output|generated_code|ai_response|agent_output|\.invoke\(|\.predict\(|output_text)"

RULES = [
    # (rule_id, langs or None for all, regex, message)
    ("CODE-SQL-INJECTION", {"py"}, r"""\.(?:execute|executemany|raw|executescript)\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\+|\.format\())""", "SQL built with string formatting"),
    ("CODE-SQL-INJECTION", {"js"}, r"""\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)""", "SQL built with template literal/concatenation"),
    ("CODE-SQL-INJECTION", {"java"}, r"""(?:executeQuery|executeUpdate|prepareStatement|createQuery|execute)\(\s*"[^"]*"\s*\+""", "SQL built with string concatenation"),
    ("CODE-SQL-INJECTION", {"go"}, r"""\.(?:Query|Exec|QueryRow)(?:Context)?\([^)]*fmt\.Sprintf""", "SQL built with fmt.Sprintf"),
    ("CODE-SQL-INJECTION", {"php"}, r"""(?:mysqli?_query|->query|->exec)\s*\([^)]*\$_(?:GET|POST|REQUEST)""", "SQL built from request input"),
    ("CODE-COMMAND-INJECTION", {"py"}, r"""\bos\.(?:system|popen)\((?!\s*["'][^"'{}%]*["']\s*\))|\bsubprocess\.\w+\([^)]*shell\s*=\s*True|commands\.getoutput\(""", "Shell command execution"),
    ("CODE-COMMAND-INJECTION", {"js"}, r"""\b(?:exec|execSync)\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|[a-zA-Z_][\w.]*\s*[,)+])|child_process['"]\)\.exec\(""", "child_process.exec with dynamic command"),
    ("CODE-COMMAND-INJECTION", {"java"}, r"""Runtime\.getRuntime\(\)\.exec\(""", "Runtime.exec call"),
    ("CODE-COMMAND-INJECTION", {"go"}, r"""exec\.Command\(\s*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/c)\"""", "Shell invoked via exec.Command"),
    ("CODE-COMMAND-INJECTION", {"php"}, r"""\b(?:system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*[^)]*\$_(?:GET|POST|REQUEST)""", "Shell command from request input"),
    ("CODE-COMMAND-INJECTION", {"rb"}, r"""(?:system|exec|%x|`)\s*\(?[^)]*#\{""", "Shell command with interpolation"),
    ("CODE-EVAL", {"py"}, r"""(?<![\w.])(?:eval|exec)\(\s*(?!["'])[^)]""", "eval/exec of dynamic data"),
    ("CODE-EVAL", {"js"}, r"""(?<![\w.])eval\(\s*(?!["'`])|new\s+Function\(|setTimeout\(\s*["'`]|vm\.runIn\w+Context\(""", "Dynamic code evaluation"),
    ("CODE-EVAL", {"php", "rb"}, r"""(?<![\w.])eval\s*\(""", "eval call"),
    ("CODE-UNSAFE-DESERIALIZATION", {"py"}, r"""\b(?:pickle|cPickle|dill|shelve)\.loads?\(|\byaml\.load\((?![^)]*(?:Safe|CSafe)Loader)|\byaml\.unsafe_load\(|\bmarshal\.loads\(|jsonpickle\.decode\(""", "Unsafe deserializer"),
    ("CODE-UNSAFE-DESERIALIZATION", {"java"}, r"""new\s+ObjectInputStream\(|XMLDecoder\(|enableDefaultTyping\(""", "Java native deserialization"),
    ("CODE-UNSAFE-DESERIALIZATION", {"php"}, r"""\bunserialize\s*\(""", "PHP unserialize"),
    ("CODE-UNSAFE-DESERIALIZATION", {"rb"}, r"""Marshal\.load|YAML\.load\((?![^)]*permitted_classes)""", "Ruby unsafe load"),
    ("CODE-UNSAFE-DESERIALIZATION", {"js"}, r"""node-serialize|serialize\.unserialize\(""", "node-serialize unserialize"),
    ("CODE-UNSAFE-DESERIALIZATION", {"cs"}, r"""BinaryFormatter\(|TypeNameHandling\.(?:All|Auto|Objects)""", ".NET unsafe deserialization"),
    ("CODE-WEAK-HASH", None, r"""hashlib\.(?:md5|sha1)\(|createHash\(\s*['"](?:md5|sha1)['"]|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|\bmd5\.New\(|sha1\.New\(|DigestUtils\.(?:md5|sha1)|(?<![\w.])(?:md5|sha1)\s*\(\s*\$""", "MD5/SHA1 used"),
    ("CODE-WEAK-CIPHER", None, r"""AES\.MODE_ECB|Cipher\.getInstance\(\s*"(?:[^"]*ECB[^"]*|DES[^"]*|RC4|AES)"|createCipheriv?\(\s*['"](?:des|rc4|aes-\d+-ecb)|\bDES\.new\(|\bARC4\.new\(|des\.NewCipher\(|rc4\.NewCipher\(""", "Weak cipher/ECB mode"),
    ("CODE-TLS-VERIFY-DISABLED", None, r"""verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED['"]?\]?\s*=\s*['"]?0|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|ssl\._create_unverified_context|check_hostname\s*=\s*False|CERT_NONE|ServerCertificateValidationCallback\s*=.*true""", "Certificate validation disabled"),  # drimt:ignore CODE-TLS-VERIFY-DISABLED
    ("CODE-DEBUG-ENABLED", {"py"}, r"""\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b""", "Debug mode enabled"),
    ("CODE-DEBUG-ENABLED", {"js"}, r"""app\.use\(\s*errorhandler\(\)|devtool\s*:\s*['"]eval""", "Debug middleware enabled"),
    ("CODE-CORS-WILDCARD", None, r"""Access-Control-Allow-Origin['"]?\s*[,:=]\s*['"]\*['"]|cors\(\s*\{[^}]*origin\s*:\s*(?:['"]\*['"]|true)|CORS\([^)]*(?:origins|resources)\s*=\s*['"]?\*|AllowAllOrigins\s*:\s*true|allow_origins\s*=\s*\[\s*['"]\*['"]|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|AllowAnyOrigin\(\)""", "Wildcard CORS"),
    ("CODE-JWT-NO-VERIFY", None, r"""algorithms?\s*[=:]\s*\[?\s*['"]none['"]|['"]verify_signature['"]\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|ignoreExpiration\s*:\s*true|\.parseUnverified\(|jwt\.decode\(\s*[^,)]+\)\s*$|ParseUnverified\(""", "JWT verification disabled"),
    ("CODE-XSS-SINK", {"js", "html"}, r"""\.(?:innerHTML|outerHTML)\s*\+?=(?!=)|dangerouslySetInnerHTML|document\.write(?:ln)?\(|insertAdjacentHTML\(|v-html\s*=|bypassSecurityTrust\w+\(|\$\([^)]*\)\.html\(\s*[^)'"]""", "Unescaped HTML sink"),
    ("CODE-XSS-SINK", {"py", "html"}, r"""\|\s*safe\b|mark_safe\(|Markup\(\s*f?["']?[^)]*\{|autoescape\s*=\s*False|{%\s*autoescape\s+(?:false|off)""", "Auto-escaping bypassed"),
    ("CODE-XSS-SINK", {"php"}, r"""\becho\s+\$_(?:GET|POST|REQUEST)""", "Echo of request input"),
    ("CODE-SSRF", {"py"}, r"""(?:requests|httpx|urllib\.request|urllib3|aiohttp\.ClientSession\(\))\.(?:get|post|put|delete|head|request|urlopen)\(\s*(?:f["'][^"']*\{[^}]*""" + USER + r"""|""" + USER + r""")""", "HTTP request to user-controlled URL"),
    ("CODE-SSRF", {"js"}, r"""(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|got|needle|request|http\.get|https\.get)\(\s*(?:`[^`]*\$\{\s*)?""" + USER, "HTTP request to user-controlled URL"),
    ("CODE-SSRF", {"php"}, r"""(?:file_get_contents|curl_init|fopen)\s*\(\s*\$_(?:GET|POST|REQUEST)""", "Fetch of user-controlled URL"),
    ("CODE-PATH-TRAVERSAL", {"py"}, r"""(?:open|send_file|send_from_directory|FileResponse|os\.path\.join)\([^)]*""" + USER, "File path from user input"),
    ("CODE-PATH-TRAVERSAL", {"js"}, r"""(?:readFile(?:Sync)?|createReadStream|sendFile|res\.download|path\.(?:join|resolve)|unlink(?:Sync)?)\([^)]*""" + USER, "File path from user input"),
    ("CODE-PATH-TRAVERSAL", {"php"}, r"""(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST)|(?:file_get_contents|fopen|readfile)\s*\(\s*\$_(?:GET|POST|REQUEST)""", "File path from user input"),
    ("CODE-INSECURE-RANDOM", {"js"}, r"""Math\.random\(\).*(?:token|secret|password|passwd|key|nonce|otp|salt|session)|(?:token|secret|password|key|nonce|otp|salt|session)\w*\s*[:=].*Math\.random\(\)""", "Math.random for security value"),
    ("CODE-INSECURE-RANDOM", {"py"}, r"""(?:token|secret|password|key|nonce|otp|salt|session)\w*\s*=.*\brandom\.(?:random|randint|choice|choices|getrandbits)\(""", "random module for security value"),
    ("CODE-MASS-ASSIGNMENT", {"js"}, r"""\.(?:create|update|findByIdAndUpdate|findOneAndUpdate|updateOne|insertOne|build|assign)\(\s*(?:[^,()]+,\s*)?req\.body\s*[,)]|Object\.assign\([^,]+,\s*req\.body\)""", "Request body bound to model"),
    ("CODE-MASS-ASSIGNMENT", {"py"}, r"""\(\s*\*\*\s*request\.(?:data|json|POST|form|get_json\(\))""", "Request body unpacked into model"),
    ("CODE-MASS-ASSIGNMENT", {"rb"}, r"""params\.permit!""", "All params permitted"),
    ("CODE-OPEN-REDIRECT", None, r"""(?:redirect|HttpResponseRedirect|res\.redirect|sendRedirect)\(\s*""" + USER, "Redirect to user-controlled URL"),
    ("CODE-SENSITIVE-LOG", None, r"""(?:console\.(?:log|info|debug)|logger\.\w+|logging\.\w+|log\.(?:Print\w*|info|debug)|print)\([^)]*\b(?:password|passwd|secret|api_?key|access_?token|credit_?card)\b(?!\s*[:=]\s*['"]\*)""", "Sensitive value logged"),
    ("CODE-GRAPHQL-INTROSPECTION", {"js", "py"}, r"""introspection\s*[:=]\s*(?:true|True)""", "GraphQL introspection enabled"),
    # ---- LLM / agent patterns
    ("LLM-OUTPUT-EXECUTION", {"py", "js"}, r"""(?:(?<![\w.])eval|(?<![\w.])exec|os\.system|subprocess\.\w+|execSync|child_process\.exec|cursor\.execute|\.query|\.raw)\(\s*[^)\n]*""" + LLM_OUT, "Model output executed/queried"),
    ("LLM-EXCESSIVE-AGENCY", {"py", "js"}, r"""allow_dangerous_code\s*=\s*True|allow_dangerous_requests\s*=\s*True|PythonREPLTool\(|PythonAstREPLTool\(|ShellTool\(|load_tools\(\s*\[[^\]]*['"](?:terminal|python_repl|shell)['"]|BashProcess\(|dangerouslyAllowBrowser\s*:\s*true|--dangerously-skip-permissions|permission_mode\s*=\s*['"]bypassPermissions""", "Agent has unrestricted dangerous capability"),  # drimt:ignore LLM-EXCESSIVE-AGENCY
    ("LLM-TRUST-REMOTE-CODE", {"py"}, r"""trust_remote_code\s*=\s*True""", "trust_remote_code enabled"),
    ("LLM-UNSAFE-MODEL-LOAD", {"py"}, r"""torch\.load\((?![^)]*weights_only\s*=\s*True)|load_model\([^)]*safe_mode\s*=\s*False|joblib\.load\(""", "Pickle-based model loading"),
    ("LLM-PROMPT-INJECTION", {"py", "js"}, r"""(?:\b(?:system_prompt|system_message|prompt|instructions)\b|SystemMessage\(|["']role["']\s*:\s*["']system["'])[^\n]*(?:f["'][^"'\n]*\{[^}]*|`[^`\n]*\$\{[^}]*|\+\s*)""" + USER, "User input interpolated into prompt"),
    ("LLM-PROMPT-INJECTION", {"py", "js"}, r"""["']role["']\s*:\s*["']system["'][^\n]*(?:f["'][^"'\n]*\{|`[^`\n]*\$\{)\s*(?:user_message|message|query|question|user_input|input|body|text)\b""", "User input interpolated into system prompt"),
    ("LLM-SECRET-IN-PROMPT", {"py", "js"}, r"""(?:system_prompt|SYSTEM_PROMPT|["']role["']\s*:\s*["']system["'])[^\n]*(?:password|api[_ ]?key|secret|token)\s*(?:is|:|=)\s*\S{4,}""", "Secret embedded in system prompt"),
    ("LLM-UNBOUNDED-CONSUMPTION", {"py", "js"}, r"""max_(?:output_)?tokens\s*[=:]\s*(?:None|null|-1|\d{6,})""", "Unbounded token limit"),
]
COMPILED = [(rid, langs, re.compile(rx, re.I if rid.startswith(("CODE-SENSITIVE", "CODE-INSECURE", "LLM-SECRET")) else 0), msg)
            for rid, langs, rx, msg in RULES]


def scan(ctx) -> list:
    out = []
    for rel in ctx.files:
        ext = "." + rel.rsplit(".", 1)[-1].lower() if "." in rel.rsplit("/", 1)[-1] else ""
        lang = LANGS.get(ext)
        if not lang or rel.endswith((".min.js", ".bundle.js")):
            continue
        lines = ctx.lines(rel)
        for i, line in enumerate(lines, 1):
            if len(line) > 1000:
                continue
            s = line.lstrip()
            if s.startswith(("#", "//", "*", "/*")) and lang not in ("html",):
                continue
            hit_rules = set()
            for rid, langs, rx, msg in COMPILED:
                if langs and lang not in langs or rid in hit_rules:
                    continue
                if rx.search(line):
                    hit_rules.add(rid)
                    out.append(make_finding(rid, rel, i, msg, line))
            if "LLM-OUTPUT-EXECUTION" in hit_rules:
                out = [f for f in out if not (f.file == rel and f.line == i and f.rule_id in ("CODE-EVAL", "CODE-COMMAND-INJECTION", "CODE-SQL-INJECTION"))]
    return out
