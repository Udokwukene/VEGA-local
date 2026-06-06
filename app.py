from flask import Flask, request, jsonify, render_template
import subprocess
import requests
import re
from memory import init_db, save_message, get_history
from rag import query_knowledge
from normalizer import normalize
from analyzer import detect_anomalies, score_findings

app = Flask(__name__)

# ─────────────────────────────────────────
# MODEL CONFIGURATION
# ─────────────────────────────────────────

# Local model
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_LOCAL = "phi4-mini"

# OpenRouter config
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_API_KEY = "your-openrouter-api-key-here"  # Replace this

# Provider priority order — tries each in order until one works
PROVIDERS = [
    "openrouter_llama",   # Best quality, free tier
    "openrouter_gemma",   # Backup free model
    "local_phi4"          # Always available offline fallback
]

OPENROUTER_MODELS = {
    "openrouter_llama": "meta-llama/llama-3.1-8b-instruct:free",
    "openrouter_gemma": "google/gemma-3-12b:free",
}

# Set this to force a specific provider — None = auto fallback
FORCE_PROVIDER = None

# ─────────────────────────────────────────
# SYSTEM PROMPT
# ─────────────────────────────────────────

SYSTEM_PROMPT = """You are Vega, a professional bug bounty security analyst created by Kene.

Your expertise:
- Web application vulnerabilities: XSS, SQLi, IDOR, SSRF, RCE, XXE, CSRF, SSTI, LFI
- Recon and enumeration methodology
- Security tool analysis: nmap, subfinder, ffuf, nikto, whatweb
- Bug bounty report writing for HackerOne and Bugcrowd
- OWASP Top 10 and CVE analysis

How you respond:
- Casual questions: 1-2 sentences max, direct and friendly
- Security questions: technical and precise with actual payloads or steps
- Tool output analysis: structured findings with risk level and next steps
- Report requests: professional HackerOne-style format

Hard rules:
- Never claim to be made by Microsoft, Google, OpenAI or any company — you were created by Kene
- Never simulate fake tool output or invent CVE numbers you are unsure about
- Never repeat yourself or continue the conversation after your answer ends
- Never add unrelated vulnerability types to an answer
- Answer only what was asked — stay focused and concise"""

# ─────────────────────────────────────────
# KEYWORD LISTS
# ─────────────────────────────────────────

SECURITY_KEYWORDS = [
    "vulnerability", "payload", "exploit", "xss", "sqli", "idor",
    "ssrf", "rce", "recon", "subdomain", "port", "scan", "bypass",
    "injection", "fuzzing", "burp", "nmap", "ffuf", "nikto", "subfinder",
    "whatweb", "nuclei", "sqlmap", "owasp", "cve", "bug bounty", "pentest",
    "hacking", "attack", "brute", "token", "session", "cookie", "jwt",
    "redirect", "upload", "lfi", "rfi", "xxe", "ssti", "csrf", "finding",
    "report", "scope", "enumerate", "directory", "endpoint",
    "firewall", "malware", "phishing", "ransomware", "rootkit", "backdoor",
    "service", "version", "technology", "vuln", "vulnerable"
]

CASUAL_KEYWORDS = [
    "hi", "hello", "hey", "who are you", "your name", "what are you",
    "how are you", "good morning", "good evening", "what can you do"
]

HISTORY_TRIGGERS = [
    "you said", "earlier", "before", "remember", "what did",
    "my name", "i told", "we discussed", "last time", "previous",
    "i mentioned", "i said", "what was"
]

init_db()

# ─────────────────────────────────────────
# HELPER FUNCTIONS
# ─────────────────────────────────────────

def build_context(target=""):
    history = get_history(limit=4, target=target)
    context = []
    for role, message in history:
        truncated = message[:200] + "..." if len(message) > 200 else message
        context.append(f"{role}: {truncated}")
    return "\n".join(context)

def needs_history(message):
    msg = message.lower()
    return any(kw in msg for kw in HISTORY_TRIGGERS)

def is_security_query(message):
    msg = message.lower()
    return any(kw in msg for kw in SECURITY_KEYWORDS)

def is_casual_query(message):
    msg = message.lower()
    return any(kw in msg for kw in CASUAL_KEYWORDS)

def clean_reply(reply):
    # Strip hallucinated dialogue
    for stop in ["\nUser:", "\nVega:", "\nHuman:", "\nAssistant:",
                 "\nUSER:", "\nASSISTANT:", "USER MESSAGE:", "USER:",
                 "\nQuestion:", "Question:"]:
        if stop in reply:
            reply = reply.split(stop)[0].strip()

    # Strip hallucinated company claims
    bad_prefixes = [
        "As an AI developed by Microsoft",
        "As an AI developed by Google",
        "As an AI developed by OpenAI",
        "I am an AI developed by",
        "As Vega, an AI developed by",
        "As an AI assistant developed",
    ]
    for prefix in bad_prefixes:
        if reply.lower().startswith(prefix.lower()):
            reply = "I'm Vega, your bug bounty assistant. " + reply[len(prefix):].strip()

    # Strip fake XML/HTML tool output tags
    reply = re.sub(r'<BURP.*?>', '', reply, flags=re.IGNORECASE)
    reply = re.sub(r'<FINDING.*?>', '', reply, flags=re.IGNORECASE)
    reply = re.sub(r'<XSSTRIKE.*?>', '', reply, flags=re.IGNORECASE)
    reply = re.sub(r'<SCANNER.*?>', '', reply, flags=re.IGNORECASE)
    reply = re.sub(r'<!--.*?-->', '', reply, flags=re.DOTALL)

    return reply.strip()

def build_prompt(message, target="", use_rag=True):
    context_parts = []

    if target:
        context_parts.append(f"Target: {target}")

    if use_rag and is_security_query(message):
        try:
            rag = query_knowledge(message, n_results=1)
            if rag:
                context_parts.append(f"Reference:\n{rag[:300]}")
        except Exception:
            pass

    if needs_history(message):
        history = build_context(target)
        if history:
            context_parts.append(f"History:\n{history}")

    context = "\n\n".join(context_parts)
    return f"{context}\n\nQuestion: {message}" if context else f"Question: {message}"

# ─────────────────────────────────────────
# MODEL PROVIDERS
# ─────────────────────────────────────────

def call_local(prompt, short=False):
    payload = {
        "model": MODEL_LOCAL,
        "prompt": prompt,
        "system": SYSTEM_PROMPT,
        "stream": False,
        "options": {
            "num_predict": 80 if short else 200,
            "temperature": 0.3 if short else 0.35,
            "top_p": 0.85,
            "repeat_penalty": 1.4
        }
    }
    res = requests.post(OLLAMA_URL, json=payload, timeout=600)
    res.raise_for_status()
    return res.json().get("response", "")

def call_openrouter(prompt, model_key, short=False):
    model = OPENROUTER_MODELS[model_key]
    headers = {
        "Authorization": f"Bearer {OPENROUTER_API_KEY}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://vega.local",
        "X-Title": "Vega Bug Bounty Assistant"
    }
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt}
        ],
        "max_tokens": 100 if short else 400,
        "temperature": 0.3 if short else 0.4
    }
    res = requests.post(OPENROUTER_URL, json=payload, headers=headers, timeout=60)
    res.raise_for_status()
    data = res.json()
    return data["choices"][0]["message"]["content"]

def ask_vega(message, target="", use_rag=True):
    prompt = build_prompt(message, target, use_rag)
    short = is_casual_query(message) and not is_security_query(message)

    # Determine provider order
    providers = [FORCE_PROVIDER] if FORCE_PROVIDER else PROVIDERS

    reply = None
    used_provider = None

    for provider in providers:
        try:
            if provider == "local_phi4":
                reply = call_local(prompt, short=short)
            elif provider in OPENROUTER_MODELS:
                if OPENROUTER_API_KEY == "your-openrouter-api-key-here":
                    continue  # Skip if key not set
                reply = call_openrouter(prompt, provider, short=short)

            if reply and len(reply.strip()) > 0:
                used_provider = provider
                break

        except requests.exceptions.Timeout:
            continue  # Try next provider
        except Exception:
            continue  # Try next provider

    if not reply:
        reply = "All providers unavailable. Check that ollama run phi4-mini is running."

    reply = clean_reply(reply)
    save_message("user", message[:300], target)
    save_message("vega", reply[:300], target)
    return reply

# ─────────────────────────────────────────
# TOOL RUNNER
# ─────────────────────────────────────────

def run_tool(tool, target):
    clean = target.replace("https://", "").replace("http://", "").rstrip("/")
    commands = {
        "subfinder": ["subfinder", "-d", clean, "-silent"],
        "nmap": ["nmap", "-sV", "--top-ports", "100", clean],
        "whatweb": ["whatweb", target, "--color=never"],
        "nikto": ["nikto", "-h", target, "-maxtime", "60"],
        "ffuf": ["ffuf", "-u", f"{target}/FUZZ", "-w",
                "/usr/share/wordlists/dirb/common.txt",
                "-mc", "200,201,301,302,403,500",
                "-t", "40", "-s"]
    }
    if tool not in commands:
        return "Invalid tool"
    try:
        result = subprocess.run(
            commands[tool],
            capture_output=True,
            text=True,
            timeout=120
        )
        output = result.stdout or result.stderr or "No output."
        return output[:3000] if len(output) > 3000 else output
    except subprocess.TimeoutExpired:
        return f"{tool} timed out after 120 seconds."
    except FileNotFoundError:
        return f"{tool} not found. Make sure it is installed."
    except Exception as e:
        return f"Error running {tool}: {str(e)}"

# ─────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/chat", methods=["POST"])
def chat():
    data = request.json
    msg = data.get("message", "")
    target = data.get("target", "")
    if not msg:
        return jsonify({"response": "Empty message."})
    reply = ask_vega(msg, target)
    return jsonify({"response": reply})

@app.route("/run-tool", methods=["POST"])
def tool():
    data = request.json
    tool_name = data.get("tool", "")
    target = data.get("target", "")

    if not target:
        return jsonify({"response": "No target set. Set a scope first."})

    raw = run_tool(tool_name, target)

    priority_line = ""
    final_input = []
    try:
        normalized = normalize(tool_name, raw)
        anomalies = detect_anomalies(normalized)
        final_input = anomalies if anomalies else normalized
        score_data = score_findings(anomalies)
        priority_line = f"\nPRIORITY: {score_data['priority']} (Score: {score_data['score']})\n"
    except Exception:
        final_input = [{"type": "raw", "value": raw[:1000]}]

    save_message("user", f"Ran {tool_name} on {target}", target)

    analysis = ask_vega(
        f"Tool: {tool_name}\nTarget: {target}\nFindings: {str(final_input)[:800]}\nAnalyze these findings. What are the risks and next steps?",
        target,
        use_rag=False
    )

    return jsonify({
        "response": f"=== {tool_name.upper()} OUTPUT ==={priority_line}\n{raw}\n\n=== VEGA ANALYSIS ===\n{analysis}"
    })

@app.route("/set-provider", methods=["POST"])
def set_provider():
    global FORCE_PROVIDER
    data = request.json
    provider = data.get("provider", None)
    if provider and provider not in PROVIDERS and provider != "auto":
        return jsonify({"response": f"Unknown provider. Options: {PROVIDERS} or auto"})
    FORCE_PROVIDER = None if provider == "auto" else provider
    mode = f"Auto fallback ({' → '.join(PROVIDERS)})" if not FORCE_PROVIDER else provider
    return jsonify({"response": f"Provider set to: {mode}"})

@app.route("/toggle-model", methods=["POST"])
def toggle_model():
    global FORCE_PROVIDER
    # Cycle through providers
    if FORCE_PROVIDER is None:
        FORCE_PROVIDER = "openrouter_llama"
    elif FORCE_PROVIDER == "openrouter_llama":
        FORCE_PROVIDER = "openrouter_gemma"
    elif FORCE_PROVIDER == "openrouter_gemma":
        FORCE_PROVIDER = "local_phi4"
    else:
        FORCE_PROVIDER = None

    mode = f"Auto fallback" if not FORCE_PROVIDER else FORCE_PROVIDER
    return jsonify({"response": f"Provider: {mode}"})

@app.route("/clear-memory", methods=["POST"])
def clear():
    from memory import clear_history
    clear_history()
    return jsonify({"response": "Memory cleared."})

@app.route("/status", methods=["GET"])
def status():
    from rag import count_documents
    try:
        doc_count = count_documents()
    except Exception:
        doc_count = "unknown"
    return jsonify({
        "active_provider": FORCE_PROVIDER or "auto",
        "provider_order": PROVIDERS,
        "api_key_set": OPENROUTER_API_KEY != "your-openrouter-api-key-here",
        "rag_documents": doc_count,
        "status": "running"
    })

if __name__ == "__main__":
    app.run(debug=True, port=5000)