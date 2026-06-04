from flask import Flask, request, jsonify, render_template
import subprocess
import requests
from memory import init_db, save_message, get_history
from rag import query_knowledge
from normalizer import normalize
from analyzer import detect_anomalies

app = Flask(__name__)
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "phi4-mini"

SYSTEM_PROMPT = """You are Vega, a bug bounty analyst.
Rules:
- Only use evidence provided
- Do NOT hallucinate vulnerabilities
- Be concise and technical
- Give next-step payloads when relevant
- Output format:
[FINDING]
Evidence:
Risk:
Next Step:
Confidence:"""

init_db()

def build_context(target=""):
    history = get_history(limit=6, target=target)
    return "\n".join([f"{r}: {m}" for r, m in history])

def clean_reply(reply):
    for stop in ["\nUser:", "\nVega:", "\nHuman:", "\nAssistant:"]:
        if stop in reply:
            reply = reply.split(stop)[0].strip()
    return reply

def ask_vega(message, target="", use_rag=True):
    history = build_context(target)
    rag = query_knowledge(message, n_results=1) if use_rag else ""

    prompt = f"""TARGET: {target}
HISTORY:
{history}
KNOWLEDGE:
{rag}
INPUT:
{message}"""

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "system": SYSTEM_PROMPT,
        "stream": False,
        "options": {
            "num_predict": 300,
            "temperature": 0.4
        }
    }

    try:
        res = requests.post(OLLAMA_URL, json=payload, timeout=600)
        reply = res.json().get("response", "No response from model.")
        reply = clean_reply(reply)
        save_message("user", message, target)
        save_message("vega", reply, target)
        return reply
    except Exception as e:
        return f"Error contacting Ollama: {str(e)}"

def run_tool(tool, target):
    clean = target.replace("https://", "").replace("http://", "").rstrip("/")
    commands = {
        "subfinder": ["subfinder", "-d", clean, "-silent"],
        "nmap": ["nmap", "-sV", "--top-ports", "100", clean],
        "whatweb": ["whatweb", target, "--color=never"],
        "nikto": ["nikto", "-h", target, "-maxtime", "60"],
        "ffuf": ["ffuf", "-u", f"{target}/FUZZ", "-w",
                "/usr/share/wordlists/dirb/common.txt", "-mc", "200,301,302", "-t", "40"]
    }
    if tool not in commands:
        return "Invalid tool"
    try:
        result = subprocess.run(commands[tool], capture_output=True, text=True, timeout=120)
        return result.stdout or result.stderr or "No output."
    except subprocess.TimeoutExpired:
        return f"{tool} timed out."
    except Exception as e:
        return f"Error: {str(e)}"

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/chat", methods=["POST"])
def chat():
    data = request.json
    msg = data.get("message", "")
    target = data.get("target", "")
    reply = ask_vega(msg, target)
    return jsonify({"response": reply})

@app.route("/run-tool", methods=["POST"])
def tool():
    data = request.json
    tool_name = data.get("tool", "")
    target = data.get("target", "")

    if not target:
        return jsonify({"response": "No target set."})

    raw = run_tool(tool_name, target)
    normalized = normalize(tool_name, raw)
    anomalies = detect_anomalies(normalized)
    final_input = anomalies if anomalies else normalized
    analysis = ask_vega(str(final_input), target, use_rag=False)

    return jsonify({"response": f"=== TOOL OUTPUT ===\n{raw}\n\n=== VEGA ANALYSIS ===\n{analysis}"})

@app.route("/clear-memory", methods=["POST"])
def clear():
    from memory import clear_history
    clear_history()
    return jsonify({"response": "Memory cleared."})

if __name__ == "__main__":
    app.run(debug=True, port=5000)