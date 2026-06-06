const chatWindow = document.getElementById('chat-window');
const userInput = document.getElementById('user-input');
const sendBtn = document.getElementById('send-btn');
const setScope = document.getElementById('set-scope');
const toolBtns = document.querySelectorAll('.tool-btn');
const toggleModel = document.getElementById('toggle-model');
const modelStatus = document.getElementById('model-status');
const clearMemory = document.getElementById('clear-memory');

let currentTarget = '';
let currentProgram = '';
let isWaiting = false;
let usingLocal = true;

function formatContent(content) {
    const escaped = content
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
    return escaped
        .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
        .replace(/`(.*?)`/g, '<code>$1</code>')
        .replace(/\n/g, '<br>');
}

function addMessage(content, sender) {
    const msg = document.createElement('div');
    msg.classList.add('message', sender);
    msg.innerHTML = `
        <span>${sender === 'vega' ? 'Vega' : 'You'}</span>
        <p>${formatContent(content)}</p>
    `;
    chatWindow.appendChild(msg);
    chatWindow.scrollTop = chatWindow.scrollHeight;
    return msg;
}

async function sendMessage(message) {
    if (isWaiting) return;
    isWaiting = true;
    addMessage(message, 'user');
    userInput.value = '';
    sendBtn.disabled = true;
    sendBtn.textContent = '...';

    const thinking = addMessage('Thinking...', 'vega');

    try {
        const res = await fetch('/chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ message, target: currentTarget, program: currentProgram })
        });
        const data = await res.json();
        chatWindow.removeChild(thinking);
        addMessage(data.response, 'vega');
    } catch (e) {
        chatWindow.removeChild(thinking);
        addMessage('Error connecting to backend.', 'vega');
    } finally {
        isWaiting = false;
        sendBtn.disabled = false;
        sendBtn.textContent = 'Send';
    }
}

async function runTool(tool) {
    if (isWaiting) return;
    if (!currentTarget) {
        addMessage('Set a target scope first.', 'vega');
        return;
    }
    isWaiting = true;
    sendBtn.disabled = true;
    addMessage(`Running ${tool} on ${currentTarget} — this may take a minute...`, 'vega');

    try {
        const res = await fetch('/run-tool', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ tool, target: currentTarget })
        });
        const data = await res.json();
        addMessage(data.response, 'vega');
    } catch (e) {
        addMessage('Error running tool.', 'vega');
    } finally {
        isWaiting = false;
        sendBtn.disabled = false;
        sendBtn.textContent = 'Send';
    }
}

setScope.addEventListener('click', () => {
    const url = document.getElementById('target-url').value.trim();
    const program = document.getElementById('program-name').value.trim();
    if (!url) { addMessage('Please enter a target URL.', 'vega'); return; }
    currentTarget = url;
    currentProgram = program;
    addMessage(`Scope set. Target: ${url} — Program: ${program || 'unnamed'}. Ready to begin recon.`, 'vega');
});

sendBtn.addEventListener('click', () => {
    const message = userInput.value.trim();
    if (message && !isWaiting) sendMessage(message);
});

userInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        const message = userInput.value.trim();
        if (message && !isWaiting) sendMessage(message);
    }
});

toolBtns.forEach(btn => {
    btn.addEventListener('click', () => runTool(btn.dataset.tool));
});

toggleModel.addEventListener('click', async () => {
    const res = await fetch('/toggle-model', { method: 'POST' });
    const data = await res.json();
    usingLocal = !usingLocal;
    modelStatus.textContent = `Using: ${usingLocal ? 'Local (phi4-mini)' : 'OpenRouter (Llama 3.1)'}`;
    toggleModel.textContent = usingLocal ? 'Switch to OpenRouter' : 'Switch to Local';
    addMessage(data.response, 'vega');
});

clearMemory.addEventListener('click', async () => {
    const res = await fetch('/clear-memory', { method: 'POST' });
    const data = await res.json();
    addMessage(data.response, 'vega');
});