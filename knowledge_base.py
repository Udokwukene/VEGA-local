from rag import add_knowledge

def load_knowledge():
    # OWASP Top 10
    add_knowledge("owasp_sqli", """
VULNERABILITY: SQL Injection (OWASP A03:2021)
DESCRIPTION: SQL injection occurs when untrusted data is sent to an interpreter as part of a command or query.
DETECTION: Test input fields with: ' OR '1'='1, ' OR 1=1--, '; DROP TABLE users;--
TOOLS: sqlmap -u "http://target.com/page?id=1" --dbs
IMPACT: Full database access, authentication bypass, data exfiltration.
REMEDIATION: Use parameterized queries, prepared statements, input validation.
BOUNTY RANGE: Medium to Critical ($500 - $10,000)
PROGRAMS: HackerOne, Bugcrowd, Google VRP, Microsoft MSRC
""", {"category": "injection", "severity": "critical"})

    add_knowledge("owasp_xss", """
VULNERABILITY: Cross-Site Scripting XSS (OWASP A03:2021)
DESCRIPTION: XSS flaws occur whenever an application includes untrusted data in a web page without proper validation.
DETECTION PAYLOADS: <script>alert(1)</script>, <img src=x onerror=alert(1)>, "><svg onload=alert(1)>
TYPES: Reflected, Stored, DOM-based
TOOLS: Burp Suite Scanner, XSStrike, manual testing
IMPACT: Session hijacking, credential theft, defacement.
REMEDIATION: Output encoding, Content Security Policy headers, input validation.
BOUNTY RANGE: Low to High ($100 - $5,000)
PROGRAMS: Google VRP, Facebook Bug Bounty, HackerOne
""", {"category": "xss", "severity": "high"})

    add_knowledge("owasp_idor", """
VULNERABILITY: Insecure Direct Object Reference IDOR (OWASP A01:2021)
DESCRIPTION: IDOR occurs when an application uses user-controllable input to access objects directly.
DETECTION: Change numeric IDs in URLs, API calls, hidden form fields. Example: /api/user/1234 -> /api/user/1235
TOOLS: Burp Suite Intruder, manual testing
IMPACT: Unauthorized access to other users data, account takeover.
REMEDIATION: Implement access control checks, use indirect references.
BOUNTY RANGE: Medium to Critical ($300 - $10,000)
REAL EXAMPLE: Changing user_id parameter in profile endpoint exposes other users private data.
PROGRAMS: Shopify, Twitter, HackerOne
""", {"category": "access_control", "severity": "high"})

    add_knowledge("owasp_ssrf", """
VULNERABILITY: Server-Side Request Forgery SSRF (OWASP A10:2021)
DESCRIPTION: SSRF flaws occur when an application fetches a remote resource using user-supplied URL.
DETECTION: Test URL parameters with: http://localhost, http://127.0.0.1, http://169.254.169.254/latest/meta-data/
TOOLS: Burp Collaborator, manual testing
IMPACT: Internal network access, cloud metadata theft, remote code execution.
REMEDIATION: Whitelist allowed URLs, disable unnecessary URL schemes.
BOUNTY RANGE: High to Critical ($1,000 - $15,000)
PROGRAMS: Google VRP, Shopify, GitLab
""", {"category": "ssrf", "severity": "critical"})

    add_knowledge("owasp_auth", """
VULNERABILITY: Broken Authentication (OWASP A07:2021)
DESCRIPTION: Authentication weaknesses allow attackers to compromise passwords, keys, or session tokens.
DETECTION: Test for weak passwords, default credentials, missing rate limiting on login, weak session tokens.
PAYLOADS: admin/admin, admin/password, test/test, guest/guest
TOOLS: Hydra, Burp Suite Intruder
IMPACT: Account takeover, privilege escalation.
REMEDIATION: Multi-factor authentication, strong password policy, secure session management.
BOUNTY RANGE: Medium to Critical ($500 - $10,000)
PROGRAMS: GitHub, Dropbox, Microsoft MSRC
""", {"category": "authentication", "severity": "high"})

    add_knowledge("owasp_xxe", """
VULNERABILITY: XML External Entity XXE (OWASP A05:2021)
DESCRIPTION: XXE occurs when XML input containing a reference to an external entity is processed by a weakly configured parser.
DETECTION PAYLOAD: <?xml version="1.0"?><!DOCTYPE root [<!ENTITY test SYSTEM "file:///etc/passwd">]><root>&test;</root>
TOOLS: Burp Suite, manual testing
IMPACT: File read, SSRF, remote code execution.
REMEDIATION: Disable external entity processing in XML parsers.
BOUNTY RANGE: High to Critical ($1,000 - $10,000)
PROGRAMS: Google VRP, Microsoft MSRC, HackerOne
""", {"category": "xxe", "severity": "high"})

    add_knowledge("owasp_rce", """
VULNERABILITY: Remote Code Execution RCE
DESCRIPTION: RCE allows an attacker to execute arbitrary code on the target server.
DETECTION: Test command injection in input fields: ; ls, && whoami, | id, `id`
TOOLS: Burp Suite, commix
IMPACT: Full server compromise, data breach.
REMEDIATION: Input validation, avoid system calls with user input, use safe APIs.
BOUNTY RANGE: Critical ($5,000 - $50,000+)
PROGRAMS: Google VRP, Microsoft MSRC, Apple Security
""", {"category": "rce", "severity": "critical"})

    add_knowledge("recon_methodology", """
RECON METHODOLOGY FOR BUG BOUNTY:
STEP 1 - Subdomain Enumeration: subfinder -d target.com -silent | httpx -silent
STEP 2 - Port Scanning: nmap -sV -T3 --top-ports 100 target.com
STEP 3 - Technology Detection: whatweb target.com
STEP 4 - Directory Fuzzing: ffuf -u https://target.com/FUZZ -w wordlist.txt -mc 200,301,302
STEP 5 - Vulnerability Scanning: nikto -h target.com
STEP 6 - Manual Testing: Use Burp Suite to intercept and modify requests
STEP 7 - Report Writing: Document findings with clear steps to reproduce
GOOD BEGINNER PROGRAMS: Shopify, GitLab, GitHub, HackerOne CTF programs
""", {"category": "methodology", "severity": "info"})

    add_knowledge("report_template", """
BUG BOUNTY REPORT TEMPLATE:
TITLE: [Vulnerability Type] in [Component/Endpoint]
SEVERITY: Critical/High/Medium/Low
CVSS SCORE: X.X

SUMMARY:
Brief description of the vulnerability and its impact.

STEPS TO REPRODUCE:
1. Navigate to [URL]
2. [Action taken]
3. [Observed result]

PROOF OF CONCEPT:
[Screenshot or code demonstrating the vulnerability]

IMPACT:
[What an attacker can achieve by exploiting this]

REMEDIATION:
[Recommended fix]

REFERENCES:
- OWASP: [relevant link]
- CWE: [relevant ID]
""", {"category": "template", "severity": "info"})

    add_knowledge("nmap_analysis", """
NMAP OUTPUT ANALYSIS GUIDE:
OPEN PORT 22 (SSH): Check for weak credentials, outdated OpenSSH versions with known CVEs
OPEN PORT 80/443 (HTTP/HTTPS): Run nikto, ffuf, check for misconfigurations
OPEN PORT 21 (FTP): Test anonymous login, check for outdated vsftpd
OPEN PORT 3306 (MySQL): Should not be public facing, test for weak credentials
OPEN PORT 27017 (MongoDB): Check if authentication is disabled
OPEN PORT 6379 (Redis): Check if authentication is disabled, often left open
OPEN PORT 8080/8443: Admin panels, development servers, check for default credentials
OUTDATED SOFTWARE: Cross-reference versions with CVE database for known exploits
""", {"category": "nmap", "severity": "info"})

    add_knowledge("rate_limit_testing", """
VULNERABILITY: Missing Rate Limiting
DESCRIPTION: Endpoints without rate limiting allow brute force and enumeration attacks.
DETECTION: Send 100+ requests per minute to sensitive endpoints (login, password reset, OTP)
TOOLS: Burp Suite Intruder, ffuf
ENDPOINTS TO TEST: /login, /forgot-password, /reset-password, /api/otp, /register
IMPACT: Account takeover via brute force, user enumeration.
REMEDIATION: Implement rate limiting, CAPTCHA, account lockout policies.
BOUNTY RANGE: Low to Medium ($100 - $1,000)
GOOD PROGRAMS TO TEST: GitLab, Shopify, GitHub Security Bug Bounty
""", {"category": "rate_limiting", "severity": "medium"})

    add_knowledge("beginner_programs", """
BEST BUG BOUNTY PROGRAMS FOR BEGINNERS:
1. GitLab - generous payouts, well documented scope, fast response
2. Shopify - large attack surface, good for IDOR and logic flaws
3. GitHub Security - clear scope, responsive team
4. Microsoft MSRC - large scope, good payouts for high severity
5. Google VRP - competitive but high payouts ($100 - $31,337+)
6. HackerOne CTF programs - practice without legal risk
7. Intigriti - European platform, less competition than HackerOne
8. Open Bug Bounty - good for beginners, XSS focus
STRATEGY: Start with GitLab or Shopify. Look for new features. Test API endpoints for IDOR.
""", {"category": "programs", "severity": "info"})

    print(f"Knowledge base loaded successfully.")

if __name__ == "__main__":
    load_knowledge()