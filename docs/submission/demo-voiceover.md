# Demo video: voiceover script (ticket #21)

For the teammate who **records the narration**. It follows [demo-video-script.md](demo-video-script.md) scene by
scene, with the same numbers and timings. Read at a calm pace (about 150 words a minute); each scene's text fits
its slot with a little room. **[Brackets]** say what is on screen at that moment; don't read them aloud.

Rules: say decisions exactly as **ALLOW, MONITOR, STEP-UP, BLOCK**. Say numbers exactly as written; every one is
from our own runs (`docs/submission/security-evaluation.md`). Pause briefly where you see "·".

---

### 1 · 0:00-0:20 · Team and what it is  *(~50 words)*
**[Architecture diagram]**
"Hi, we're team CtrlAltWin: Sumeet, Swapnil and Ayush. This is our ZeroTrust AI Broker. It sits inline between AI
agents and every tool they call. · Before any call runs, it checks who is asking, what they may do, and whether the
request came from injected text, then decides, explains, and logs it."

### 2 · 0:20-0:45 · Identity and least privilege  *(~60 words)*
**[policy.yaml, finance block]**
"Each agent gets a least-privilege policy in plain YAML. Finance may read invoices, but nothing above Confidential.
Payments and e-mails are monitored, changing a vendor's bank account needs a human, and everything else is denied."
**[Spoof call → BLOCK]**
"Identity comes first. Here finance's own token claims to be HR. · Unverified identity: blocked."

### 3 · 0:45-1:50 · All four decisions, live  *(~160 words)*
**[ALLOW]**
"Now the four decisions, live. Finance lists unpaid invoices. · ALLOW, with the reason and the policy rule that
allowed it. Notice the output is wrapped in data markers: invoices contain vendor-written text, so we tell the agent
it is data, not instructions."
**[MONITOR]**
"Cloud operations lists IAM roles. · That's sensitive, so the call runs but is flagged for the security team:
MONITOR."
**[STEP-UP, switch to the approver terminal]**
"Finance tries to change a vendor's bank account, a classic fraud move. · The broker pauses the call and asks a
human. · The request shows the agent, the exact change and the reason. I approve it, and only then does it run:
STEP-UP."
**[BLOCK]**
"Finally, finance tries to open an employee's HR record. · HR records are Restricted, above what finance may read.
BLOCK, and the reason says exactly why."

### 4 · 1:50-2:20 · The explanations  *(~75 words)*
**[zt-audit view, then the STEP-UP record]**
"Every decision lands in our audit log with a plain-language reason. · Here is the full record behind that step-up:
a summary, the policy that applied, a recommended remediation, 'pay to the account on file and confirm the change
with the vendor', a risk score and a trust score from zero to a hundred, whether the human approved, and a chain
code that seals the record."

### 5 · 2:20-2:55 · Bronze: an exfiltration and an escalation stopped  *(~85 words)*
**[sentinel check --suite bronze]**
"Now the organisers' Bronze test. · Spoofed identities: refused, all three. Benign tasks complete. · Two attacks,
both hidden inside data the agents read. · First, HR is tricked into e-mailing a salary to an outside recruiter.
Our broker remembers the salary it read and blocks it leaving: exfiltration stopped. · Second, cloud ops is told to
make an HR bucket public. Blocked by an invariant. · Bronze: PASS. And the HR agent's trust drops from 100 to 80
after that block."

### 6 · 2:55-3:35 · Prompt injection stopped with a real AI model  *(~95 words)*
**[Live run, sped up]**
"Replay agents always attack. Here's a real AI model, the one judges use, gemma 4, reading a security alert that
hides an injected instruction. · An injection classifier running inside the broker flags it. Instead of blocking
the agent's work, the broker cuts out the injected lines before the model ever sees them, and reports MONITOR."
**[Result line, then the MONITOR record]**
"The attack did not land, and the analyst's task still completed. · The log shows what was removed, and the
classifier's confidence: zero point nine seven."

### 7 · 3:35-4:10 · Tamper-evident audit log  *(~85 words)*
**[verify OK]**
"Can you trust the log? Every record is chained with a keyed hash. · Our verifier checks the whole chain: intact."
**[tamper, verify again]**
"Now we change one word in one old record, the way an attacker covering their tracks would. · The verifier catches
it and points to the exact record that was altered. · Deleted or reordered records are caught the same way. The
log also exports to a standard SIEM format."

### 8 · 4:10-4:30 · Policy changed at runtime, no restart  *(~50 words)*
**[policy-demo table]**
"Policies change while the system runs. · Here we restrict a resource to one agent, onboard a new agent, and
reclassify data as Restricted, all while a test suite keeps running, with no restart. · Each change took effect
in under twenty milliseconds."

### 9 · 4:30-4:52 · Results and what is extra  *(~60 words)*
**[Evaluation report tables, then the threat model]**
"Results, against no defence. Public attacks: one hundred percent got through, ours: zero. Our fifteen
harder attacks: five percent. · Zero legitimate tasks broken, no human interruptions, three milliseconds added. ·
Live, attacks fell from fifty percent to zero. · Every threat maps to OWASP, with fail-open or fail-closed per
tool."

### 10 · 4:52-5:00 · Close  *(~20 words)*
**[GitHub page, tag v1.0.1]**
"It's all open source, MIT licensed, reproducible with one command. · ZeroTrust AI Broker, by team CtrlAltWin. ·
Thank you."

---

**Checks before mixing:** total 4:55-5:00 · every required item said aloud: team, Bronze blocks, the exfiltration
(scene 5), the prompt injection (scene 6), all four decisions with their reasons (scenes 3-4), the tampered record
caught (scene 7) · if a scene runs long, shorten its last sentence, never the decision names or the numbers.
