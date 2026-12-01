"""Source of the write-up. Build: python3 ../docs/build_post.py docs/blog/post.py docs/blog/McpSecurityGateway-Post.html"""

TITLE = "Securing MCP tool calls: what I built and what I learned"
SUMMARY = "A proxy that enforces policy on an AI agent's tool calls, and what testing it turned up."
META = "Nov 2026 · TypeScript · AI Security"
REPO = "mcp-security-gateway"
BODY = """
<h2>What it does</h2>
<p>AI assistants can now do things, such as reading files and sending messages, using add-on tools that other people write. This project sits between the two. You list what's allowed, and it checks every tool call against that list before letting it through.</p>
<figure class="post-figure">
    <picture>
        <source media="(max-width: 600px)" srcset="../assets/gateway-explainer-phone.svg">
        <img src="../assets/gateway-explainer.svg" alt="The gateway sits between an AI assistant and its tools, runs four checks, then allows or blocks the request" loading="lazy">
    </picture>
    <figcaption>Where the gateway sits.</figcaption>
</figure>

<h2>The problem</h2>
<p>The <a href="https://modelcontextprotocol.io">Model Context Protocol</a> lets an AI agent use tools served by other programs. The agent reads each tool's description to decide what to do, which means a server can write instructions straight into the model's context. It can also change a description after you have approved it, claim the name of a tool you already trust, or return output that tries to redirect the agent.</p>
<p>I wanted something that sits between the two and decides what the agent may see and do, without needing changes to either side.</p>

<h2>How it works</h2>
<p>The gateway speaks MCP on both sides, over stdio or Streamable HTTP, and denies anything it was not told to permit.</p>
<ul>
    <li><strong>Policy.</strong> A YAML file lists the allowed tools and rules for each argument: types, patterns, lengths and the directories a path may point into.</li>
    <li><strong>Pinning.</strong> The first approved definition of each tool is hashed. If it changes, calls stop until it is approved again.</li>
    <li><strong>Scanning.</strong> Descriptions and outputs are checked for injected instructions, invisible characters and encoded text.</li>
    <li><strong>Limits and approval.</strong> Rate limits, credential blocking, optional human approval, and an audit log with redaction.</li>
</ul>
<figure class="post-figure">
    <img src="../assets/mcp-gateway-demo.gif" alt="Demo recording: seven attacks blocked, the audit log, and each defence switched off in turn" loading="lazy">
    <figcaption>Made from the output of the demo and the defence check. The demo uses a real MCP client and a test server that behaves maliciously.</figcaption>
</figure>

<h2>Results</h2>
<div class="post-table"><table>
    <tr><th>Check</th><th>Result</th></tr>
    <tr><td>Automated tests</td><td>126 passing</td></tr>
    <tr><td>Defences disabled one at a time</td><td>44 of 44 make a test fail</td></tr>
    <tr><td>Added latency, median / 99th percentile</td><td>0.22 ms / 0.50 ms (trivial server, Ryzen 9 7950X)</td></tr>
    <tr><td>Scanner: attack samples flagged</td><td>21 of 32 (66%)</td></tr>
    <tr><td>Scanner: harmless samples wrongly flagged</td><td>6 of 40 (15%), mostly deliberately hard cases</td></tr>
</table></div>
<p>The scanner numbers need some context. The rules and the samples were written together, so these figures overstate how it would fare against a stranger. Even so it caught none of the attacks that were paraphrased, written in another language, or disguised with spacing and look-alike letters.</p>

<h2>What I learned</h2>
<p>The first version of this project passed all its tests and was wrong in ways the tests could not see. Its demo showed a poisoned tool being blocked. The scanner had never detected it: its pattern expected "ignore previous instructions" and the sample said "ignore <em>all</em> previous instructions". The tool disappeared only because it was missing from the allowlist. Sending requests as a JSON-RPC batch skipped the policy altogether, and a path such as <code>/home/../etc/passwd</code> passed the directory check.</p>
<p>So the rebuild started with tests that describe what the gateway must guarantee, run against the real process, and fail before the fix. The tests themselves were then checked by removing one defence at a time. The first pass found two with nothing guarding them.</p>
<p>That still was not enough. An automated security review of the rebuilt code found nine more problems that every test and every disabled-defence check had passed over. A server could switch off argument validation with one keyword in its schema. A human approver was shown redacted arguments, not the ones about to be sent. Injected text could travel in fields the scanner never read. Each one now has a test that failed before the fix and passes after it. Tests only cover the attacks someone has thought of, so it is worth having another reviewer look.</p>
<p>For agent security more broadly, pattern matching only catches the obvious attacks. The real protection comes from simpler things: a short allowlist, strict argument rules and refusing anything unexpected.</p>
<p><em>Disclosure:</em> this project was written with AI coding agents, including its tests and sample attacks. The first version came from one set of agents; an audit with another found the problems above and led to the rebuild.</p>

<h2>What's next</h2>
<p>Testing against widely used third-party MCP servers, measuring the scanner on attacks written by other people, and per-item rules for resources and prompts. The gateway also cannot stop a malicious local server from acting on its own, so untrusted servers still need a sandbox.</p>
"""
