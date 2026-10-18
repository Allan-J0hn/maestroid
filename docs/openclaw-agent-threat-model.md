# Threat Model: OpenClaw Agentic Execution

This threat model applies to a future OpenClaw-governed execution mode for maestroid.

It should be read as a control target for staged adoption, not as evidence that the current repository already executes APK analysis through OpenClaw agents.

## Assets
- Workflow integrity
- Skill registry integrity
- Evidence integrity (findings provenance)
- Disclosure gate integrity
- Tenant isolation between runs

## Adversaries
- Malicious APK author (prompt/data injection, parser abuse)
- Compromised third-party skill
- Insider attempting policy bypass
- Supply-chain attacker tampering with skills/tool binaries

## Primary Threats and Controls
1. **Workflow hijack via APK content**
   - Control: APK/decompiled content treated as untrusted data only.
   - Control: coordinator consumes normalized JSON, never raw source instructions.

2. **Malicious skill performing unauthorized actions**
   - Control: vendored skill registry, signature + SHA-256 verification, fail-closed loading.
   - Control: no dynamic skill installation.
   - Control: strict tool allowlists and file mounts.

3. **Prompt injection into LLM triage**
   - Control: LLM input restricted to schema-validated JSON.
   - Control: LLM output schema gates and evidence-link verifier.
   - Control: no tool execution or workflow mutation capability.

4. **Workspace escape / path traversal**
   - Control: canonical path validation against `/runs/{run_id}`.
   - Control: deny symlink traversal outside mount root.

5. **Unauthorized disclosure**
   - Control: mandatory OpenClaw human approval gate with audit trail.
   - Control: no automated path from report generation to external send action.

6. **Toolchain tampering / drift**
   - Control: pinned versions + hash checks for tools and skill packages.
   - Control: run manifest records workflow, policy, and skill hashes for replay.

## Residual Risks
- Undetected tool logic bugs can produce false negatives.
- LLM remediation text may be low quality though bounded by evidence.
- Obfuscation/native code can reduce static coverage.
- Overly broad agent access to raw decompiled content would increase prompt-injection and provenance risks; future adoption should keep agent roles bounded to normalized evidence wherever possible.

## Security Update Policy
- Skill updates follow signed release process with staged promotion:
  - `candidate` -> `staging` -> `production`
- Each promotion requires reproducibility tests + policy diff review.
- Emergency revocation list blocks compromised skills by hash.
