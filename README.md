# LLM Guardrail & SIEM Alerting Lab

A Python-based AI security gateway and telemetry pipeline designed to detect **OWASP Top 10 for LLM Applications** threats—including direct/obfuscated **Prompt Injection (LLM01)**, **Sensitive Information Disclosure / API Key Leakage (LLM02)**, and **RAG Data Poisoning (LLM05)**—and emit normalized JSON alerts for SIEM ingestion (Elastic Stack / Kibana).

## Architecture & Detection Workflow
1. **Input Normalization (`normalize_text`):** Strips invisible Unicode tag characters (`U+E0000`–`U+E007F`) and decodes Base64-encoded payloads to prevent filter evasion.
2. **Threat Detection (`evaluate_event`):** Evaluates prompts, RAG document ingestions, and model responses against OWASP LLM Top 10 rules and assigns a severity `risk_score` (`0`–`95`).
3. **SIEM Telemetry Export (`ai_security_alerts.ndjson`):** Outputs structured NDJSON logs mapped to **MITRE ATLAS (`AML.T0051`)** for rapid KQL threat hunting and root cause analysis in Kibana.

## Sample SIEM Hunting Queries (KQL)
```kql
verdict : "BLOCKED" and risk_score >= 85
```
```kql
findings.owasp_id : ("LLM01" or "LLM05")
```

## Quick Start
```powershell
python ai_guardrail_scanner.py
Get-Content ai_security_alerts.ndjson
```python ai_guardrail_scanner.py
