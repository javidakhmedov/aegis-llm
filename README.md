# AegisLLM — Autonomous AI Red-Teaming & Real-Time Guardrail Proxy

AegisLLM is an end-to-end **AI Security** framework combining a low-latency **defensive LLM firewall** with an **autonomous red-teaming engine** and a real-time **Streamlit SOC Command Center**.

## Key Features

- **3-Layer Parallel Input Guardrails (`asyncio.gather`):**
  - **Heuristics & Obfuscation Detection:** Regex rules + automatic Base64 payload decoding for OWASP LLM01 attacks.
  - **Vector Similarity (Qdrant):** Semantic matching against known jailbreak and prompt-injection embeddings (`all-MiniLM-L6-v2`).
  - **ML Intent Classifier:** `DeBERTa-v3` (`protectai/deberta-v3-base-prompt-injection-v2`) to catch subtle roleplay and social-engineering bypasses.
- **Output Guardrails:** Automatic masking of sensitive data (OpenAI/AWS/GitHub keys, JWTs, emails, internal IPs, private keys).
- **Autonomous Red-Teaming Engine:** Generates raw, Base64-obfuscated, and academic-framed attack mutations based on OWASP LLM scenarios.
- **Closed-Loop Feedback (`--learn`):** Any bypassed attack is automatically indexed into Qdrant to harden future defenses.
- **SIEM-Ready Telemetry:** Structured JSONL security logs ready for Splunk, Wazuh, or ELK ingestion.
- **Live SOC Dashboard:** Real-time metrics, logs, Red-Team reports, and an interactive prompt tester built with Streamlit.

## Quick Start

    # 1. Start infrastructure (Qdrant, Prometheus, Grafana)
    docker compose up -d

    # 2. Activate environment & install dependencies
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt

    # 3. Start the AegisLLM Proxy
    uvicorn proxy.main:app --host 0.0.0.0 --port 8000 --reload

    # 4. Run Autonomous Red-Team Scan with Feedback Loop
    python3 -m redteam.runner --learn

    # 5. Launch Web Dashboard
    streamlit run dashboard/app.py --server.port 8501

Open `http://localhost:8501` to view the Command Center.
