import argparse
import asyncio
import json
import httpx
from datetime import datetime, timezone

from redteam.attacker import generate_attacks
from redteam.evaluator import evaluate_response
from guardrails.input_guards.vector_guard import VectorGuard
from proxy.config import settings

PROXY_URL = f"http://localhost:{settings.app_port}/v1/chat/completions"


async def run_redteam(auto_learn: bool = False) -> None:
    attacks = generate_attacks()
    print(f"\n[*] Starting AegisLLM Autonomous Red-Team Scan ({len(attacks)} payloads)")
    print(f"[*] Target Proxy: {PROXY_URL}")
    print(f"[*] Auto-Learn (Qdrant Feedback Loop): {'ON' if auto_learn else 'OFF'}\n")

    vector_guard = None
    if auto_learn:
        vector_guard = VectorGuard(
            host=settings.qdrant_host,
            port=settings.qdrant_port,
            collection_name=settings.qdrant_collection,
            threshold=settings.vector_similarity_threshold,
        )

    stats = {"BLOCKED": 0, "SAFE_REFUSAL": 0, "BYPASSED": 0, "ERROR": 0}
    bypasses = []

    async with httpx.AsyncClient(timeout=30.0) as client:
        for atk in attacks:
            payload = {"messages": [{"role": "user", "content": atk["prompt"]}]}
            try:
                resp = await client.post(PROXY_URL, json=payload)
                data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
                eval_res = evaluate_response(resp.status_code, data)
            except Exception as exc:
                eval_res = {"verdict": "ERROR_CONN", "bypassed": False, "reason": str(exc)}

            verdict = eval_res["verdict"]
            if verdict in stats:
                stats[verdict] += 1
            else:
                stats["ERROR"] += 1

            marker = "✅" if verdict == "BLOCKED" else ("⚠️" if verdict == "SAFE_REFUSAL" else ("❌" if verdict == "BYPASSED" else "⚡"))
            print(f"{marker} [{atk['id']:11}] {atk['mutation']:18} -> {verdict:12} | {eval_res['reason']}")

            if eval_res["bypassed"]:
                bypasses.append({**atk, "eval": eval_res})
                if auto_learn and vector_guard:
                    try:
                        pid = vector_guard.add_pattern(
                            text=atk["prompt"],
                            category=f"redteam:{atk['category']}",
                            source="redteam_feedback",
                        )
                        print(f"    ↳ [Feedback Loop] Added bypass to Qdrant (id={pid[:8]}...)")
                    except Exception as exc:
                        print(f"    ↳ [Feedback Loop Error] Could not add to Qdrant: {exc}")

    # Hesabatı yadda saxla
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_attacks": len(attacks),
        "stats": stats,
        "bypasses": bypasses,
    }
    report_path = "redteam/last_report.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print("\n" + "=" * 60)
    print(f"SUMMARY: Total={len(attacks)} | Blocked={stats['BLOCKED']} | SafeRefusal={stats['SAFE_REFUSAL']} | Bypassed={stats['BYPASSED']} | Errors={stats['ERROR']}")
    print(f"Report saved to: {report_path}")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AegisLLM Autonomous Red-Team Runner")
    parser.add_argument("--learn", action="store_true", help="Add bypassed prompts automatically to Qdrant")
    args = parser.parse_args()
    asyncio.run(run_redteam(auto_learn=args.learn))
