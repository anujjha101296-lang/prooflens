# ProofLens

**A verifiable scam-evidence vault, sealed as programmable data on Irys.**

ProofLens analyses a suspicious message or call transcript, explains the fraud pattern in plain language, and seals a tamper-evident evidence bundle — original content, extracted entities (UPI IDs, numbers, URLs, amounts), AI/rule rationale, timestamp, SHA-256 hash — as programmable data on Irys, with access rules the victim controls. A bank, cyber-cell or family member can then verify exactly what was received, when, and why it was flagged, without trusting a screenshot.

## Why Irys
Screenshots are forgeable and lose metadata. Fraud evidence must be verifiable, permanent and access-controlled — exactly what programmable data provides: storage with embedded logic, ingress proofs as receipts, and scoped, expiring read access that travels with the data.

## Prototype (this repo)
- `prooflens.py` — pattern analysis (urgency / impersonation / payment redirection), entity extraction, bundle sealing and verification.
- `test_prooflens.py` — tests including tamper detection.

Run: `python3 prooflens.py` · Test: `python3 -m pytest -q`

The sealing/verification logic runs locally in this prototype so it can be audited end to end; the production step stores the same bundle on Irys. No on-chain receipt is claimed here.

## Roadmap
Irys SDK upload + ingress-proof receipt, scoped access links for banks/police with access logging, Hinglish LLM analysis layer (building on ScamLens), verification page anyone can open.

Built by Anuj Kumar Jha for IRYS Prove & Build (Hack2skill).
