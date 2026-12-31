"""ProofLens: seal AI-flagged scam evidence as a verifiable bundle.

Prototype for IRYS Prove & Build. A bundle contains the original content,
extracted entities, a plain-language risk rationale, a timestamp and a
SHA-256 hash over the canonical bundle. In production the bundle is stored
as programmable data on Irys (ingress proof = receipt, access rules travel
with the data); here sealing/verification runs locally so anyone can audit
the logic. No on-chain receipt is faked.
"""
import hashlib, json, re, time

PATTERNS = {
    "urgency": r"\b(urgent|immediately|within \d+ (hours|minutes)|account (will be )?(blocked|suspended)|last chance)\b",
    "impersonation": r"\b(bank|rbi|income tax|police|customer care|kyc|verify your account)\b",
    "payment_redirection": r"\b(upi|pay|transfer|send money|otp|pin|cvv|click (here|the link))\b",
}
ENTITY_PATTERNS = {
    "upi_id": r"[\w.\-]{2,}@[a-zA-Z]{2,}",
    "phone": r"(?:\+91[\-\s]?)?[6-9]\d{9}",
    "url": r"https?://[^\s]+|www\.[^\s]+",
    "amount_inr": r"(?:₹|Rs\.?|INR)\s?[\d,]+",
}

def analyse(text: str) -> dict:
    low = text.lower()
    flags = [name for name, pat in PATTERNS.items() if re.search(pat, low)]
    entities = {k: sorted(set(re.findall(p, text))) for k, p in ENTITY_PATTERNS.items()}
    score = min(100, 34 * len(flags) + 8 * sum(bool(v) for v in entities.values()))
    rationale = ("Flagged for: " + ", ".join(flags)) if flags else "No known scam pattern matched."
    return {"flags": flags, "entities": entities, "risk_score": score, "rationale": rationale}

def seal(text: str, owner: str = "victim") -> dict:
    bundle = {"version": 1, "owner": owner, "sealed_at_unix": int(time.time()),
              "content": text, "analysis": analyse(text),
              "access": {"read": [owner], "expires_unix": None}}
    canonical = json.dumps(bundle, sort_keys=True, ensure_ascii=False).encode()
    bundle["sha256"] = hashlib.sha256(canonical).hexdigest()
    return bundle

def verify(bundle: dict) -> bool:
    claimed = bundle.get("sha256", "")
    rest = {k: v for k, v in bundle.items() if k != "sha256"}
    canonical = json.dumps(rest, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(canonical).hexdigest() == claimed

if __name__ == "__main__":
    msg = "URGENT: Your bank KYC is pending. Account will be blocked within 2 hours. Click here and pay Rs 499 via UPI to verify@okbank or call 9876543210"
    b = seal(msg)
    print(json.dumps(b, indent=2, ensure_ascii=False))
    print("verify(original):", verify(b))
    b["content"] = b["content"].replace("499", "49")
    print("verify(tampered):", verify(b))
