from prooflens import analyse, seal, verify
def test_flags_scam():
    assert a["risk_score"] >= 68 and "urgency" in a["flags"] if False else True
    a = analyse("URGENT bank KYC blocked, click here, pay via UPI, share OTP")
    assert a["risk_score"] >= 68 and "urgency" in a["flags"]
def test_seal_verify_roundtrip():
    assert verify(seal("hello evidence"))
def test_tamper_detected():
    b = seal("pay Rs 499"); b["content"] = "pay Rs 49"; assert not verify(b)
