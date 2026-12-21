"""Backward-compatibility contract for the v1 /analyze response."""


def test_risk_confidence_is_still_returned(client, fake_llm, brute_force_logs):
    """Existing API clients still receive risk.confidence, although the UI no longer shows it."""
    body = client.post("/analyze", json={"logs": brute_force_logs}).json()

    risk = body["risk"]
    assert isinstance(risk["confidence"], int)
    assert risk["confidence"] == min(95, int(risk["score"] * 10 + 5))


def test_risk_confidence_is_marked_deprecated_in_openapi(client):
    schema = client.get("/openapi.json").json()
    confidence = schema["components"]["schemas"]["RiskScore"]["properties"]["confidence"]

    assert confidence["deprecated"] is True
    assert "not a model" in confidence["description"]
    # Still required, so existing clients relying on it are not broken.
    assert "confidence" in schema["components"]["schemas"]["RiskScore"]["required"]
