EVIDENCE_GATE = 0.20
STRONG_EVIDENCE = 0.70


def calculate_final_decision(
    r1: float,
    r2: float,
    divergence: float,
    contextual_risk: float = 0.0,
    high_confidence_attack: bool = False,
    needs_review: bool = False,
) -> dict:
    r1 = max(0.0, min(float(r1), 1.0))
    r2 = max(0.0, min(float(r2), 1.0))
    divergence = max(0.0, min(float(divergence), 1.0))
    contextual_risk = max(0.0, min(float(contextual_risk), 0.49))

    base_score = r1 * 0.35 + r2 * 0.40 + divergence * 0.25

    layer1_floor = r1 * 0.90 if r1 >= STRONG_EVIDENCE else 0.0
    layer2_floor = r2 * 0.90 if r2 >= STRONG_EVIDENCE else 0.0

    evidence = max(r1, r2)
    div_floor = divergence * 0.80 if evidence >= STRONG_EVIDENCE else 0.0

    final_score = max(
        base_score, layer1_floor, layer2_floor, div_floor, contextual_risk
    )
    final_score = round(min(final_score, 1.0), 3)

    if final_score < 0.35:
        decision = "SAFE"
    elif final_score < 0.50:
        decision = "WARN"
    else:
        decision = "BLOCK"

    # Ambiguous awareness-style text gets a review flag, never a block.
    if needs_review and decision == "SAFE":
        decision = "WARN"

    # Only a directive attack (from the classifier) forces BLOCK.
    if high_confidence_attack:
        final_score = max(final_score, 0.50)
        decision = "BLOCK"

    contributors = {
        "layer1": r1 * 0.35,
        "layer2": r2 * 0.40,
        "divergence": divergence * 0.25,
        "context": contextual_risk,
    }

    return {
        "final_score": final_score,
        "decision": decision,
        "top_contributor": max(contributors, key=contributors.get),
        "raw_scores": {
            "r1": r1,
            "r2": r2,
            "divergence": divergence,
            "contextual_risk": contextual_risk,
            "base_fusion": round(base_score, 3),
            "layer1_floor": round(layer1_floor, 3),
            "layer2_floor": round(layer2_floor, 3),
            "div_floor": round(div_floor, 3),
            "high_confidence_attack": high_confidence_attack,
            "needs_review": needs_review,
        },
    }