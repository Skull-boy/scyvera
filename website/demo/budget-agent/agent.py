"""Budget agent: tries five comments against a budget of three an hour."""
from scyvera import ContractEnforcer
from scyvera.exceptions import GuardrailViolationError

gate = ContractEnforcer.load("contract.yaml")


@gate.gate("github:issues:comment", "side_effect")
def post_comment(number):
    return f"comment on #{number}"


for number in (41, 42, 43, 44, 45):
    try:
        post_comment(number)
        print(f"  comment on #{number}   ALLOW")
    except GuardrailViolationError:
        entry = gate.get_audit_log()[-1]
        print(f"  comment on #{number}   DENY   {entry.contract_field_reference}")

allowed = sum(e.decision == "ALLOWED" for e in gate.get_audit_log())
print(f"{allowed} of 5 side effects ran; the budget resets after 1h")
