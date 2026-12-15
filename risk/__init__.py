"""AgentCap AI Risk Engine.

A second judge that sits after the deterministic policy (OPA/Rego). It can only
make a decision stricter (allow -> approval_required -> deny), never looser:

    final decision = stricter(policy decision, risk decision)

Components
----------
* ``intent``   - intent-aware authorization: does this action serve the task the
                 user actually gave? (offline semantic matcher, optional LLM judge)
* ``scanner``  - prompt-injection scanner for content returned from S3
* ``anomaly``  - behavioural anomaly scoring over the agent's recent decisions,
                 with automatic quarantine
* ``copilot``  - explainable risk brief for the human approver
* ``engine``   - combines the signals into one score and decision floor
"""

from risk.engine import RiskAssessment, RiskConfig, RiskEngine, stricter

__all__ = ["RiskAssessment", "RiskConfig", "RiskEngine", "stricter"]
