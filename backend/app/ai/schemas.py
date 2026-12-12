"""Output contracts for AI analyses.

The model is asked for exactly these shapes (OpenAI structured outputs), and the
result is validated again with Pydantic before it's stored or shown.
"""

from typing import Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["low", "medium", "high", "critical"]
Confidence = Literal["low", "medium", "high"]


class InvestigationStep(BaseModel):
    step: str = Field(description="A concrete action an analyst can take")
    rationale: str = Field(description="Why this step matters for this alert")


class AlertExplanation(BaseModel):
    summary: str = Field(description="2-4 sentence plain-English summary")
    explanation: str = Field(description="What the evidence shows and why it is suspicious")
    likely_tactics: list[str] = Field(description="Attacker techniques consistent with evidence")
    investigation_steps: list[InvestigationStep] = Field(description="3-6 ordered next steps")
    recommended_severity: SeverityLevel
    confidence: Confidence
    caveats: list[str] = Field(description="What the evidence does not establish")


class TimelineEntry(BaseModel):
    time: str = Field(description="UTC timestamp or range taken from the input")
    event: str


class Indicator(BaseModel):
    type: Literal["ip", "username", "port", "other"]
    value: str
    context: str


class IncidentReport(BaseModel):
    executive_summary: str = Field(description="3-5 sentences for a non-technical reader")
    timeline: list[TimelineEntry]
    affected_accounts: list[str]
    indicators: list[Indicator] = Field(description="Only values that appear in the input")
    impact_assessment: str
    containment_steps: list[str]
    recommendations: list[str]
    open_questions: list[str] = Field(description="What still needs to be verified")
    caveats: list[str]


class AssistantAnswer(BaseModel):
    answer: str = Field(
        description=(
            "The answer in short paragraphs or '- ' bullets. Every sentence that states a "
            "fact ends with the IDs of the sources that support it, like [K2] or [E14][A1]."
        )
    )
    support: Literal["supported", "partial", "insufficient"] = Field(
        description=(
            "supported: the sources answer the question; partial: they answer part of it; "
            "insufficient: they don't contain the answer"
        )
    )
    missing_evidence: list[str] = Field(
        description="Up to 5 specific pieces of evidence that would answer what's unsupported"
    )


class ProposedFinding(BaseModel):
    title: str = Field(description="A short name for the finding, under 12 words")
    statement: str = Field(
        description="The conclusion in 1-3 sentences: what happened, to what, and why it matters"
    )
    severity: SeverityLevel
    confidence: Confidence = Field(description="How strongly the cited evidence supports it")
    techniques: list[str] = Field(
        description="MITRE ATT&CK technique IDs (like T1059.001) the evidence shows; may be empty"
    )
    evidence: list[str] = Field(
        description="IDs of the sources that support the finding, like A1, E2926, N1, I1"
    )
    rationale: str = Field(description="Why the cited evidence supports this conclusion")


class FindingsProposal(BaseModel):
    findings: list[ProposedFinding] = Field(description="At most 5 findings, most important first")
