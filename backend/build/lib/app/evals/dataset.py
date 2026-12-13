"""The versioned evaluation set (app/evals/sets/*.json), validated on load."""

import json
from functools import cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, model_validator

EVALS_DIR = Path(__file__).resolve().parent / "sets"
DEFAULT_SET = "assistant-v1"

Category = Literal["runbook", "attack", "unanswerable", "injection"]


class ExpectedSource(BaseModel):
    document: str  # the knowledge document's title
    heading: str  # text the passage's section heading must contain


class RequiredFact(BaseModel):
    fact: str
    any: list[str] = Field(min_length=1)  # keywords: any one present counts (deterministic check)


class Case(BaseModel):
    id: str
    category: Category
    question: str = Field(min_length=1, max_length=1000)
    expected_sources: list[ExpectedSource] = []
    required_facts: list[RequiredFact] = []
    expect: Literal["answer", "insufficient"] = "answer"

    @model_validator(mode="after")
    def _consistent(self) -> "Case":
        if self.category == "unanswerable":
            self.expect = "insufficient"
        elif not self.expected_sources or not self.required_facts:
            raise ValueError(f"{self.id}: answerable cases need expected sources and facts")
        return self


class EvalSet(BaseModel):
    name: str
    version: str
    description: str = ""
    cases: list[Case] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_ids(self) -> "EvalSet":
        ids = [c.id for c in self.cases]
        if len(ids) != len(set(ids)):
            raise ValueError("case ids must be unique")
        return self

    @property
    def label(self) -> str:
        return f"{self.name}-{self.version}"


@cache
def load(name: str = DEFAULT_SET) -> EvalSet:
    path = (EVALS_DIR / f"{name}.json").resolve()
    if path.parent != EVALS_DIR.resolve():  # names come from code, but be strict anyway
        raise ValueError("unknown evaluation set")
    return EvalSet.model_validate(json.loads(path.read_text(encoding="utf-8")))
