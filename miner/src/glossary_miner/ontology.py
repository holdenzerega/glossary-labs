from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path


@dataclass
class Cause:
    label: str
    pattern: re.Pattern[str]


@dataclass
class Ontology:
    alias_to_term: dict[str, str] = field(default_factory=dict)
    descriptions: dict[str, str] = field(default_factory=dict)
    required_dimensions: dict[str, list[str]] = field(default_factory=dict)
    causes: list[Cause] = field(default_factory=list)

    def resolve(self, alias: str) -> str | None:
        return self.alias_to_term.get(normalize_name(alias))

    def likely_causes(self, fragments: list[str]) -> list[str]:
        text = "\n".join(fragments)
        return [c.label for c in self.causes if c.pattern.search(text)]


def normalize_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().strip('"').lower()).strip("_")


def load_ontology(path: str | Path | None = None) -> Ontology:
    if path is None:
        raw = resources.files("glossary_miner").joinpath("data/pc_ontology.toml").read_text()
    else:
        raw = Path(path).read_text()
    data = tomllib.loads(raw)
    ont = Ontology()
    for term, spec in data.get("terms", {}).items():
        ont.descriptions[term] = spec.get("description", "")
        ont.required_dimensions[term] = spec.get("required_dimensions", [])
        ont.alias_to_term[normalize_name(term)] = term
        for a in spec.get("aliases", []):
            ont.alias_to_term[normalize_name(a)] = term
    for c in data.get("causes", []):
        ont.causes.append(Cause(c["label"], re.compile(c["pattern"])))
    return ont
