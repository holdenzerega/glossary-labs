from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

_PACK_SUFFIX = "_ontology.toml"

_UNIVERSAL_CAUSES: list[tuple[str, str]] = [
    ("void or cancellation handling", r"(?i)(is_void|void|cancel|cancelled|cancellation_date)"),
    ("refund, reversal or chargeback handling", r"(?i)(refund|reversal|reversed|chargeback|dispute)"),
    ("test, internal or sandbox filtering", r"(?i)(is_test|is_internal|sandbox|test_mode)"),
    ("distinct vs row count", r"(?i)\bdistinct\b"),
    ("status or lifecycle filtering", r"(?i)status"),
]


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

    def register(
        self,
        term: str,
        *,
        aliases: Iterable[str] = (),
        description: str = "",
        required_dimensions: list[str] | None = None,
    ) -> None:
        norm_term = normalize_name(term)
        if not norm_term:
            return
        self.alias_to_term.setdefault(norm_term, term)
        for a in aliases:
            na = normalize_name(a)
            if na:
                self.alias_to_term.setdefault(na, term)
        if description and not self.descriptions.get(term):
            self.descriptions[term] = description
        else:
            self.descriptions.setdefault(term, "")
        if required_dimensions is not None:
            self.required_dimensions[term] = list(required_dimensions)
        else:
            self.required_dimensions.setdefault(term, [])

    def likely_causes(self, fragments: list[str]) -> list[str]:
        text = "\n".join(fragments)
        return [c.label for c in self.causes if c.pattern.search(text)]


def normalize_name(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.strip().strip('"').lower()).strip("_")


def available_packs() -> list[str]:
    data_dir = resources.files("glossary_miner").joinpath("data")
    packs = [
        entry.name[: -len(_PACK_SUFFIX)]
        for entry in data_dir.iterdir()
        if entry.name.endswith(_PACK_SUFFIX)
    ]
    return sorted(packs)


def _merge_toml(ont: Ontology, raw: str) -> None:
    data = tomllib.loads(raw)
    for term, spec in data.get("terms", {}).items():
        if "description" in spec:
            ont.descriptions[term] = spec["description"]
        else:
            ont.descriptions.setdefault(term, "")
        if "required_dimensions" in spec:
            ont.required_dimensions[term] = list(spec["required_dimensions"])
        else:
            ont.required_dimensions.setdefault(term, [])
        ont.alias_to_term[normalize_name(term)] = term
        for a in spec.get("aliases", []):
            ont.alias_to_term[normalize_name(a)] = term
    existing_labels = {c.label for c in ont.causes}
    for c in data.get("causes", []):
        if c["label"] not in existing_labels:
            ont.causes.append(Cause(c["label"], re.compile(c["pattern"])))
            existing_labels.add(c["label"])


def load_ontology(path: str | Path | None = None, *, pack: str | None = None) -> Ontology:
    ont = Ontology()
    if pack is not None:
        known = available_packs()
        if pack not in known:
            raise ValueError(f"unknown ontology pack {pack!r}; available packs: {', '.join(known)}")
        raw = resources.files("glossary_miner").joinpath(f"data/{pack}{_PACK_SUFFIX}").read_text()
        _merge_toml(ont, raw)
    if path is not None:
        _merge_toml(ont, Path(path).read_text())
    if pack is None and path is None:
        ont.causes = [Cause(label, re.compile(pat)) for label, pat in _UNIVERSAL_CAUSES]
    return ont
