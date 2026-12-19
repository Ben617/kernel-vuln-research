"""Statische Ziel-Analyse (Recon).

Leitet die Angriffsflaeche eines Treibers aus seinen Quellen ab (Saeule 1 in
``docs/stufe-b-plan.md``), statt sie von Hand in ``config.yaml`` einzutragen:
ioctl-Codes (``_IO*``-Makros), Deskriptor-Struct, Geraete-Knoten und Magic-
Werte -> Config-Fragment + Dictionary + optionales Mutator-Layout.

Reine Textanalyse: liest nur, fuehrt nichts aus (s. ``docs/static-analysis-plan.md``).
Das ``.ko``-/Binary-Backend und Bug-Heuristiken sind die dokumentierten
Folgephasen.
"""

from __future__ import annotations

from kvr.recon.binary import recon_binary
from kvr.recon.cstruct import CField, descriptor_struct, parse_struct, to_field_specs
from kvr.recon.heuristics import Finding, scan_heuristics
from kvr.recon.ioctl import (
    CtlCodeSpec,
    IoctlSpec,
    ctl_code,
    decode_ctl_code,
    decode_ioctl_code,
    looks_like_ioctl_code,
    parse_ctl_code_macros,
    parse_ioctl_macros,
)
from kvr.recon.source import ReconResult, recon_sources, recon_text

__all__ = [
    "CField",
    "CtlCodeSpec",
    "Finding",
    "IoctlSpec",
    "ReconResult",
    "ctl_code",
    "decode_ctl_code",
    "decode_ioctl_code",
    "descriptor_struct",
    "looks_like_ioctl_code",
    "parse_ctl_code_macros",
    "parse_ioctl_macros",
    "parse_struct",
    "recon_binary",
    "recon_sources",
    "recon_text",
    "scan_heuristics",
    "to_field_specs",
]
