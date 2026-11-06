"""Solidity compiler version awareness for analyzers.

The compiler version is stored on ContractFact but never read. That is the
defect this module fixes. A finding against 0.6.12 is judged by different rules
than one against 0.8.36, and analyzers that ignore the version produce findings
that are wrong for the actual compiler.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SolidityVersion:
    """A compiler version with the security-relevant features derived."""

    raw: str
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, raw: str) -> SolidityVersion:
        digits = "".join(c if c.isdigit() or c == "." else " " for c in raw).split()
        parts = (digits[0] if digits else "0.8.0").split(".")
        while len(parts) < 3:
            parts.append("0")
        return cls(raw=raw, major=int(parts[0]), minor=int(parts[1]), patch=int(parts[2]))

    def at_least(self, major: int, minor: int, patch: int = 0) -> bool:
        return (self.major, self.minor, self.patch) >= (major, minor, patch)

    # ---- security-relevant features, derived once from the version ----
    def overflow_reverts(self) -> bool:
        return self.at_least(0, 8, 0)

    def has_unchecked_keyword(self) -> bool:
        return self.at_least(0, 8, 0)

    def has_custom_errors(self) -> bool:
        return self.at_least(0, 8, 4)

    def has_user_defined_value_types(self) -> bool:
        return self.at_least(0, 8, 8)

    def transient_storage(self) -> bool:
        return self.at_least(0, 8, 24)

    def eof_format(self) -> bool:
        return self.at_least(0, 8, 27)


def version_flags(compiler_version: str) -> SolidityVersion:
    return SolidityVersion.parse(compiler_version)
