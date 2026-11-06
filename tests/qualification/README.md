# CodeGraph Security Qualification Corpus

This corpus is derived from the benchmark manifest in Audit Copilot. It is a
qualification source, not proof that CodeGraph currently detects every listed
hypothesis.

Each case records a detector, Forge bucket, control polarity, expected outcome,
and authoritative fixture path. Compiler context is resolved when the fixture
has build evidence; otherwise the qualification runner must report the context
as unknown rather than infer a modern Solidity version.

The source benchmark expectations are preserved. We do not weaken a negative
control because a detector fires, and we do not promote a detector because a
single positive control passes.
