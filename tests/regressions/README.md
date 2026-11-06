# Historical Regression Corpus

This directory records security-analysis failures that Forge has observed or
can reproduce. An unresolved case is deliberately not treated as proof of a
specific missed vulnerability.

The first case records the compiler-context failure mode reported from prior
bounty reviews. Its exact historical source and ground truth remain unresolved
until the original evidence can be reconstructed. The regression requirement is
already executable: unknown compiler context must become an explicit analysis
gap rather than a silent 0.8.x assumption.
