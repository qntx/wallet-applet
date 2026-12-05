# AGENTS.md

`spec/protocol.md` is the normative specification: code and spec change in the same pull request.

Gate before a pull request:

```bash
./gradlew spotlessApply build :tests:pitest && spec/vectors/gen/check.sh
```

Rules no check sees:

- Security-relevant flags use the coded constants of `Const`, never `boolean` or `0/1`.
- Every secret lives in transient memory and is wiped on all paths; comparisons of secrets are
  constant time; no allocation after install, no recursion.
- Tests come from the spec and independent oracles (official vectors, BouncyCastle, noble), never
  from the applet's own output.
- Hardening scope is `docs/threat-model.md` §9: the card keeps C1–C4 alone; a finding outside
  the fault model is residual risk for the laboratory, not a new check.
- The protocol is frozen after the external audit; later changes ship as a new protocol version
  with a new instance AID.
