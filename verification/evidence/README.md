# Evidence

No ACVP, KAT, or certificate evidence is committed yet. That is why every
registry row is `draft`.

Expected layout when evidence exists:

```text
verification/evidence/
├── acvp/<algorithm>/<parameter-set>.json
├── kat/<algorithm>.json
└── certificates/<module>-<environment>.md
```

`cargo xtask registry-check` requires every path listed in a registry row's
`evidence` array to exist before `approval = "approved"` is accepted. A CAVP
certificate reference goes in the row's `cavp_cert` field; it is never invented.
