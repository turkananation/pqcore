# Wycheproof corpus

Copied without modification from the C2SP Wycheproof repository
(`testvectors_v1/`), commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d` (2026-12-14). Wycheproof is
Apache License 2.0, copyright its contributors.

These are the post-quantum vector families that the PQCore public API can
execute. Expanded/semi-expanded ML-KEM decapsulation vectors are not imported
because the module exposes only the standard decapsulation-key interface.

| File | SHA-256 |
| --- | --- |
| `mldsa/mldsa_44_sign_noseed_test.json` | `82191a3caf22c00a2c0686ca7e29dbf45b91b6d1c361bdd5687fb228d423d442` |
| `mldsa/mldsa_44_sign_seed_test.json` | `cc12df1c6c7dd5591195151ed2ae98708bf5de2df24bb06dc00b031f7c60b8cd` |
| `mldsa/mldsa_44_verify_test.json` | `f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e` |
| `mldsa/mldsa_65_sign_noseed_test.json` | `a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223` |
| `mldsa/mldsa_65_sign_seed_test.json` | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| `mldsa/mldsa_65_verify_test.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |
| `mldsa/mldsa_87_sign_noseed_test.json` | `911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad` |
| `mldsa/mldsa_87_sign_seed_test.json` | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` |
| `mldsa/mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
| `mlkem/mlkem_512_test.json` | `18bc5455d5bf8226b3ab1d1deb51f3ed7c44b3d90039eb25416d40fa77e76f20` |
| `mlkem/mlkem_512_encaps_test.json` | `85a69664f2e8243f5085f01fb22f9635b100b16a8935cf2b2ac94c127511a20c` |
| `mlkem/mlkem_512_keygen_seed_test.json` | `877ae6f5550d0e802086e5812bdbd23c16afa31cd3bff9669cd9661d3fbf2d85` |
| `mlkem/mlkem_768_test.json` | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `mlkem/mlkem_768_encaps_test.json` | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem/mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem/mlkem_1024_test.json` | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` |
| `mlkem/mlkem_1024_encaps_test.json` | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` |
| `mlkem/mlkem_1024_keygen_seed_test.json` | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` |

The host-only runners in `pqcore-vectors` execute valid, invalid, and
acceptable cases and treat a malformed encoding as an expected rejection where
Wycheproof marks the case invalid.
