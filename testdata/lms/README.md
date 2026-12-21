# LMS/HSS corpora

## NIST ACVP LMS snapshot

Source: `usnistgov/ACVP-Server`, commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01,
`RELEASE/v1.1.0.44`), `gen-val/json-files/LMS-*`. The directory contents are
copied verbatim under `acvp/`; hashes are listed below and match the planning
document `docs/planning/LMS_XMSS.md` Section 10.

This is an ACVP-style prompt/expected-results pair, not a NIST ACVP session
transcript, and it is not validation evidence. `LMS-sigGen-1.0` and
`LMS-sigGen-SP800-208` are marked `isSample: true` by NIST. The sigGen prompt
does not contain the private key, so the test verifies each expected signature
against the expected public key and message (and checks that the signature
indices increase); it cannot reproduce the signature.

Every group in this snapshot uses `n = 24` (SHA-256/192) sets. The SHA-256/256,
SHAKE256/256, and SHAKE256/192 sets are covered by the RFC extras and the
round-trip tests.

Case counts: keyGen 9, sigGen 20, sigGen-SP800-208 42, sigVer 8,
sigVer-SP800-208 8; total 87.

```text
fda6cbdc498bda9af70b73ab27be42136b9ddbfcbc76e9792576df78b88cfb7e  LMS-keyGen-1.0/expectedResults.json
41dd7cbb0d300282b57cfc3f3eeb9a4709feb6a17fa60f21713d5609531aefeb  LMS-keyGen-1.0/internalProjection.json
0573a969d942cbe229731cee4904dacffa27314632f87ed04afd35f10ae042ce  LMS-keyGen-1.0/prompt.json
1eadb0dc60ae437ed9e80deb044a790df84e55bc89fbb05f34b724c8d480eca2  LMS-keyGen-1.0/registration.json
f23c30b5f82f4123e2a09d8d3ec317b2e84262dc0e95565765d1812931279f40  LMS-keyGen-1.0/validation.json
2c537ffb54a2d510a7903bbf00816fbfccc3ae149466eee4005a4e0b7009d586  LMS-sigGen-1.0/expectedResults.json
32c6d19ce7af41eac61f2cb005c63a2eaaf5bbed2d6942954e23cece4bc2cbdc  LMS-sigGen-1.0/internalProjection.json
cabf6f7bdee3b4dfd320d671038f3c7668ee4121ca89a91b2707fb21d829caeb  LMS-sigGen-1.0/prompt.json
4f625cdedae1318f28f83623d3b38651968612697206b0950383c0f94e09563e  LMS-sigGen-1.0/registration.json
299b62799697468a75d3736bd699895c17479dac6dc74bb2763a191ae0eb4113  LMS-sigGen-1.0/validation.json
8b846bfaf99a7e663a466696aae670394041b2c6b5b4a7e4bfe288e3b28866fc  LMS-sigGen-SP800-208/expectedResults.json
10c3cd4be12a8cf58bf4c3e2cf63b61b88688e7e7a9892eda01373538227968e  LMS-sigGen-SP800-208/internalProjection.json
531b0edaa5eb06454f56530e279da03cac076ef6806c27b908ff8788daab5f2b  LMS-sigGen-SP800-208/prompt.json
7ffecca66ee1b575b2b2545c97337d93958d4dd7abc520aef59aeb5f9d591571  LMS-sigGen-SP800-208/registration.json
893f552563fb9f12dbbba882d5f5e2dd12266a72ba00249728777ed10eb61288  LMS-sigGen-SP800-208/validation.json
de2887c62dfa4bb9c4d706306e72dbf4794a5dd14e3388f32605f5f1c6cd4df1  LMS-sigVer-1.0/expectedResults.json
298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd  LMS-sigVer-1.0/internalProjection.json
5a99355c7524c08a6116be6583eb00e2cc12f903d1a810613c736900a56eb43d  LMS-sigVer-1.0/prompt.json
b0b5a1a0ad3fdd2ed0c8da7fb326e2ddda3651dbcc52f43b7082aa29035bf162  LMS-sigVer-1.0/registration.json
4731a08869e14723cdffd35545789132e5018e9261c57416bad753d92cd22f8e  LMS-sigVer-1.0/validation.json
3bff3e961e8e9bbdeca8d4e2428ac2fd162f95d3b5f76837a761b7b4424bbb7a  LMS-sigVer-SP800-208/expectedResults.json
015bb30cb60d4fb24bc69d0cb074965c5fd10d1c70b01d09a5914d4947e2dedf  LMS-sigVer-SP800-208/internalProjection.json
eaa38d203490458871dac8dfc31cf9f2b8938a22654681261ea6783abc9704ff  LMS-sigVer-SP800-208/prompt.json
461ad5aaf79639f723e658f516a12efca2fb705b5e048a949c543db7729477fa  LMS-sigVer-SP800-208/registration.json
4731a08869e14723cdffd35545789132e5018e9261c57416bad753d92cd22f8e  LMS-sigVer-SP800-208/validation.json
```

## RFC vectors

`rfc8554_appendix_f.txt` and `rfc9858_appendix_a.txt` are extracted from the
pinned RFC texts (RFC 8554 SHA-256
`d5bfdbd457dfe7bc5f67cc1f62482999c2f55bf8033f2af56da323f2ffc2c055`;
RFC 9858 SHA-256
`87562eee1657467b218c448c608e4605aa1149583e4f2fbf6f3fedfbd000360d`)
by `extract_rfc.py`. Each record carries the public key, message, signature,
and, when the RFC publishes it, the private-key `SEED` and `I` so the public
key and signature can also be regenerated.
