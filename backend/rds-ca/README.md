# The certificate authorities of Amazon RDS in eu-north-1

`eu-north-1-bundle.pem` holds the public root certificates (RSA 2048, RSA 4096 and ECC 384) that sign the certificates of
RDS databases in this Region. The API's image has it as `/app/rds-ca.pem`; `DB_SSLROOTCERT` names it there.

- Source: <https://truststore.pki.rds.amazonaws.com/eu-north-1/eu-north-1-bundle.pem>, unchanged, fetched 2026-12-24
- SHA-256: `8d8dc42958c7b9351846609d552b4b38f3b19c92c9d4816b2f814fd148fe18be`
- The first of them ends on 2061-05-24. Another Region needs its own bundle.
