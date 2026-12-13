# NXP SE050 attestation CA certificates (ECC)

Public certificates, downloaded 2026-12-13 over HTTPS from the links in NXP AN12436 Rev. 2.4
(section 3.11.3 "Attestation ECC"). Used by `gnoverify -attest -ca host/nxp-ca`.

| File | Subject | Issuer | Valid | SHA-256 fingerprint |
|---|---|---|---|---|
| 63709315050002.pem | NXP RootCAvE506 | itself | 2019-04-25 .. 2037-04-25 | 04:81:19:15:CE:7D:A2:DA:2E:D1:8B:F2:13:56:22:AE:49:A4:A8:1B:2F:69:F8:D4:33:A7:3E:3F:24:EC:1B:0B |
| 63709315060003.pem | NXP Intermediate-AttestationCAvE206 | NXP RootCAvE506 | 2019-04-25 .. 2034-04-25 | F3:57:96:D8:A7:94:CE:AE:69:DD:EC:23:16:A5:40:A0:D0:A5:4B:3C:E8:B1:6D:E0:0B:20:5F:0D:65:AA:40:E7 |

Source: `https://www.gp-ca.nxp.com/CA/getCA?caid=<id>` (DER; converted to PEM).
The RSA chain (RootCAvR406, caid 63709315050003; Intermediate-AttestationCAvR206, caid
63709315060004) is not needed: EgeKey uses the ECC attestation key 0xF0000012.
