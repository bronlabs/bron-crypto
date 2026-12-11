# p521

This package implements the NIST P-521 curve (secp521r1), field, scalar, and point types.

## Encodings

Field elements and scalars are fixed-width 66-byte big-endian integers
(SEC 1 v2, Sections 2.3.5 and 2.3.7). Points use the SEC 1 v2 Section 2.3.3
octet strings: `0x02`/`0x03 ‖ x` compressed and `0x04 ‖ x ‖ y` uncompressed. The
point at infinity is the `0x00` tag padded with zeros to the width of the form
(67 or 133 bytes) rather than the single SEC 1 octet, so every encoding has one
length. The hybrid forms `0x06`/`0x07` are rejected.

Hash-to-curve is the `P521_XMD:SHA-512_SSWU_RO_` suite of RFC 9380, Section 8.3.
