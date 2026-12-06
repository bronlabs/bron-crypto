#!/usr/bin/env sage

if len(sys.argv) != 2:
    print(sys.argv)
    sys.exit("Usage: root-of-unity.sage <modulus>")

p = eval(preparse(sys.argv[1]))
fp = GF(p)
e = (p-1).trailing_zero_bits()
if e == 1:
    # p = 3 (mod 4): the only primitive square root of unity is -1. Skip
    # primitive_element(), which needs p - 1 factored and may never finish
    # (e.g. the P-384 group order).
    z = fp(-1)
else:
    d = fp.primitive_element()
    z = d**(p >> e)

print(hex(z), hex(p))
