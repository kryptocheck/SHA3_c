# SHA3 - My C implementation

My implementation of SHA-3 algorithm family based on Keccak algorithm as described in https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.202.pdf.

**FOR EDUCATIONAL PURPOSES ONLY**, not intended to be used in production.

## Basic usage
Call compiled file with following parameters (in this exact order):
*	Required algorithm (one of: SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE_128, SHAKE_256)
*	String that is supposed to be hashed
*	(For SHAKE algorithms only) requested output length in bytes 


Example SHA3_224 call:

```cmd
./SHA3 SHA3_224 text_to_hash
```

Example SHAKE_128 call:

```cmd
./SHA3 SHAKE_128 text_to_hash 2000
```
