# Verifier builds

The verifier programs that Vector's tests and its local validator run. Each is
`target/deploy/vector_<name>.so` of its repository, copied here as `<name>.so`:

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
```

| File | Repository |
|------|------------|
| `ed25519.so` | [vector-ed25519](https://github.com/blueshift-gg/vector-ed25519) |
| `mldsa44.so` | [vector-mldsa44](https://github.com/blueshift-gg/vector-mldsa44) |
| `falcon512.so` | [vector-falcon512](https://github.com/blueshift-gg/vector-falcon512) |
| `secp256k1.so` | [vector-secp256k1](https://github.com/blueshift-gg/vector-secp256k1) |
| `eip191.so` | [vector-eip191](https://github.com/blueshift-gg/vector-eip191) |
| `winternitz.so` | [vector-winternitz](https://github.com/blueshift-gg/vector-winternitz) |
| `xmss.so` | [vector-xmss](https://github.com/blueshift-gg/vector-xmss) |
