# `cosign2`

`cosign2` is a Rust library and CLI tool for signing firmware/application images.
The library part is `#[no_std]` and intended to be used in bootloaders.

## Installation

To install the CLI from source:

```bash
cargo install --locked --git https://github.com/Foundation-Devices/cosign2.git cosign2-bin
```

Add `--tag v3.1.0` to install a release.

Or with Nix:

```bash
nix run github:Foundation-Devices/cosign2 -- --help
nix profile install github:Foundation-Devices/cosign2
```

To build a static x86_64 Linux binary on macOS, for example for a Chromebook:

```bash
rustup target add x86_64-unknown-linux-musl
brew install filosottile/musl-cross/musl-cross
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-gcc \
    cargo install --locked --git https://github.com/Foundation-Devices/cosign2.git cosign2-bin \
    --target x86_64-unknown-linux-musl --root cosign2-linux
```

The binary is `cosign2-linux/bin/cosign2`.

`nix develop` opens a shell with the Rust toolchain to work on the repository.

## CLI Flags

The following commands are supported:

```
Usage: cosign2 <COMMAND>

Commands:
  dump          Dump the header contents to stdout
  sign          Sign a binary file
  mldsa-keygen  Generate an ML-DSA-87 key pair
  verify        Verify the ECDSA and ML-DSA-87 signatures of a file and its `.sig` file
  help          Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

The dump command prints header contents to stdout:

```
Dump the header contents to stdout

Usage: cosign2 dump [OPTIONS] --input <INPUT>

Options:
  -i, --input <INPUT>              The binary file
      --magic <MAGIC>              Header magic, as 4 ASCII characters or 8 hex digits [default: the first 4 bytes of the file]
      --header-size <HEADER_SIZE>  Size of the header in bytes [default: 2048]
  -h, --help                       Print help
```

The sign command is used to sign the binary:

```
Sign a binary file

Usage: cosign2 sign [OPTIONS] --input <INPUT> [COMMAND]

Commands:
  mldsa  Also sign with an ML-DSA-87 key, into `<file>.sig`
  help   Print this message or the help of the given subcommand(s)

Options:
      --pubkey <PUBKEY>
          The public key in hex, verified against the secret key to avoid accidental signing
      --secret <SECRET>
          Path to PEM-encoded secret key
      --secret-stdin
          Read the PEM-encoded secret key from stdin, so it never has to exist as a file
  -c, --config <CONFIG>
          Path to config file
  -i, --input <INPUT>
          The binary file
      --in-place
          Update the binary file in place
  -o, --output <OUTPUT>
          Path to write the signed binary file
      --binary-version <BINARY_VERSION>
          Version to write in the header
      --developer
          Developer mode, signs with a single key
      --magic <MAGIC>
          Header magic, as 4 ASCII characters or 8 hex digits
      --known-pubkey <KNOWN_PUBKEY>
          Known public keys to accept signatures from, separated by commas
      --header-size <HEADER_SIZE>
          Size of the header in bytes [default: 2048]
  -h, --help
          Print help
```

`sign mldsa` signs with an ML-DSA-87 key in the same run, see [ML-DSA-87](#ml-dsa-87):

```
Also sign with an ML-DSA-87 key, into `<file>.sig`

Usage: cosign2 sign --input <INPUT> mldsa [OPTIONS] --secret <SECRET>

Options:
      --secret <SECRET>              Path to the PEM-encoded ML-DSA-87 secret key
      --known-pubkey <KNOWN_PUBKEY>  Paths to the PEM-encoded ML-DSA-87 public keys of the known signers, in the order of their ECDSA keys, separated by commas. Required to add a second signature
  -h, --help                         Print help
```

The mldsa-keygen command generates an ML-DSA-87 key pair, into two files that must not exist yet:

```
Generate an ML-DSA-87 key pair

Usage: cosign2 mldsa-keygen --secret <SECRET> --pubkey <PUBKEY>

Options:
      --secret <SECRET>  Path to write the PEM-encoded secret key
      --pubkey <PUBKEY>  Path to write the PEM-encoded public key
  -h, --help             Print help
```

The verify command checks a file signed with both algorithms:

```
Verify the ECDSA and ML-DSA-87 signatures of a file and its `.sig` file

Usage: cosign2 verify [OPTIONS] --input <INPUT> --known-pubkey <KNOWN_PUBKEY> --known-mldsa-pubkey <KNOWN_MLDSA_PUBKEY>

Options:
  -i, --input <INPUT>
          The signed file. Its ML-DSA-87 signatures are read from `<INPUT>.sig`
      --known-pubkey <KNOWN_PUBKEY>
          Known ECDSA public keys in hex, separated by commas
      --known-mldsa-pubkey <KNOWN_MLDSA_PUBKEY>
          Paths to the PEM-encoded ML-DSA-87 public keys of the same signers, in the same order, separated by commas
      --signers <SIGNERS>
          The number of signers the file must have [default: 2]
      --developer
          The file must be signed by a single developer, whose keys are the known ones
      --magic <MAGIC>
          Header magic, as 4 ASCII characters or 8 hex digits [default: the first 4 bytes of the file]
      --header-size <HEADER_SIZE>
          Size of the header in bytes [default: 2048]
  -h, --help
          Print help
```

The magic is the 4 bytes a header starts with. It identifies the header, and usually the
device or image type the binary is for. `cosign2` gives it no meaning: pick one per image type
and give it as 4 ASCII characters (`ABC1`) or 8 hex digits (`41424331`).

Signing a binary without a header requires a magic and a binary version, from the CLI or the
config file. When the binary already has a header, its magic is used, and a different
`--magic` is an error.

`dump --magic` reports a file that doesn't start with that magic as having no header. Without
`--magic`, `dump` reads the first 4 bytes of the file as the magic, so a file with no header
gives an error.

The header size must be between 256 and 4096 bytes, and `dump` must be given the size the
binary was signed with.

## Trust Model

A header has two signature slots, and both signatures cover the same digest of the header
fields and the binary hash.

- A release header is signed twice, by two different keys from the known public keys, and
  verifies as fully trusted. Signing a binary that already carries one signature adds the
  second one.
- A developer header (`--developer`) is signed once, with a key that is not a known public key,
  and verifies as third party.

The known public keys are the verifier's list of release signers, given with `--known-pubkey`
or `known_pubkeys`.

## ML-DSA-87

`sign mldsa` adds a post-quantum signature to each ECDSA signature. Both sign the same digest. The
signed file is the same as without `mldsa`, and the ML-DSA-87 signatures go to a second file next
to it, `<file>.sig`. It is always 9,258 bytes:

| Field | Bytes |
| --- | --- |
| `ML87` | 4 |
| Signature of the signer in slot 1 of the header | 4,627 |
| Signature of the signer in slot 2 of the header | 4,627 |

A slot is zero when the same slot of the header is empty. The signatures are pure ML-DSA-87
(FIPS 204) with an empty context.

The `.sig` file holds no public keys. A verifier has two lists of known signers, one of ECDSA keys
and one of ML-DSA-87 keys, in the same order: the ECDSA key in the header gives the index of the
ML-DSA-87 key. That is why `verify`, and `sign mldsa` for a second signature, need both lists.
`dump` only shows which slots are filled.

Secret keys are PKCS #8 PEM files that hold only the seed, and public keys are SPKI PEM files
(RFC 9881). OpenSSL 3.5 and later reads both.

```bash
cosign2 mldsa-keygen --secret alice.pem --pubkey alice.pub

# First signer
cosign2 sign --secret alice-ec.pem -i unsigned.img -o one.img \
    --magic ABC1 --binary-version 0.0.121 \
    mldsa --secret alice.pem

# Second signer, from one.img and one.img.sig
cosign2 sign --secret bob-ec.pem -i one.img -o signed.img \
    --known-pubkey "$ALICE_EC,$BOB_EC" \
    mldsa --secret bob.pem --known-pubkey alice.pub,bob.pub

cosign2 verify -i signed.img \
    --known-pubkey "$ALICE_EC,$BOB_EC" --known-mldsa-pubkey alice.pub,bob.pub
```

`verify` requires two signers by default. `--signers 1` requires exactly one, and `--developer`
requires a developer signature made with the given pair of keys.

## Configuration File

To avoid repeating CLI flags whenever running the tool, the user can specify a config file.
The config file is in TOML and has the following format:

```toml
pubkey = "02118f59082b8e26753c1cab1bfead3259344c03312cbb4ff7bdecceb915e92c9b"
secret = "/absolute/path/to/private_key.pem" # NOTE: the path must be absolute
known_pubkeys = [
    "03bf014e1a37a113089bea7b50ee9bd7733189ecd6afb7e051a6e95f99b97da5e9",
    "03040e47c1cde8978085bdc8b44df85e7c0b2e1ea586697b5d385e523d3f908bc3",
    "038de8dd1cbad8bf1da7ff64b8a9b4a375f0205eff41f7f9dca8e91c4cf0951daa",
    "03cb8e4219d3c8f269ab2ed3acb71a4b1722c76a0c348ea11fa79b4639bef45094",
]
magic = "ABC1"
```

All the fields are optional, and an unknown field is an error. Specifying the same argument
in the CLI and in the config file results in an error, except `--secret-stdin`, which overrides
the config's `secret`.

To use the config file, pass it to the sign command:

```bash
cosign2 sign --config path/to/config.toml -i unsigned.img --binary-version 0.0.121 -o signed.img
```

## Generating keys

### Generate `secp256k1` private key

This command uses OpenSSL to generate the private key in PEM format.

```bash
openssl ecparam -noout -genkey -name secp256k1 > ~/cosign2-priv.pem
```

### Generate compressed public key

This command uses the private key generated earlier and generates a hex string of a compressed public key
to use with the `cosign2` tool.

```bash
cat ~/cosign2-priv.pem | openssl ec -pubout -conv_form compressed -outform DER | tail -c 33 | xxd -p -c 65
```

### Applying the generated keys to the configuration TOML file

Update the configuration toml file:

1. Set the `secret` field to the path of the private key file generated earlier.
2. Set the `pubkey` field to the public key string generated by the command above.
3. Remove `known_pubkeys` if present, or update it to only include the official release
   public keys. Your own `pubkey` is a developer key and must not be listed.

## Examples

### Sign a Binary File

```bash
cosign2 sign \
    --secret private-key.pem \
    -i unsigned.img \
    --magic ABC1 \
    --binary-version 0.0.121 \
    -o signed.img
```

### Dump the Header Contents

```bash
cosign2 dump -i signed.img
```

### Sign a Binary File with Config

```bash
cosign2 sign \
    -i unsigned.img \
    --binary-version 0.0.121 \
    --config my-config-file.toml \
    -o signed.img
```

## Library

The `cosign2` crate is not published on crates.io; depend on it by git revision:

```toml
cosign2 = { git = "https://github.com/Foundation-Devices/cosign2.git", rev = "<commit>" }
```

It has no default features:

- `std`: enables `Header::parse_streaming`, which verifies a binary read in chunks.
- `semver`: requires the header version to be a semantic version.
- `mldsa`: enables the `mldsa` module, for ML-DSA-87 signature files.

The library does no cryptography itself: the caller implements the `Sha256`,
`Sha256Streaming`, `Secp256k1Sign`, `Secp256k1Verify` and `mldsa::Mldsa87Verify` traits.

- `Magic` is the 4-byte value a header starts with. The caller chooses the magic a header is
  built with, and the parse functions take the magics they accept: data that starts with any
  other value has no header, so they return `None`. A verifier that passes only its own magic
  rejects images made for other devices.
- `Header::sign_new` builds and signs a header; `Header::parse` verifies one against the known
  signers and reports its `Trust`.
- For signers that never see the binary, `Header::new_unsigned` builds a header with both slots
  empty. A signer holding that header and the binary hash recomputes its digest with
  `Header::parse_unsigned` and signs `Header::digest`. `Header::insert_signature` adds each
  signature, and `Header::serialize` writes the signed header.
- `mldsa::SigFile::parse` checks the layout of a `.sig` file, and `SigFile::verify` verifies it
  against a header from `Header::parse`. The verifier is given the index of each signer, not a
  public key. The caller still has to require the number of signers it expects, from
  `Header::trust`.
- `mldsa::SigFile::insert_signature` puts a signature over `Header::digest` in the slot of the
  signer's ECDSA key.

## License

GPL-3.0-only, see [LICENSE](LICENSE).
