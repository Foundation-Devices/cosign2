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
  dump        Dump the header contents to stdout
  lms-keygen  Generate an LMS key for extended signatures and print its public key in hex
  sign        Sign a binary file
  help        Print this message or the help of the given subcommand(s)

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
  lms   Also sign with an LMS key
  help  Print this message or the help of the given subcommand(s)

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

## LMS Signatures

With the `lms` subcommand, each signer also signs the header digest with an LMS key
(RFC 8554, `LMS_SHA256_M32_H15` with `LMOTS_SHA256_N32_W4`), into `<output>.sig` next to the
signed file. That file has the same two slots and rules as the header, and `dump` verifies it
when it is present.

```
Usage: cosign2 sign --input <INPUT> lms [OPTIONS]

Options:
      --pubkey <PUBKEY>              The LMS public key in hex, verified against the LMS secret key to avoid accidental signing
      --secret <SECRET>              Path to the LMS secret key from `lms-keygen`
      --known-pubkey <KNOWN_PUBKEY>  Known LMS public keys to accept signatures from, separated by commas
  -h, --help                         Print help
```

`cosign2 lms-keygen --secret <path>` writes a new key and prints its public key. An LMS key
signs 32768 times, each with a one-time key that must never be used twice: signing advances
the key file in place, under a lock. Never copy the key file, nor restore it from a backup.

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

# Used only when the `lms` subcommand asks for an LMS signature.
[lms]
pubkey = "00000007000000033d8b2035a0be68723ae82c31f9586af9b6e3aebe77847c5832eafbbd445ee66a28b4f7dcd3d693d98c415410074ca5f3"
secret = "/absolute/path/to/lms.key" # NOTE: the path must be absolute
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
- `lms`: enables the `lms` module, for LMS signature files.

The library does no cryptography itself: the caller implements the `Sha256`,
`Sha256Streaming`, `Secp256k1Sign` and `Secp256k1Verify` traits.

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
- `lms::SigFile::parse` verifies an LMS signature file over `Header::digest` against the known
  LMS signers, and reports its `Trust` the way `Header::parse` does.
- `lms::PrivateKey` is a whole LMS key, generated in one long call. A signer that can't block, or
  that doesn't store its seed, uses `lms::Tree` instead: `Tree::generate_node` computes one node
  per call, and `Tree::sign` takes the seed and the index of the one-time key to use. An index
  must never sign twice, and with `Tree` the caller is the one that ensures it.

## License

GPL-3.0-only, see [LICENSE](LICENSE).
