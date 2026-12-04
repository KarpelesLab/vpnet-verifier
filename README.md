# vpnet-verifier

Checks that every vp.net WireGuard server runs a reproducible build of
[vpnetd-sgx](https://github.com/vpdotnet/vpnetd-sgx) inside an Intel SGX
enclave, and fetches each server's WireGuard public key from that enclave.

The server list (`https://serverlist.vp.net/vpninfo/servers/v6`) and the
enclave list carry a detached RSA signature after the JSON. Both are checked
against vp.net's list signing key, embedded from
[`keys/serverlist.pem`](keys/serverlist.pem) (the key the vp.net desktop
client uses); an unsigned or tampered list is rejected.

Then, for every server in the list:

1. Open TLS to `ip:443` with SNI `WG`. The server presents a self-signed
   RA-TLS certificate carrying an SGX DCAP quote. The TLS handshake signature
   is checked against that certificate's key.
2. Verify the quote offline with [echeck](https://crates.io/crates/echeck):
   report data bound to the certificate key, quote signature, PCK chain up to
   Intel's SGX root CA, no debug enclave. Nothing is sent to Intel, so your IP
   is not disclosed.
3. Check the MRENCLAVE:
   - it is marked `valid` in `https://serverlist.vp.net/vpninfo/enclaves/v1`;
   - `https://vp.net/_rest/VPNET/Enclave/<mrenclave>` names its source commit;
   - a release of vpdotnet/vpnetd-sgx built from that commit publishes the
     same MRENCLAVE (`mrenclave.txt`, built by GitHub Actions).
4. `GET /pubkey` over the same attested TLS session returns the WireGuard key.

Only enclaves that servers actually run are checked; other entries of the
acceptable-enclave list are ignored.

## Usage

```sh
cargo run --release
cargo run --release -- --filter paris          # some regions only
cargo run --release -- --json                  # one JSON object per server
cargo run --release -- --mrenclave <hex>       # pin your own build instead
```

Exit status: 0 if every server passed, 1 if any failed, 2 if a list could not
be loaded.

## Reproducing the enclave yourself

The release MRENCLAVE is computed by GitHub Actions. To check it on your own
machine (needs docker):

```sh
./reproduce.sh v0.1.0      # or any commit
```

It prints the MRENCLAVE of a build from source. Compare it with the release,
or pass it to `--mrenclave`. The script pins two build inputs that the
upstream instructions leave open (both change MRENCLAVE):

- the `ca-certificates` version in the build image, whose bundle is embedded
  in the enclave: the newest one Ubuntu had published at the commit date;
- the Go module cache path: the image's `ubuntu` user (uid 1000) is removed so
  modules land in `/go` as on GitHub's runners, not in `/home/ubuntu/go`.

## Not checked

- TCB status / revocation of the platform (would need Intel PCS collateral).
