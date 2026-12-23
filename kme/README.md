# qkd-kme

A key delivery server in the style of ETSI GS QKD 014: other programs ask it
for keys over HTTPS. **Not reviewed. Do not use it to protect real data.**

Each side of a link runs one server. Both hold the same file of secret bytes,
made by QKD sessions. The first application asks its server for a new key and
gets the key and its ID. It sends only the ID to the second application, which
asks its own server for the key with that ID.

## Try it

```sh
# 1. A simulated session writes demo.a and demo.b (same key).
cargo run --release -p qkd-cli -- run --pulses 1000000 --key-out demo

# 2. Test certificates: one authority, a server, and two applications.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=test-ca -keyout ca.key -out ca.pem
for name in server alice bob; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj /CN=$name -keyout $name.key -out $name.csr
  printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n' > ext
  openssl x509 -req -in $name.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 1 -extfile ext -out $name.pem
done

# 3. The two servers (two terminals).
cargo run --release -p qkd-kme -- --keys demo.a --side a --listen 127.0.0.1:8443 \
  --cert server.pem --key server.key --client-ca ca.pem \
  --sae-cert alice.pem --sae alice --peer-sae bob
cargo run --release -p qkd-kme -- --keys demo.b --side b --listen 127.0.0.1:8444 \
  --cert server.pem --key server.key --client-ca ca.pem \
  --sae-cert bob.pem --sae bob --peer-sae alice

# 4. Alice gets a key, Bob fetches it by its ID.
curl --cacert ca.pem --cert alice.pem --key alice.key \
  https://localhost:8443/api/v1/keys/bob/enc_keys
curl --cacert ca.pem --cert bob.pem --key bob.key \
  "https://localhost:8444/api/v1/keys/alice/dec_keys?key_ID=PASTE_THE_ID"
```

## Limits

- One application on each side, and one server per key file. Two servers on one
  file would hand out the same key twice.
- The two servers do not talk. A key that is never fetched stays in the second
  file. The second side cannot tell whether the first really issued an ID; it
  only checks that the ID matches its own file.
- The server does not add new keys while it runs. Stop it, append the same bytes
  to both files, and start it again. Append only when both files have the same
  length, or the halves will not match.
- Appending moves the middle of the file, where side `b` starts. Fetch all
  outstanding keys first.
- It is meant for a private network. It has no protection against floods.
- It follows the three calls and their field names, but has not been tested
  against other ETSI 014 software.
