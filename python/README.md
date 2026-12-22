# qkd-rust for Python

Python bindings for [qkd-rust](https://github.com/albertnieto/qkd-rust).

**Not reviewed by anyone outside the project. Do not use it to protect real
data.** The quantum channel here is a simulation.

```sh
pip install maturin
maturin develop --release   # inside this folder, in a virtual environment
```

```python
import qkd_rust

result = qkd_rust.simulate("decoy", distance_km=10)
print(result["secret_bits"], result["qber"], result["key"].hex())
```

To run the two sides yourself, on two computers or with your own data:

```python
qkd_rust.create_pool("alice.psk", 1024)   # copy the file to Bob safely

alice = qkd_rust.Alice("bb84", "alice.psk", bits, bases)
bob = qkd_rust.Bob("bb84", "bob.psk", detected, bases, bits)

for frame in alice.start():
    for reply in bob.handle(frame):
        ...  # give it to alice.handle, and so on until there are no frames
print(alice.outcome()["key"])
```

A session that cannot make a key raises `qkd_rust.QkdError`.
