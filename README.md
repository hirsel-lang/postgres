# PostgreSQL for Hirsel

`hirsel.ai/postgres` is a PostgreSQL client for Hirsel. It supports TLS, SCRAM
authentication, parameterized queries, streaming rows and cancellation.

```sh
hirsel add github:hirsel-lang/postgres
```

[example.hirsel](example.hirsel) reads a typed column and drains the cursor.
The [package laws](sim_tests.hirsel) exercise the protocol with a simulated
peer. The [scripted TLS peer](tests/scripted_peer.py) checks the wire messages
and connection behavior of a native client. Its certificate and password
are test fixtures.

```sh
hirsel test . --locked --backend cranelift -j 2
hirsel test . --locked --backend llvm -j 2
python3 tests/scripted_peer.py
```
