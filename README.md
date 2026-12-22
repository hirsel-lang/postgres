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

The [live laws](tests/live/laws.hirsel) run against a PostgreSQL 17.12 container.
The `setup` step in [laws.yml](.github/workflows/laws.yml) starts it.
[tests/select](tests/select/main.hirsel) is pgbench's select-only script through
this client. It checks every answer.

A connection keeps up to 64 statements prepared. The first use of a statement
takes two round trips and later uses take one. A statement with an
`UntypedText` parameter always takes two, because the server chooses the
parameter's type from the schema each time. If another connection changes the
result type of a kept statement, the client prepares it again. Inside a
transaction block PostgreSQL fails the transaction instead, with SQLSTATE
`0A000`. Run the transaction again.

If the connection ends after a statement was sent and before its result
arrived, the error is `OutcomeUnknown`. The server may have committed it.
PostgreSQL answers `COMMIT` in a failed transaction by rolling back. That is
the error `RolledBack`: nothing was saved, and the connection stays usable.

```sh
hirsel test . --all --frozen --grant Tasks --grant Env -j 2
python3 tests/scripted_peer.py
hirsel test tests/live --all --frozen --grant Net --grant Clock --grant Tasks
```
