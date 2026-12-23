# Job queue

A queue at a fixed rate through this client, to compare with other durable
queues that do the same work.

- 17,500 jobs. Job n is due at start + n × 2 ms, 500 a second. One producer
  commits each job on its own. The first 2,500 are the warm-up and give no wait.
- The payload is the SHA-256 of the job's number in hex, four times over (256
  bytes). The result is the SHA-256 of the payload in hex (64 bytes).
- 8 workers with one TLS connection each over loopback, on one queue (`shared`)
  or on 8 queues with a worker each (`split`, queue n % 8). An idle worker asks
  again after 1 ms.
- A claim is one transaction and takes a 1,000 ms lease and a higher fence.
  Nothing is open during the work. Completing the job and storing its result is
  one transaction.
- Every 4th job renews its lease once, before the work.
- Every 20th job is abandoned by its first worker. After another claim that
  worker tries to complete it with the old fence and must be refused.
- Every commit waits for the disk: `prepare` refuses a server without `fsync`,
  `synchronous_commit` and `full_page_writes`.

A wait runs from the time a job was due to the commit of its first claim, so a
late producer counts as wait. If the last first claim commits more than a second
after the last job was due, the row is overloaded and gives no waits.

`kill` runs the same schedule with 8 processes on one queue and no abandoned
jobs. Each job is held for 5 ms. Every 500 ms a worker that holds a lease gets
SIGKILL, 60 in all, and a new one starts at once.

An expiry to the next claim is the server's interval plus the claim's whole
round trip, so it is never too short.

```sh
hirsel build tests/queue --release -o queue --grant Exec=host
./queue prepare && ./queue run shared
# Stop the server without a clean shutdown, start it again, and then:
./queue check
```

It needs PostgreSQL 18 for the bytes written, on the address and with the
certificate of the [live laws](../live/laws.hirsel).

## Results

PostgreSQL 18.7, `fsync`, `synchronous_commit` and `full_page_writes` on,
`wal_sync_method` `fdatasync`, on 24 threads and a Samsung PM9A3 that many other
jobs were using. One run of each row. After an immediate stop and a restart, every
job was done once with the right result.

| Row | Jobs/s | Wait p50 | p95 | p99 | Max | Commits per job | WAL bytes per job | Bytes written per job |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `shared` | 500 | 0.9 ms | 15.8 ms | 214 ms | 348 ms | 3.30 | 1,442 | 32,198 |
| `split` | 499 | 1.4 ms | 39.1 ms | 452 ms | 740 ms | 3.30 | 1,436 | 28,549 |

The waits past the median come from the shared machine. The producer itself was
up to 341 ms and 704 ms late, and on a second machine the medians were 25 ms and
7.9 ms. They don't rank the two rows. Bytes written include the final checkpoint.

| Row | Leases that ended | Expiry to next claim, median | Max |
|---|---:|---:|---:|
| `shared` | 875 abandoned | 0.8 ms | 336 ms |
| `split` | 875 abandoned | 1.3 ms | 185 ms |
| `kill` | 53 of 60 kills | 1.3 ms | 19 ms |

`kill` ran on a third machine. Two of its 53 intervals were lost with a worker
that was killed in turn.
