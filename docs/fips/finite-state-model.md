# Finite state model (draft)

Module lifecycle (`pqcore_module::lifecycle::LifecycleState`):

```text
                 +-------------------------+
                 |      Uninitialized      |
                 +------------+------------+
                              | integrity_check()
                              v
                 +-------------------------+
                 |       SelfTesting       |
                 +------------+------------+
                /              |            \
   run_self_tests()   instantiate_drbg()    failure
              /                |              \
             v                 v               v
     self-tests passed   DRBG seeded     +------------+
             \                 /          |   Error    |
              \               /           +------------+
               v             v
            +--------------------+
            |    Operational     |
            +----------+---------+
                       | zeroize()
                       v
             (DRBG zeroized, Operational retained;
              reseed() re-instantiates)
```

| Transition | Source | Target | Guard | On failure |
| --- | --- | --- | --- | --- |
| `integrity_check` | Uninitialized | SelfTesting | image streams and digest matches | Error |
| `run_self_tests` | SelfTesting | SelfTesting | every CAST passes | Error |
| `instantiate_drbg` | SelfTesting or Operational | same | entropy source fills 48 bytes | Error |
| `finalize` | SelfTesting | Operational | self-tests passed and DRBG seeded | no change |
| `operational` | Operational | typestate view | runtime state check | no change |
| `zeroize` | any | same | none | n/a |
| `reseed` (service) | Operational | Operational | entropy fills; reseeds or re-instantiates | no change |

The `Error` state is terminal; there is no reset service in ABI 1. A
maintenance reset would be a new reviewed state transition.

Service access is additionally enforced by the `Operational` typestate: hash
and DRBG services are methods on that view, not on `Module`.
