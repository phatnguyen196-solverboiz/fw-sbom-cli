# Bundled reference fingerprints

Each entry in `builtin.json` contains normalized SHA-256 hashes of two implementation files from an upstream release. Reference entries were generated from snapshots resolved to these immutable Git commits. The catalog distributes hashes and metadata.

| Component | Release | Immutable commit | Implementation files |
| --- | --- | --- | --- |
| [FreeRTOS Kernel](https://github.com/FreeRTOS/FreeRTOS-Kernel/tree/dbf70559b27d39c1fdb68dfb9a32140b6a6777a0) | V11.1.0 | `dbf70559b27d39c1fdb68dfb9a32140b6a6777a0` | `tasks.c`, `queue.c` |
| [lwIP](https://github.com/lwip-tcpip/lwip/tree/77dcd25a72509eb83f72b033d219b1d40cd8eb95) | STABLE-2_2_1_RELEASE | `77dcd25a72509eb83f72b033d219b1d40cd8eb95` | `src/core/tcp.c`, `src/core/tcp_in.c` |
| [Mbed TLS](https://github.com/Mbed-TLS/mbedtls/tree/c765c831e5c2a0971410692f92f7a81d6ec65ec2) | mbedtls-3.6.4 | `c765c831e5c2a0971410692f92f7a81d6ec65ec2` | `library/ssl_tls.c`, `library/x509_crt.c` |

Use a clean upstream source snapshot and independently verify the Git tag and commit before extending the reference set. Matching anchor hashes identify provenance for those files. Files outside the anchor set and local compile options can still affect product behavior.
