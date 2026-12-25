# TODO

Ideas, without dates or promises.

- **Device linking**: a signed-in device hands a new one its secret key and what it trusts by QR
  code, and the two notice when the server shows them different histories.
- **Verified state for new devices**: the user's new device starts from an encrypted snapshot
  another one checked, instead of reading a long vault log again.
- **Encrypted export**: users keep a copy of their data that the server cannot take away.
- **Kotlin Multiplatform client** for Android, iOS and the JVM, checked against the same test
  vectors.
- **Ktor plugin** that serves the API like the Spring Boot starter.
