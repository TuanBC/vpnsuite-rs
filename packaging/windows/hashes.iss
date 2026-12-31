; Third-party files in the installer. The build stops if a file differs.
; Update version and hash together, after checking the signature:
;   signtool verify /pa /v FILE   (or "osslsigncode verify" on Linux)
; Expected signer of both: WireGuard LLC. These are the files for amd64.
#define WintunVersion "0.14.1"
#define WintunSha256 "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
#define WireGuardVersion "1.1"
#define WireGuardSha256 "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3"
