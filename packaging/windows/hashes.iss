; Third-party files in the installer. The build stops if a file differs.
; Update version and hash together, after checking the signatures:
;   signtool verify /pa /v FILE   (or "osslsigncode verify" on Linux)
; Expected signers: OpenVPN Inc. and WireGuard LLC.
#define OpenVpnVersion "2.6.19"
#define OpenVpnSha256 "fe9bde20bb03ec5b6e150c89dcd90e2d484cd5bb00266ffeaf47e2d3131473b2"
; bin/amd64/wireguard.dll from the zip file below.
#define WireGuardVersion "1.1"
#define WireGuardSha256 "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3"
