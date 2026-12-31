# Everything goes into the one program, so that no other library can be put in its place.
set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE static)
# Read no configuration file that an ordinary user could create.
set(OPENSSL_NO_AUTOLOAD_CONFIG ON)
