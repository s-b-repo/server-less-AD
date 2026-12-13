#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo 'Usage: sh build.sh X64_MINGW_CXX OPENSSL_UCRT_SDK OUTPUT_DLL' >&2
    exit 2
fi

# CDPATH=; keeps an inherited CDPATH from making `cd` print the resolved path.
source_dir=$(CDPATH=; cd -- "$(dirname -- "$0")" && pwd)
compiler=$1
openssl_sdk=$2
output=$3

# MSYS2's static UCRT OpenSSL exposes the unprefixed MinGW stat alias.
"$compiler" -std=c++20 -Os -s -static -shared -I"$openssl_sdk/include" \
    "$source_dir/CredentialProvider.cpp" "$openssl_sdk/lib/libssl.a" "$openssl_sdk/lib/libcrypto.a" \
    -Wl,--defsym,stat64i32=_stat64i32 -lucrt -lbcrypt -lws2_32 -liphlpapi -lsecur32 \
    -ladvapi32 -lcrypt32 -lole32 -luuid -luser32 -lgdi32 -o "$output"
