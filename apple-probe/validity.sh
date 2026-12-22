#!/bin/sh
set -eu
out=$1
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

day=86400
hour=3600

epoch() {
    date -u -d "$1" +%s
}

stamp() {
    date -u -d "@$1" +%Y%m%d%H%M%SZ
}

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$out/key.pem"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/ca.key" -out "$out/ca.pem" \
    -subj "/CN=Validity Probe CA" -not_before "$(stamp "$(epoch 2018-01-01T00:00:00Z)")" -not_after "$(stamp "$(epoch 2118-01-01T00:00:00Z)")" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/intermediate.key" -subj "/CN=Validity Probe Intermediate" -out "$work/intermediate.csr"
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > "$work/intermediate.ext"
openssl x509 -req -in "$work/intermediate.csr" -CA "$out/ca.pem" -CAkey "$work/ca.key" -set_serial 1000 \
    -not_before "$(stamp "$(epoch 2026-01-01T00:00:00Z)")" -not_after "$(stamp $(( $(epoch 2026-01-01T00:00:00Z) + 3000 * day )))" \
    -extfile "$work/intermediate.ext" -out "$out/intermediate.pem"
openssl req -new -key "$out/key.pem" -subj "/CN=localhost" -out "$work/via-intermediate.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' > "$work/via-intermediate.ext"
openssl x509 -req -in "$work/via-intermediate.csr" -CA "$out/intermediate.pem" -CAkey "$work/intermediate.key" -set_serial 1001 \
    -not_before "$(stamp "$(epoch 2026-01-01T00:00:00Z)")" -not_after "$(stamp $(( $(epoch 2026-01-01T00:00:00Z) + 825 * day )))" \
    -extfile "$work/via-intermediate.ext" -out "$out/days825via3000dayintermediate.pem"

openssl req -new -key "$out/key.pem" -subj "/CN=localhost" -out "$work/client-usage.csr"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:localhost\n' > "$work/client-usage.ext"
openssl x509 -req -in "$work/client-usage.csr" -CA "$out/ca.pem" -CAkey "$work/ca.key" -set_serial 2000 \
    -not_before "$(stamp "$(epoch 2026-01-01T00:00:00Z)")" -not_after "$(stamp $(( $(epoch 2026-01-01T00:00:00Z) + 365 * day )))" \
    -extfile "$work/client-usage.ext" -out "$out/clientusage.pem"

serial=1
leaf() {
    openssl req -new -key "$out/key.pem" -subj "/CN=localhost" -out "$work/$1.csr"
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' > "$work/$1.ext"
    openssl x509 -req -in "$work/$1.csr" -CA "$out/ca.pem" -CAkey "$work/ca.key" -set_serial $serial \
        -not_before "$(stamp "$(epoch "$2")")" -not_after "$(stamp $(( $(epoch "$2") + $3 )))" -extfile "$work/$1.ext" -out "$out/$1.pem"
    serial=$((serial + 1))
}

leaf days398 2026-01-01T00:00:00Z $((398 * day))
leaf days399 2026-01-01T00:00:00Z $((399 * day))
leaf days825 2026-01-01T00:00:00Z $((825 * day))
leaf days825plus1s 2026-01-01T00:00:00Z $((825 * day + 1))
leaf days825plus1h 2026-01-01T00:00:00Z $((825 * day + 1 * hour))
leaf days825plus2h 2026-01-01T00:00:00Z $((825 * day + 2 * hour))
leaf days825plus3h 2026-01-01T00:00:00Z $((825 * day + 3 * hour))
leaf days825plus4h 2026-01-01T00:00:00Z $((825 * day + 4 * hour))
leaf days825plus6h 2026-01-01T00:00:00Z $((825 * day + 6 * hour))
leaf days825plus8h 2026-01-01T00:00:00Z $((825 * day + 8 * hour))
leaf days825plus10h 2026-01-01T00:00:00Z $((825 * day + 10 * hour))
leaf days825plus3601s 2026-01-01T00:00:00Z $((825 * day + 3601))
leaf days825plus11h 2026-01-01T00:00:00Z $((825 * day + 11 * hour))
leaf days825plus43199s 2026-01-01T00:00:00Z $((825 * day + 43199))
leaf days825plus12h 2026-01-01T00:00:00Z $((825 * day + 12 * hour))
leaf days825plus86399s 2026-01-01T00:00:00Z $((825 * day + 86399))
leaf days826 2026-01-01T00:00:00Z $((826 * day))
leaf days826plus1s 2026-01-01T00:00:00Z $((826 * day + 1))
leaf days3000 2026-01-01T00:00:00Z $((3000 * day))
leaf days826issued20190630 2019-06-30T00:00:00Z $((826 * day))
leaf days826issued20190630T000001 2019-06-30T00:00:01Z $((826 * day))
leaf days826issued20190630T120000 2019-06-30T12:00:00Z $((826 * day))
leaf days826issued20190630T225959 2019-06-30T22:59:59Z $((826 * day))
leaf days826issued20190630T230000 2019-06-30T23:00:00Z $((826 * day))
leaf days826issued20190630T230001 2019-06-30T23:00:01Z $((826 * day))
leaf days826issued20190630T235959 2019-06-30T23:59:59Z $((826 * day))
leaf days826issued20190701 2019-07-01T00:00:00Z $((826 * day))
