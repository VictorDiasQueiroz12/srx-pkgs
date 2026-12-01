#!/usr/bin/env bash
set -euo pipefail
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
script=.github/scripts/catalog-cache.sh
cache=$scratch/cache
mkdir -p "$cache"/{objects,results}/sha256 "$scratch/bin" "$scratch/remote"

openssl genpkey -algorithm Ed25519 -out "$scratch/test-key"
openssl pkey -in "$scratch/test-key" -pubout -outform DER -out "$scratch/public.der"
tail -c 32 "$scratch/public.der" > "$scratch/public.raw"
key_hex=$(od -An -v -tx1 "$scratch/public.raw" | tr -d '[:space:]')
printf '{"fixture": true}\n' > "$cache/artifacts.json"
if CATALOG_CACHE_SIGNING_KEY_PEM="$(cat "$scratch/test-key")" \
    CATALOG_CACHE_PUBLIC_KEY_HEX="$(printf '%064d' 0)" bash "$script" sign "$cache"; then
  echo 'an unexpected key must not sign the descriptor' >&2
  exit 1
fi
test ! -e "$cache/artifacts.sig"
CATALOG_CACHE_SIGNING_KEY_PEM="$(cat "$scratch/test-key")" \
  CATALOG_CACHE_PUBLIC_KEY_HEX="$key_hex" bash "$script" sign "$cache"
printf 'syrox-artifact-publisher-signature\n' > "$scratch/domain"
prefix=$(wc -c < "$scratch/domain")
{
  cat "$scratch/domain"
  openssl dgst -sha256 -binary "$scratch/public.raw"
} > "$scratch/expected-envelope"
head -c "$((prefix + 32))" "$cache/artifacts.sig" | cmp "$scratch/expected-envelope" -
test "$(wc -c < "$cache/artifacts.sig")" -eq "$((prefix + 32 + 64))"
{
  cat "$scratch/domain"
  openssl dgst -sha256 -binary "$cache/artifacts.json"
} > "$scratch/message"
tail -c 64 "$cache/artifacts.sig" > "$scratch/signature"
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$scratch/public.der" \
  -in "$scratch/message" -sigfile "$scratch/signature"

cat > "$scratch/bin/curl" <<'PY'
#!/usr/bin/env python3
import os
import pathlib
import sys

args = sys.argv[1:]
url = args[-1]
assert args[0] == "-q"
assert "--location" not in args and "-L" not in args
assert args[args.index("--proto") + 1] == "=https"
method = "PUT" if "--upload-file" in args else "GET"
origin = "https://write.test" if method == "PUT" else "https://read.test"
assert url.startswith(origin + "/")
key = url[len(origin) + 1:]
remote = pathlib.Path(os.environ["CACHE_MOCK_REMOTE"])
with (remote / "requests").open("a") as request_log:
    print(method, key, file=request_log)
assert "CATALOG_CACHE_WRITE_TOKEN" not in os.environ
destination = remote / key
if method == "PUT":
    assert "If-None-Match: *" in args and "@-" in args
    assert sys.stdin.read() == "Authorization: Bearer fixture-token\n"
    if os.environ.get("CACHE_MOCK_MODE") == "redirect":
        print(307)
    elif destination.exists():
        print(412)
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(pathlib.Path(args[args.index("--upload-file") + 1]).read_bytes())
        print(201)
else:
    assert "@-" not in args and "Accept-Encoding: identity" in args and "--http1.1" in args
    data = destination.read_bytes()
    assert int(args[args.index("--max-filesize") + 1]) == len(data)
    out = pathlib.Path(args[args.index("--output") + 1])
    headers = pathlib.Path(args[args.index("--dump-header") + 1])
    headers.write_bytes(b"HTTP/1.1 200 OK\r\n"
                        + (b"Content-Encoding: gzip\r\n" if os.environ.get("CACHE_MOCK_MODE") == "encoded" else b"")
                        + b"\r\n")
    out.write_bytes(b"x" * len(data) if os.environ.get("CACHE_MOCK_MODE") == "corrupt" else data)
    print(200)
PY
chmod 700 "$scratch/bin/curl"
export PATH="$scratch/bin:$PATH"
export CACHE_MOCK_REMOTE="$scratch/remote"
export CATALOG_CACHE_WRITE_ORIGIN=https://write.test
export CATALOG_CACHE_READ_ORIGIN=https://read.test
export CATALOG_CACHE_WRITE_TOKEN=fixture-token

object_hash=$(printf 'object' | sha256sum)
manifest_hash=$(printf 'result' | sha256sum)
object="objects/sha256/${object_hash%% *}"
manifest="results/sha256/${manifest_hash%% *}"
printf 'object' > "$cache/$object"
printf 'result' > "$cache/$manifest"
printf 'PUT %s\nGET %s\nPUT %s\nGET %s\n' "$object" "$object" "$manifest" "$manifest" > "$scratch/expected"
bash "$script" publish "$cache"
cmp "$scratch/expected" "$CACHE_MOCK_REMOTE/requests"
: > "$CACHE_MOCK_REMOTE/requests"
bash "$script" publish "$cache"
cmp "$scratch/expected" "$CACHE_MOCK_REMOTE/requests"

for bad_reply in corrupt encoded; do
  : > "$CACHE_MOCK_REMOTE/requests"
  if CACHE_MOCK_MODE=$bad_reply bash "$script" publish "$cache"; then
    echo "invalid public readback ($bad_reply) must stop publication" >&2
    exit 1
  fi
  head -n 2 "$scratch/expected" | cmp - "$CACHE_MOCK_REMOTE/requests"
done
: > "$CACHE_MOCK_REMOTE/requests"
if CACHE_MOCK_MODE=redirect bash "$script" publish "$cache"; then
  echo 'a redirect must be refused' >&2
  exit 1
fi
head -n 1 "$scratch/expected" | cmp - "$CACHE_MOCK_REMOTE/requests"

: > "$CACHE_MOCK_REMOTE/requests"
printf 'tampered' > "$cache/$manifest"
if bash "$script" publish "$cache"; then
  echo 'mismatching local data must not be uploaded' >&2
  exit 1
fi
test ! -s "$CACHE_MOCK_REMOTE/requests"
