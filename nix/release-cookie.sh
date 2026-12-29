# mixRelease removes the build cookie. With distribution disabled the cookie
# is process-local. A leading '+' in raw Base64 can be parsed as a BEAM flag.
set -eo pipefail
RELEASE_COOKIE="$(head -c 32 /dev/urandom | sha256sum | cut -c 1-64)"
test "${#RELEASE_COOKIE}" -eq 64
export RELEASE_COOKIE
