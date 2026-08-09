#!/usr/bin/env bash
# Scope-safe request helper.  ./bbq.sh <identity|anon> <curl args...> <url>
#
# A shim over lib/req.py, which does the actual work: scope gate, rate limit,
# identifying header, per-identity cookie jar, token injection, gated redirect
# following, trace. Kept because muscle memory is "./bbq.sh user_b ...".
#
# The engagement is $BBHUNT_ENG, or the nearest ancestor directory holding a
# scope.yaml — so this works unchanged from inside an engagement directory.
exec python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/req.py" "$@"
