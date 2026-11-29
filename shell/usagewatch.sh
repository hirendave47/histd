# usagewatch - POSIX sh integration
# POSIX sh has no per-command hook, so we can only record the *session*
# (start/end, user, tty, source IP). Per-command capture for /bin/sh scripts
# and `sh -c` is provided by **kernel auditd** (non-bypassable). Only load
# this in interactive shells.

if [ "${__USAGEWATCH_LOADED:-0}" = "1" ]; then return 0 2>/dev/null || :; fi
__USAGEWATCH_LOADED=1

__UW_BIN="${USAGEWATCH_BIN:-usagewatch}"
__UW_SOCKET="${USAGEWATCH_SOCKET:-/run/usagewatch/usagewatch.sock}"
__UW_SPOOL="${USAGEWATCH_SPOOL:-/var/lib/usagewatch/spool}"
__UW_SESSION_ID="sh-$$-$(date +%s 2>/dev/null || echo 0)"

command "$__UW_BIN" emit-shell-session start \
    --shell sh --session-id "$__UW_SESSION_ID" --shell-pid "$$" --pwd "$PWD" \
    --socket "$__UW_SOCKET" --spool-dir "$__UW_SPOOL" 2>/dev/null || :

trap 'command "$__UW_BIN" emit-shell-session end --shell sh --session-id "$__UW_SESSION_ID" --shell-pid "$$" --pwd "$PWD" --socket "$__UW_SOCKET" --spool-dir "$__UW_SPOOL" 2>/dev/null || :' EXIT
