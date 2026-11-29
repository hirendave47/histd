# usagewatch - bash integration
# Source from /etc/profile.d/usagewatch.sh or ~/.bashrc
#
# Records every interactive command (raw line + exit code + duration + context)
# to the usagewatch daemon. This is *augmentation*; kernel auditd is the
# non-bypassable source. Safe to source multiple times.

# Only for interactive bash.
case $- in *i*) ;; *) return 0 2>/dev/null || exit 0 ;; esac

# avoid double-loading
if [ "${__USAGEWATCH_LOADED:-0}" = "1" ]; then return 0 2>/dev/null || :; fi
__USAGEWATCH_LOADED=1

__UW_BIN="${USAGEWATCH_BIN:-usagewatch}"
__UW_SOCKET="${USAGEWATCH_SOCKET:-/run/usagewatch/usagewatch.sock}"
__UW_SPOOL="${USAGEWATCH_SPOOL:-/var/lib/usagewatch/spool}"

# stable per-shell session id
if [ -z "${__UW_SESSION_ID:-}" ]; then
    __UW_SESSION_ID="bash-$$-$(date +%s 2>/dev/null || echo 0)-$RANDOM"
fi

__uw_now_ns() {
    # nanoseconds; prefer bash 5 $EPOCHREALTIME, fall back to date, then seconds.
    if [ -n "${EPOCHREALTIME:-}" ]; then
        local er="$EPOCHREALTIME"
        local sec="${er%.*}"
        local frac="${er#*.}"
        frac="${frac}000000"
        frac="${frac:0:9}"
        printf '%s%s\n' "$sec" "$frac"
        return
    fi
    if date +%s%N 2>/dev/null | grep -q '^[0-9]*$'; then date +%s%N; return; fi
    printf '%s000000000\n' "$(date +%s 2>/dev/null || echo 0)"
}

__uw_tty() {
    if [ -n "${SSH_TTY:-}" ]; then printf '%s' "$SSH_TTY" | sed 's|^/dev/||'; return; fi
    local t; t=$(tty 2>/dev/null); case "$t" in /dev/*) printf '%s' "${t#/dev/}";; not\ a\ tty|"") :;; *) printf '%s' "$t";; esac
}

__uw_emit_shell_session() {
    # $1 = start|end
    command "$__UW_BIN" emit-shell-session "$1" \
        --shell bash --shell-version "${BASH_VERSION:-}" \
        --session-id "$__UW_SESSION_ID" \
        --tty "$(__uw_tty)" --shell-pid "$$" --pwd "$PWD" \
        --socket "$__UW_SOCKET" --spool-dir "$__UW_SPOOL" \
        2>/dev/null || true
}

# ---- per-command capture ----
__UW_LAST_HISTNUM=""

__uw_extract_last_history() {
    # prints: <histnum>\n<command...>
    HISTTIMEFORMAT= builtin history 1 2>/dev/null
}

__uw_prompt_command() {
    local ec=$?            # exit code of the just-finished command  (FIRST!)
    local end_ns; end_ns=$(__uw_now_ns)

    # capture raw last command line + history number
    local entry num cmd
    entry=$(__uw_extract_last_history)
    if [ -n "$entry" ]; then
        # strip leading whitespace, then the history number, then one space
        num=$(printf '%s\n' "$entry" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]].*$//')
        # command = everything after "<num> <space(s)>". history prints `%5d  %s`.
        cmd=$(printf '%s\n' "$entry" | sed -e 's/^[[:space:]]*[0-9][0-9]*[[:space:]]*//')
        # trim leading/trailing whitespace introduced by history formatting
        cmd=$(printf '%s' "$cmd" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')

        if [ -n "$num" ] && [ "$num" != "$__UW_LAST_HISTNUM" ] && [ -n "$cmd" ]; then
            __UW_LAST_HISTNUM=$num
            command "$__UW_BIN" emit-command \
                --command "$cmd" \
                --exit-code "$ec" \
                --end-ns "$end_ns" \
                --shell bash --shell-version "${BASH_VERSION:-}" \
                --session-id "$__UW_SESSION_ID" \
                --tty "$(__uw_tty)" --shell-pid "$$" --pwd "$PWD" \
                --command-seq "$num" \
                --timestamp-local "$(date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || true)" \
                --timestamp-local-tz "$(date '+%Z' 2>/dev/null || true)" \
                --socket "$__UW_SOCKET" --spool-dir "$__UW_SPOOL" \
                2>/dev/null || true
        fi
    fi

    # chain any pre-existing PROMPT_COMMAND (saved at install time)
    if [ -n "${__UW_ORIG_PROMPT_COMMAND:-}" ]; then
        eval "$__UW_ORIG_PROMPT_COMMAND"
    fi
    return "$ec"
}

# install PROMPT_COMMAND, preserving existing
if [ -n "${PROMPT_COMMAND:-}" ] && [ "${PROMPT_COMMAND}" != "__uw_prompt_command" ]; then
    __UW_ORIG_PROMPT_COMMAND=$PROMPT_COMMAND
fi
PROMPT_COMMAND=__uw_prompt_command

# make sure every command is recorded in history (we read from it). We don't
# clobber user policy that intentionally ignores space-prefixed commands; those
# are still caught by kernel auditd.
# Keep timestamps OUT of our reads.
HISTTIMEFORMAT=${HISTTIMEFORMAT:-}

# session lifecycle
__uw_emit_shell_session start

# chain EXIT trap
__UW_ORIG_EXIT_TRAP=$(trap -p EXIT 2>/dev/null | sed -e "s/^trap -- '//" -e "s/' EXIT\$//")
__uw_on_exit() {
    __uw_emit_shell_session end
    if [ -n "${__UW_ORIG_EXIT_TRAP:-}" ]; then eval "$__UW_ORIG_EXIT_TRAP"; fi
}
trap __uw_on_exit EXIT
