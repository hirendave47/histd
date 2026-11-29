# usagewatch - zsh integration
# Source from /etc/zsh/zshrc or ~/.zshrc
# Native preexec/precmd hooks. Augmentation; kernel auditd is primary.

if [[ "${__USAGEWATCH_LOADED:-0}" == "1" ]]; then return 0; fi
__USAGEWATCH_LOADED=1

__UW_BIN="${USAGEWATCH_BIN:-usagewatch}"
__UW_SOCKET="${USAGEWATCH_SOCKET:-/run/usagewatch/usagewatch.sock}"
__UW_SPOOL="${USAGEWATCH_SPOOL:-/var/lib/usagewatch/spool}"

zmodload zsh/datetime 2>/dev/null
if [[ -z "${__UW_SESSION_ID:-}" ]]; then
    __UW_SESSION_ID="zsh-$$-${EPOCHSECONDS:-0}-$RANDOM"
fi

__uw_tty() {
    if [[ -n "${SSH_TTY:-}" ]]; then print -r -- "${SSH_TTY#/dev/}"; return; fi
    local t="$(tty 2>/dev/null)"
    [[ "$t" == /dev/* ]] && print -r -- "${t#/dev/}"
}

__uw_now_ns() {
    if [[ -n "${EPOCHREALTIME:-}" ]]; then
        local sec="${EPOCHREALTIME%.*}" frac="${EPOCHREALTIME#*.}"
        frac="${frac}000000"; frac="${frac[1,9]}"
        print -r -- "${sec}${frac}"
    else
        print -r -- "$(date +%s%N 2>/dev/null || echo 0)"
    fi
}

__uw_emit_shell_session() {
    command "$__UW_BIN" emit-shell-session "$1" \
        --shell zsh --shell-version "${ZSH_VERSION:-}" \
        --session-id "$__UW_SESSION_ID" --tty "$(__uw_tty)" --shell-pid "$$" --pwd "$PWD" \
        --socket "$__UW_SOCKET" --spool-dir "$__UW_SPOOL" 2>/dev/null || true
}

__UW_CMD=""
__UW_CMD_START=""
__UW_LAST_CMD=""

__uw_preexec() {
    __UW_CMD="$1"            # full command line as entered
    __UW_CMD_START=$(__uw_now_ns)
}

__uw_precmd() {
    local ec=$?
    local end_ns=$(__uw_now_ns)
    if [[ -n "$__UW_CMD" ]]; then
        local -a __uw_args
        __uw_args=( --command "$__UW_CMD" --exit-code "$ec" --end-ns "$end_ns" )
        [[ -n "${__UW_CMD_START:-}" ]] && __uw_args+=( --start-ns "$__UW_CMD_START" )
        command "$__UW_BIN" emit-command "${__uw_args[@]}" \
            --shell zsh --shell-version "${ZSH_VERSION:-}" \
            --session-id "$__UW_SESSION_ID" --tty "$(__uw_tty)" --shell-pid "$$" --pwd "$PWD" \
            --timestamp-local "$(date '+%Y-%m-%dT%H:%M:%S%z' 2>/dev/null || true)" \
            --timestamp-local-tz "$(date '+%Z' 2>/dev/null || true)" \
            --socket "$__UW_SOCKET" --spool-dir "$__UW_SPOOL" 2>/dev/null || true
        __UW_LAST_CMD="$__UW_CMD"
        __UW_CMD=""
        __UW_CMD_START=""
    fi
    return $ec
}

autoload -Uz add-zsh-hook 2>/dev/null
add-zsh-hook preexec __uw_preexec
add-zsh-hook precmd  __uw_precmd

__uw_emit_shell_session start
add-zsh-hook zshexit __uw_emit_shell_session_end 2>/dev/null
__uw_emit_shell_session_end() { __uw_emit_shell_session end; }
