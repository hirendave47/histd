# /etc/profile.d/histd.sh  (installed by `histd install`)
# Load the right hook for the interactive shell. Safe no-op if binary missing.

if ! command -v histd >/dev/null 2>&1; then
    return 0 2>/dev/null || :
fi

# bash
if [ -n "${BASH_VERSION:-}" ]; then
    if [ "${HISTD_NO_HOOK:-0}" != "1" ]; then
        . /usr/local/share/histd/histd.bash 2>/dev/null || \
        . /etc/histd/histd.bash 2>/dev/null || :
    fi
# zsh
elif [ -n "${ZSH_VERSION:-}" ]; then
    if [ "${HISTD_NO_HOOK:-0}" != "1" ]; then
        . /usr/local/share/histd/histd.zsh 2>/dev/null || \
        . /etc/histd/histd.zsh 2>/dev/null || :
    fi
# POSIX sh: session-only
elif [ "${HISTD_NO_HOOK:-0}" != "1" ]; then
    . /usr/local/share/histd/histd.sh 2>/dev/null || \
    . /etc/histd/histd.sh 2>/dev/null || :
fi
