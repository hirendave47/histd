# /etc/profile.d/usagewatch.sh  (installed by `usagewatch install`)
# Load the right hook for the interactive shell. Safe no-op if binary missing.

if ! command -v usagewatch >/dev/null 2>&1; then
    return 0 2>/dev/null || :
fi

# bash
if [ -n "${BASH_VERSION:-}" ]; then
    if [ "${USAGEWATCH_NO_HOOK:-0}" != "1" ]; then
        . /usr/local/share/usagewatch/usagewatch.bash 2>/dev/null || \
        . /etc/usagewatch/usagewatch.bash 2>/dev/null || :
    fi
# zsh
elif [ -n "${ZSH_VERSION:-}" ]; then
    if [ "${USAGEWATCH_NO_HOOK:-0}" != "1" ]; then
        . /usr/local/share/usagewatch/usagewatch.zsh 2>/dev/null || \
        . /etc/usagewatch/usagewatch.zsh 2>/dev/null || :
    fi
# POSIX sh: session-only
elif [ "${USAGEWATCH_NO_HOOK:-0}" != "1" ]; then
    . /usr/local/share/usagewatch/usagewatch.sh 2>/dev/null || \
    . /etc/usagewatch/usagewatch.sh 2>/dev/null || :
fi
