#!/bin/sh
# The one command to check this Linux PC: runs everything, then opens the report.
#
#   thor-triage             all checks, with THOR Lite if it is installed (can take hours)
#   thor-triage quick       the same without THOR Lite and without the comparison with original packages
#   thor-triage --accept    the last report is reviewed, later ones only count what is new
#   thor-triage update      get the newest version. Reports, accepted findings and THOR Lite stay
#
# Any other options go to linux-triage.py as they are. How to install it is in README.md.
#
# Nothing here is taken on trust: before every run, these programs are compared with the ones on GitHub.
# If one of them was changed, nothing starts. Earlier versions do start, but the report says so.
address=https://github.com/JMGResearch/thor-triage
home=/opt/thor-triage
starter=/usr/local/bin/thor-triage
here=$(dirname "$(readlink -f "$0")")

# Get what is published, with all earlier versions, into a new folder that only root can change.
download() {
    new=$(mktemp -d) || return 1
    trap 'rm -rf "$new"' EXIT
    # Settings on this PC must not lead git to another place.
    export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
    timeout 60 git clone -q --template= "$address" "$new/published" 2> "$new/problem"
}

published() { git -C "$new/published" "$@"; }

version_in() { sed -n 's/^VERSION = "\([0-9.]*\)".*/\1/p' "$1/linux-triage.py"; }

# Which published version are the programs in folder $1? Then $commit is the newest one with exactly these programs.
# If none, $changed tells what differs from the closest one.
compare() {
    changed='' fewest=1000
    for commit in $(published rev-list HEAD); do
        list='' count=0
        for file in $(published ls-tree --name-only "$commit" | grep -E '\.(py|sh|ps1)$'); do
            if [ "$(published rev-parse "$commit:$file")" != "$(published hash-object --no-filters "$1/$file" 2> /dev/null)" ]; then
                list="$list $file" count=$((count + 1))
            fi
        done
        if [ $count -lt $fewest ]; then
            fewest=$count changed=$list
        fi
        if [ $count -eq 0 ]; then
            return 0
        fi
    done
    return 1
}

# Bring the results, the accepted findings and THOR Lite from folder $1. Nothing that is there already is replaced.
bring() {
    if [ ! -d "$1" ] || [ "$(readlink -f "$1")" = "$(readlink -f "$place")" ]; then
        return
    fi
    if [ -f "$1/thor-linux/thor-lite-linux-64" ] && [ ! -e "$place/thor-linux" ]; then
        if [ -L "$1/thor-linux" ]; then
            cp -rH "$1/thor-linux" "$place/thor-linux"
        else
            mv "$1/thor-linux" "$place/thor-linux"
        fi
    fi
    for item in "$1"/triage-linux/run-* "$1"/triage-linux/*.json; do
        if [ -e "$item" ] && [ ! -e "$place/triage-linux/${item##*/}" ]; then
            mv "$item" "$place/triage-linux/"
        fi
    done
}

# Put the published programs where only administrators can change them, with what earlier copies in the given folders left.
put_in_place() {
    if ! download; then
        echo "GitHub did not answer: $(cat "$new/problem")" >&2
        return 3
    fi
    umask 022
    if [ -f "$home/linux-triage.py" ] && ! compare "$home"; then
        kept=$home-changed-$(date +%Y%m%d-%H%M%S)
        mkdir "$kept" && for file in $changed; do [ ! -f "$home/$file" ] || cp -p "$home/$file" "$kept/"; done
        echo "These programs were not the published ones:$changed. Copies of them are in $kept" >&2
    fi
    place=$home
    if [ -L "$home" ]; then  # The way that earlier versions were installed.
        place=$home.new
    fi
    # The folders for the results of single runs are given to you, but only root can add or replace something next to them.
    mkdir -p "$place/triage-linux" && chown root:root "$place" "$place/triage-linux" && chmod 755 "$place" "$place/triage-linux" || return 3
    for file in $(published ls-files ':(glob)*' | grep -v '^\.'); do
        case $file in *.sh | *.py) mode=755 ;; *) mode=644 ;; esac
        install -o root -g root -m $mode "$new/published/$file" "$place/" || return 3
    done
    for folder in "$(readlink -f "$home")" "$@"; do
        bring "$folder"
    done
    if [ -d "$place/thor-linux" ]; then  # It runs as root, so nobody else may change it.
        chown -R root:root "$place/thor-linux" && chmod -R go-w "$place/thor-linux"
    fi
    if [ -L "$home" ]; then
        rm "$home" && mv "$place" "$home" || return 3
    fi
    if [ -e "$starter" ] && [ ! -L "$starter" ]; then
        echo "$starter is another program already. Start this one with: $home/thor-triage.sh" >&2
    else
        ln -sfn "$home/thor-triage.sh" "$starter"
    fi
    # The clone that the install line made is not needed any more, unless there is something else in it.
    if [ "$(dirname "$here")" = "${TMPDIR:-/tmp}" ] && [ "$(git -C "$here" remote get-url origin)" = "$address" ] &&
        [ -z "$(git -C "$here" status --porcelain --ignored)" ]; then
        rm -rf "$here"
    fi
    echo "Thor Triage $(version_in "$home") is in $home. Start it with: thor-triage"
}

check() {
    if ! download; then
        echo "GitHub did not answer, so these programs are not compared with the published ones." >&2
        result="not compared with GitHub, because it did not answer"
    elif compare "$here"; then
        version=$(version_in "$here") newest=$(version_in "$new/published")
        result="OK the same programs as version $version on GitHub"
        if [ "$commit" != "$(published rev-parse HEAD)" ]; then
            # Not stopped, but somebody could have put back an earlier version because it finds less.
            result="OLD an earlier version from GitHub ($version), not the newest one ($newest)"
            if [ "$version" != "$newest" ]; then
                echo "Version $newest is out. To get it: thor-triage update"
            else
                result="OLD version $version from GitHub, but not its newest programs"
                echo "Version $version was changed on GitHub. To get it: thor-triage update"
            fi
        fi
    else
        echo "STOPPED. These programs in $here are not the published ones:$changed" >&2
        echo "To put them aside and get the published ones: thor-triage update" >&2
        return 3
    fi
    rm -rf "$new"
    python3 -I "$here/linux-triage.py" --toolkit "$result" "$@"
}

as_root() {
    case $1 in
    install) shift; put_in_place "$@" ;;
    update) put_in_place "$here" ;;
    quick) shift; check "$@" ;;
    '')
        if [ -f "$here/thor-linux/thor-lite-linux-64" ]; then
            set -- --thor
        fi
        check --originals "$@"
        ;;
    *) check "$@" ;;
    esac
}

newest_report() { ls -t "$here"/triage-linux/run-*/report.html 2> /dev/null | head -n 1; }

main() {
    trap : INT  # Ctrl-C only stops the check that runs right now.
    if [ "$1" = as-root ]; then
        shift
        as_root "$@"
        return
    fi
    if [ "$(id -u)" -eq 0 ]; then
        as_root "$@"
        return
    fi
    before=$(newest_report)
    sudo sh "$here/thor-triage.sh" as-root "$@"
    code=$?
    report=$(newest_report)
    # Without a desktop there is no browser.
    if [ "$report" != "$before" ] && [ -n "$DISPLAY$WAYLAND_DISPLAY" ]; then
        xdg-open "$report"
    fi
    return $code
}

main "$@"
exit
