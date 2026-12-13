#!/bin/sh
# Runs before removing (not upgrading) the reacher-link-agent package.
set -e
case "$1" in
	remove|purge|0)
		if [ -d /run/systemd/system ]; then
			systemctl disable --now reacherlink.service >/dev/null 2>&1 || true
		fi
		;;
esac
exit 0
