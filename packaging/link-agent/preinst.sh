#!/bin/sh
# Runs before installing or upgrading the reacher-link-agent package: its
# files belong to the reacherlink group, so the user comes first.
set -e
if ! getent group reacherlink >/dev/null; then
	groupadd --system reacherlink
fi
if ! getent passwd reacherlink >/dev/null; then
	useradd --system --gid reacherlink --home-dir /var/lib/reacherlink --no-create-home \
		--shell /usr/sbin/nologin --comment "Reacher Link agent" reacherlink
fi
exit 0
