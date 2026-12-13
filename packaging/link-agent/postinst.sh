#!/bin/sh
# Runs after installing or upgrading the reacher-link-agent package.
set -e
install -d -m 0700 -o reacherlink -g reacherlink /var/lib/reacherlink
chown root:reacherlink /etc/reacherlink/reacherlink.env
chmod 0640 /etc/reacherlink/reacherlink.env
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	# An upgrade restarts a running agent; a new install waits to be linked.
	systemctl try-restart reacherlink.service >/dev/null 2>&1 || true
fi
if [ ! -s /var/lib/reacherlink/agent.json ] && ! systemctl is-active --quiet reacherlink.service 2>/dev/null; then
	echo "Reacher Link agent installed. Put the server and one-time code in /etc/reacherlink/reacherlink.env,"
	echo "then run: sudo systemctl enable --now reacherlink"
fi
exit 0
