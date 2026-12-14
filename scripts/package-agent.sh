#!/usr/bin/env bash
# Linux packages of the Reacher Link agent, built from a release's
# reacherlink-linux-<arch>.tar.gz:
#   reacher-link-agent_<version>_<arch>.deb and reacher-link-agent-<version>.<arch>.rpm
# (file names keep the tag's "-": GitHub release asset names cannot hold "~")
#
#   package-agent.sh VERSION RELEASE_DIRECTORY OUTPUT_DIRECTORY
#
# Needs dpkg-deb and rpmbuild. Packages install /usr/bin/reacherlink, a
# hardened reacherlink.service running as the reacherlink system user, and
# /etc/reacherlink/reacherlink.env for the server and one-time code. The
# service is not enabled until the agent is configured.
set -euo pipefail
umask 022

version=${1#v}
release=$2
out=$3
root=$(cd "$(dirname "$0")/.." && pwd -P)
files=$root/packaging/link-agent
: "${SOURCE_DATE_EPOCH:=$(git -C "$root" show -s --format=%ct HEAD)}"
export SOURCE_DATE_EPOCH

# 1.2.3-rc.1 sorts before 1.2.3 in both dpkg and rpm as 1.2.3~rc.1.
pkgversion=${version/-/\~}
pkgversion=${pkgversion//-/.}
mkdir -p "$out"
out=$(cd "$out" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

stage() { # stage <arch> <dir>: the installed file tree
	local arch=$1 dir=$2 unpacked=$work/unpacked-$1
	mkdir -p "$unpacked"
	tar -xzf "$release/reacherlink-linux-$arch.tar.gz" -C "$unpacked"
	install -D -m 0755 "$unpacked/reacherlink" "$dir/usr/bin/reacherlink"
	install -D -m 0644 "$files/reacherlink.service" "$dir/usr/lib/systemd/system/reacherlink.service"
	install -D -m 0640 "$files/reacherlink.env" "$dir/etc/reacherlink/reacherlink.env"
	install -D -m 0644 "$unpacked/LICENSE" "$dir/usr/share/doc/reacher-link-agent/LICENSE"
	install -D -m 0644 "$unpacked/SOURCE.txt" "$dir/usr/share/doc/reacher-link-agent/SOURCE.txt"
	if [ -d "$unpacked/licenses" ]; then
		mkdir -p "$dir/usr/share/doc/reacher-link-agent"
		cp -R "$unpacked/licenses" "$dir/usr/share/doc/reacher-link-agent/licenses"
	fi
	find "$dir" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
}

description="Reacher Link agent: carries Reacher CM connections into this network
 An outbound-only agent that connects to a Reacher CM Sync server's link hub
 and forwards approved connections to this host or to allowed machines on
 its network. See https://github.com/rsipka/ReacherCM-Sync/blob/main/docs/link-agent-setup.md"

for arch in amd64 arm64; do
	# ---- deb ----
	dir=$work/deb-$arch
	stage "$arch" "$dir"
	mkdir -p "$dir/DEBIAN"
	cat > "$dir/DEBIAN/control" <<CONTROL
Package: reacher-link-agent
Version: $pkgversion
Architecture: $arch
Maintainer: Reacher CM <noreply@github.com>
Depends: adduser | passwd
Section: net
Priority: optional
Homepage: https://github.com/rsipka/ReacherCM-Sync
Description: $description
CONTROL
	echo /etc/reacherlink/reacherlink.env > "$dir/DEBIAN/conffiles"
	install -m 0755 "$files/preinst.sh" "$dir/DEBIAN/preinst"
	install -m 0755 "$files/postinst.sh" "$dir/DEBIAN/postinst"
	install -m 0755 "$files/prerm.sh" "$dir/DEBIAN/prerm"
	dpkg-deb --root-owner-group -Zxz --build "$dir" "$out/reacher-link-agent_${version}_${arch}.deb" >/dev/null

	# ---- rpm ----
	rpmarch=x86_64
	[ "$arch" = amd64 ] || rpmarch=aarch64
	tree=$work/rpm-tree-$arch
	stage "$arch" "$tree"
	top=$work/rpm-$arch
	mkdir -p "$top/SPECS"
	cat > "$top/SPECS/agent.spec" <<SPEC
%global debug_package %{nil}
%global __strip /bin/true
%global _build_id_links none
%define _binary_payload w9.xzdio
Name: reacher-link-agent
Version: ${pkgversion}
Release: 1
Summary: Reacher Link agent: carries Reacher CM connections into this network
License: AGPL-3.0-only
URL: https://github.com/rsipka/ReacherCM-Sync
Requires(pre): shadow-utils
%description
An outbound-only agent that connects to a Reacher CM Sync server's link hub
and forwards approved connections to this host or to allowed machines on
its network.
%install
cp -a "${tree}/." "%{buildroot}/"
%pre
$(cat "$files/preinst.sh")
%post
$(cat "$files/postinst.sh")
%preun
$(cat "$files/prerm.sh")
%files
%attr(0755,root,root) /usr/bin/reacherlink
%attr(0644,root,root) /usr/lib/systemd/system/reacherlink.service
%dir %attr(0755,root,root) /etc/reacherlink
%config(noreplace) %attr(0640,root,reacherlink) /etc/reacherlink/reacherlink.env
%doc /usr/share/doc/reacher-link-agent
SPEC
	rpmbuild --quiet -bb --target "$rpmarch-linux" \
		--define "_topdir $top" --define "_rpmdir $out" --define "_build_name_fmt reacher-link-agent-${version}.%%{ARCH}.rpm" \
		--define "use_source_date_epoch_as_buildtime 1" --define "clamp_mtime_to_source_date_epoch 1" \
		"$top/SPECS/agent.spec" >/dev/null
done
ls -1 "$out"
