#!/usr/bin/env bash
# Signed apt and dnf repositories for a release's Reacher Link agent packages:
#   apt install reacher-link-agent   /   dnf install reacher-link-agent
#
#   package-repos.sh <dir-with-the-.deb-and-.rpm-files> <out-dir> <base-url-of-the-packages>
#
# The secret key is read from $REPO_GPG_PRIVATE_KEY (armored) and its
# passphrase from $REPO_GPG_PASSPHRASE, imported into a throwaway GNUPGHOME.
# APT: a flat repository (index next to the packages); pages.yml puts the
# index and the .deb files on the website. DNF: repodata whose <location>
# entries point at the .rpm files in the release; repomd.xml is signed.
set -euo pipefail

pkgs=$1
out=$2
base=${3%/}

: "${REPO_GPG_PRIVATE_KEY:?the signing key is missing}"
: "${REPO_GPG_PASSPHRASE:?the signing key passphrase is missing}"

export GNUPGHOME
GNUPGHOME=$(mktemp -d)
trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"
printf '%s\n' "$REPO_GPG_PRIVATE_KEY" | gpg --batch --quiet --import
fpr=$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr/ {print $10; exit}')
[ -n "$fpr" ] || { echo "No secret key was imported" >&2; exit 1; }
REPO_GPG_PASSPHRASE=${REPO_GPG_PASSPHRASE%%[$'\r\n']*}
if ! printf 'check\n' | gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 --local-user "$fpr" \
	--clearsign --output /dev/null 3<<<"$REPO_GPG_PASSPHRASE" 2>/dev/null; then
	echo "::error::The secret APT_GPG_PASSPHRASE does not unlock the key in APT_GPG_PRIVATE_KEY ($fpr)." >&2
	exit 1
fi
sign() {
	gpg --batch --yes --pinentry-mode loopback --passphrase-fd 3 --local-user "$fpr" "$@" 3<<<"$REPO_GPG_PASSPHRASE"
}

mkdir -p "$out/apt" "$out/rpm"

cp "$pkgs"/*.deb "$out/apt/"
(
	cd "$out/apt"
	apt-ftparchive packages . > Packages
	gzip -9kn Packages
	apt-ftparchive \
		-o APT::FTPArchive::Release::Origin=ReacherCM-Sync \
		-o APT::FTPArchive::Release::Label=ReacherCM-Sync \
		-o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
		-o APT::FTPArchive::Release::Description="Reacher Link agent" \
		release . > Release
	sign --clearsign --output InRelease Release
	sign --armor --detach-sign --output Release.gpg Release
	rm -f ./*.deb
)

cp "$pkgs"/*.rpm "$out/rpm/"
(
	cd "$out/rpm"
	createrepo_c --quiet --location-prefix "$base/" .
	sign --armor --detach-sign --output repodata/repomd.xml.asc repodata/repomd.xml
	rm -f ./*.rpm
)

gpg --batch --armor --export "$fpr" > "$out/reachercm-packages.asc"
echo "Signed with $fpr"
