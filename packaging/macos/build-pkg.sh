#!/bin/bash
# Builds the macOS installer: the window as "Encedo WG.app", both command-line
# clients, the launchd job that runs the privileged component, and the script
# that takes it all away again.
#
#   packaging/macos/build-pkg.sh <arm64|amd64>
#
# Run on macOS from the repository root, after the cell has built
#   dist/wg-hem-darwin-<arch>, dist/wg-quick-encedo-darwin-<arch>,
#   dist-gui/encedo-wg-gui-darwin-<arch> and dist-gui/VERSION.
# Writes dist-pkg/wg-hem-gui-darwin-<arch>.pkg.
#
# Signed when the environment names the identities (docs/MACOS.md, phase 5),
# the same names onchato's release uses:
#   APPLE_SIGNING_IDENTITY    "Developer ID Application: <company> (<TEAMID>)"
#   APPLE_INSTALLER_IDENTITY  "Developer ID Installer: <company> (<TEAMID>)"
#   APPLE_KEYCHAIN            optional, the keychain holding both (CI makes a
#                             temporary one: a locked login keychain is what
#                             makes codesign over ssh fail errSecInternalComponent)
# and notarised and stapled when it also has the App Store Connect API key:
#   APPLE_API_KEY (key id), APPLE_API_ISSUER, APPLE_API_KEY_PATH (the .p8 file)
# With none of them the bundle gets the ad-hoc signature it always had, and the
# installer opens past a Gatekeeper warning: for testing only. An identity set
# but empty counts as none.
#
# Signing also rewrites dist/wg-hem-darwin-<arch> and
# dist/wg-quick-encedo-darwin-<arch> in place, so the loose command-line
# clients the release carries are the same signed files as the installer's.
set -euo pipefail

arch="${1:?usage: $0 <arm64|amd64>}"
here="packaging/macos"
cli="dist/wg-hem-darwin-$arch"
quick="dist/wg-quick-encedo-darwin-$arch"
gui="dist-gui/encedo-wg-gui-darwin-$arch"
for f in "$cli" "$quick" "$gui" dist-gui/VERSION; do
	[ -f "$f" ] || { echo "missing $f - build the cell first" >&2; exit 1; }
done

stamp="$(cat dist-gui/VERSION)"
# CFBundleShortVersionString wants numbers; the stamp goes in CFBundleVersion.
release="${stamp%%[+-]*}"

# The two halves refuse each other unless their stamps match; checked here, on
# the machine that can run both, rather than after somebody installs them.
# Only the native architecture can be run, as with the MSI.
if [ "$arch" = "$(uname -m | sed 's/x86_64/amd64/')" ]; then
	said="$("$cli" version)"
	[ "$said" = "wg-hem $stamp" ] || { echo "stamp mismatch: $said, want $stamp" >&2; exit 1; }
fi

signing="${APPLE_SIGNING_IDENTITY:-}"
installer="${APPLE_INSTALLER_IDENTITY:-}"
notarise=""
if [ -n "${APPLE_API_KEY:-}${APPLE_API_ISSUER:-}${APPLE_API_KEY_PATH:-}" ]; then
	notarise=yes
fi
# All or nothing, said here by name rather than as an opaque failure later:
# an installer signed only inside, or notarised without a signature, is not
# something to ship by accident.
if [ -n "$signing$installer$notarise" ]; then
	missing=""
	[ -n "$signing" ]   || missing="$missing APPLE_SIGNING_IDENTITY"
	[ -n "$installer" ] || missing="$missing APPLE_INSTALLER_IDENTITY"
	if [ -n "$notarise" ]; then
		[ -n "${APPLE_API_KEY:-}" ]      || missing="$missing APPLE_API_KEY"
		[ -n "${APPLE_API_ISSUER:-}" ]   || missing="$missing APPLE_API_ISSUER"
		[ -f "${APPLE_API_KEY_PATH:-}" ] || missing="$missing APPLE_API_KEY_PATH(file)"
	fi
	[ -z "$missing" ] || { echo "signing asked for, but not set:$missing" >&2; exit 1; }
fi
# macOS ships bash 3.2, where "${a[@]}" of an empty array trips set -u; hence
# the ${a[@]+...} form wherever kc is expanded.
kc=()
[ -z "${APPLE_KEYCHAIN:-}" ] || kc=(--keychain "$APPLE_KEYCHAIN")

# Developer ID, the hardened runtime and a secure timestamp on every Mach-O:
# notarisation refuses a binary without the last two. Inside out, never
# --deep, which would sign whatever it finds with one set of options.
sign() { # sign <path> <identifier>
	codesign --force --options runtime --timestamp \
		--sign "$signing" ${kc[@]+"${kc[@]}"} --identifier "$2" "$1"
	codesign --verify --strict --verbose=2 "$1"
	codesign -d --verbose=2 "$1" 2>&1 | grep -q 'flags=.*runtime' \
		|| { echo "$1: no hardened runtime after signing" >&2; exit 1; }
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
root="$work/root"

# Submits one file to Apple and waits. The first submission on a new account
# took about 37 minutes at onchato, hence the long timeout. --wait exits 0 even
# for Invalid, so the status is read from the output, and the log - which says
# which binary and why - is printed when it is not Accepted.
notary() { # notary <file>
	local result="$work/notary-$(basename "$1").txt" id
	xcrun notarytool submit "$1" --key "$APPLE_API_KEY_PATH" \
		--key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER" \
		--wait --timeout 2h | tee "$result"
	if ! grep -q '^ *status: Accepted' "$result"; then
		id="$(sed -n 's/^ *id: //p' "$result" | head -1)"
		[ -z "$id" ] || xcrun notarytool log "$id" --key "$APPLE_API_KEY_PATH" \
			--key-id "$APPLE_API_KEY" --issuer "$APPLE_API_ISSUER" || true
		echo "notarisation of $1 was not accepted" >&2
		exit 1
	fi
}

if [ -n "$signing" ]; then
	sign "$cli"   com.encedo.wg.hem
	sign "$quick" com.encedo.wg.quick
	# The loose clients go out in a .tar.gz. A bare binary cannot be stapled,
	# but once Apple has seen it Gatekeeper finds the ticket online; a zip is
	# simply the container notarytool takes.
	if [ -n "$notarise" ]; then
		mkdir "$work/clients"
		cp "$cli" "$quick" "$work/clients/"
		ditto -c -k "$work/clients" "$work/clients.zip"
		notary "$work/clients.zip"
	fi
fi

app="$root/Applications/Encedo WG.app/Contents"
mkdir -p "$app/MacOS" "$app/Resources"
install -m 755 "$gui" "$app/MacOS/encedo-wg-gui"
sed -e "s/@RELEASE@/$release/" -e "s/@STAMP@/$stamp/" "$here/Info.plist.in" > "$app/Info.plist"
plutil -lint "$app/Info.plist" >/dev/null

# The icon, from the one PNG the repository keeps, at the sizes an iconset has.
iconset="$work/icon.iconset"
mkdir -p "$iconset"
for s in 16 32 128 256 512; do
	sips -z $s $s gui/packaging/icon-1024.png --out "$iconset/icon_${s}x${s}.png" >/dev/null
	d=$((s * 2))
	sips -z $d $d gui/packaging/icon-1024.png --out "$iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Resources/icon.icns"

# The bundle is signed as a whole, with the Developer ID when there is one and
# ad hoc otherwise. The Go linker signs the executable alone, so the bundle had
# no identity tying the Info.plist to it, and macOS listed the app under Local
# Network with the switch on while still refusing its connections ("no route to
# the address"). Launched from Terminal it worked, on Terminal's permission.
# Re-signing the installed bundle this way fixed it on the first Mac,
# 2026-11-14. Its one executable is inside it, so signing the bundle is the
# inside-out order already.
if [ -n "$signing" ]; then
	sign "$app/.." com.encedo.wg
else
	codesign --force --sign - "$app/.."
	codesign --verify --strict "$app/.."
fi

mkdir -p "$root/usr/local/bin" "$root/Library/LaunchDaemons"
install -m 755 "$cli"   "$root/usr/local/bin/wg-hem"
install -m 755 "$quick" "$root/usr/local/bin/wg-quick-encedo"
install -m 755 "$here/encedo-wg-uninstall" "$root/usr/local/bin/encedo-wg-uninstall"
install -m 644 "$here/com.encedo.wg.plist" "$root/Library/LaunchDaemons/com.encedo.wg.plist"
plutil -lint "$root/Library/LaunchDaemons/com.encedo.wg.plist" >/dev/null

# Without this, Installer may put the app wherever it finds an older copy
# with the same bundle id instead of /Applications.
comp="$work/component.plist"
pkgbuild --analyze --root "$root" "$comp" >/dev/null
plutil -replace BundleIsRelocatable -bool NO "$comp"

mkdir -p dist-pkg
out="dist-pkg/wg-hem-gui-darwin-$arch.pkg"
pkgsign=()
[ -z "$installer" ] || pkgsign=(--sign "$installer" --timestamp ${kc[@]+"${kc[@]}"})
pkgbuild --root "$root" --component-plist "$comp" \
	--scripts "$here/scripts" \
	--identifier com.encedo.wg --version "$release" \
	--install-location / ${pkgsign[@]+"${pkgsign[@]}"} "$out"
pkgutil --payload-files "$out" | sed 's/^/  /'
[ -z "$installer" ] || pkgutil --check-signature "$out"

# Notarise and staple the outermost container: a .pkg downloaded in a browser is
# what Gatekeeper assesses, not the app inside it.
if [ -n "$notarise" ]; then
	notary "$out"
	xcrun stapler staple "$out"
	xcrun stapler validate "$out"
	# What a Mac does with the downloaded file: source=Notarized Developer ID.
	spctl --assess --type install --verbose=2 "$out"
fi
ls -l "$out"
