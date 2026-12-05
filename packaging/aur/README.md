# AUR packaging

`python-plainshark` — packages the PyPI release for Arch Linux.

The package tracks the **released** version on PyPI, not this git branch. A change
reaches AUR only after it ships in a PyPI release.

## First publish

Requires an [AUR account](https://aur.archlinux.org) with an SSH key registered.

```bash
git clone ssh://aur@aur.archlinux.org/python-plainshark.git
cd python-plainshark
cp /path/to/plainshark/packaging/aur/{PKGBUILD,.SRCINFO} .
makepkg -si          # local sanity build + install
git add PKGBUILD .SRCINFO
git commit -m "Initial import: python-plainshark 0.1.2"
git push
```

## Updating to a new release

After a new version is on PyPI:

```bash
# bump pkgver in PKGBUILD, reset pkgrel to 1, then refresh the checksum:
updpkgsums                       # rewrites sha256sums from the new source
makepkg --printsrcinfo > .SRCINFO
makepkg -si                      # verify it builds and installs
git commit -am "Update to <version>" && git push
```

`pkgrel` increments only when the packaging changes without a new upstream version.
