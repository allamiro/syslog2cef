# Package for the official Debian archive

`debian/` is the packaging that goes to Debian. It builds from source as Debian
requires, unlike [build-deb.sh](../build-deb.sh), which makes the ready `.deb`
of each GitHub release. Users of the GitHub `.deb` do not need any of this.

Differences from the GitHub `.deb`: the Python module is installed for the
system's Python, the default input is `/var/log/syslog`, and the package is
checked by the upstream tests during the build.

## Build and test

On Debian sid, with `build-essential debhelper devscripts dh-python git lintian`
and the `Build-Depends` of `debian/control`:

```bash
packaging/debian/build-source-package.sh /tmp/out
```

`/tmp/out` then has the files to upload, the package to try, and `lintian.txt`.

## What is automated

[debian.yml](../../../.github/workflows/debian.yml) builds the package on Debian
sid, installs it and runs its tests, for each pull request that changes it. For a
release tag it also signs the source package with the release key and uploads it
to [mentors.debian.net](https://mentors.debian.net). The account there must have
the public key, [RPM-GPG-KEY-syslogcef](../../rpm/RPM-GPG-KEY-syslogcef).

Nothing is uploaded while `debian/changelog` has `#ITP` in place of a bug number.

mentors.debian.net is where a Debian developer, the sponsor, takes a package from.
The step from there into Debian is always made by a person of Debian. After some
uploads without corrections the maintainer can ask for the right to upload to
Debian directly ([Debian Maintainer](https://wiki.debian.org/DebianMaintainer)).

## First submission, once

1. **Report the intent to package (ITP).** Send [itp.txt](itp.txt) as a plain
   text mail to `submit@bugs.debian.org`. The answer has the bug number.
2. Put the number in `debian/changelog` in place of `ITP`:
   `Initial release. (Closes: #1234567)`, and merge it.
3. **Upload:** run the workflow "Debian package" from `main` with "Sign and
   upload" checked. A mail from mentors.debian.net confirms the upload.
4. **Ask for a sponsor.** The page of the package on mentors.debian.net has a
   filled-in request (RFS). Send it to `submit@bugs.debian.org`, and turn on
   "Needs a sponsor".

## Later versions

Add an entry for the version to `debian/changelog` in the pull request of the
version bump (`dch -v X.Y.Z-1 "New upstream release."`; a test checks it). The
release tag does the rest. Tell the sponsor that the new version is there.

A change of the packaging alone gets the next Debian revision, such as
`X.Y.Z-2`, and is uploaded by running the workflow by hand.
