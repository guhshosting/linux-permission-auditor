Name:           linux-permission-auditor
Version:        1.0.0
Release:        1%{?dist}
Summary:        Read-only Linux filesystem permission and ownership auditor

License:        MIT
URL:            https://example.com/linux-permission-auditor
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cmake >= 3.16
BuildRequires:  gcc-c++
BuildRequires:  libacl-devel
%if 0%{?suse_version}
BuildRequires:  libacl-devel
%endif
Requires:       libacl

%description
linux-permission-auditor is a read-only, Linux-only command-line utility
that audits filesystem permissions, ownership, special permission bits
(SUID/SGID/sticky), and POSIX ACLs. It ships with a real analysis engine
that distinguishes genuinely concerning findings from normal
configuration, rather than flagging every SUID binary or world-writable
path as dangerous.

It never modifies permissions, ownership, or ACLs, has no daemon or
background service component, and produces text, JSON, or Markdown
output suitable for both interactive use and scripting.

%prep
%autosetup

%build
# Plain cmake invocation (not the %%cmake/%%cmake_build macros) so this spec
# builds on any RPM-based distribution with a stock cmake package, without
# requiring a distro-specific RPM cmake-macros package.
cmake -S . -B redhat-linux-build \
  -DCMAKE_INSTALL_PREFIX=%{_prefix} \
  -DCMAKE_INSTALL_LIBDIR=%{_lib} \
  -DCMAKE_BUILD_TYPE=Release \
  -DLPA_BUILD_TESTS=OFF
cmake --build redhat-linux-build %{?_smp_mflags}

%install
DESTDIR=%{buildroot} cmake --install redhat-linux-build

%files
%license LICENSE
%doc README.md docs/ARCHITECTURE.md CHANGELOG.md
%{_bindir}/linux-permission-auditor
%{_mandir}/man1/linux-permission-auditor.1*

%changelog
* Wed Aug 12 2026 linux-permission-auditor contributors <noreply@example.com> - 1.0.0-1
- Initial release.
