# Optional desktop window for Kiri on a Linux host (`kiri-ui`).
# Packaged separately from `kiri` so default installs remain headless (#532).
%global debug_package %{nil}
%global __strip /bin/true
%global __brp_mangle_shebangs %{nil}

Name:           kiri-ui
Version:        %{kiri_version}
Release:        1%{?dist}
Summary:        Desktop window for Kiri (Docker API container runtime)
License:        Apache-2.0
URL:            https://runkiri.com
Source0:        kiri-window
Source1:        kiri.desktop
Source2:        dev.kiri.Kiri.metainfo.xml
Source3:        kiri-app-icon.svg
Source4:        kiri-app-icon-16.png
Source5:        kiri-app-icon-32.png
Source6:        kiri-app-icon-64.png
Source7:        kiri-app-icon-128.png
Source8:        kiri-app-icon-256.png
Source9:        kiri-app-icon-512.png
Source10:       LICENSE
Source11:       NOTICE
BuildArch:      %{kiri_arch}
AutoReq:        no
Requires:       kiri-engine = %{version}-%{release}
Requires:       gtk3
Requires:       webkit2gtk4.1
Recommends:     polkit
Conflicts:      kiri < %{version}-%{release}

%description
Desktop window, application launcher, icons, and system tray integration for
Kiri (`kiri ui`).

%prep

%build

%install
install -D -m 755 %{SOURCE0} %{buildroot}/usr/lib/kiri/kiri-window
install -D -m 644 %{SOURCE1} %{buildroot}%{_datadir}/applications/kiri.desktop
install -D -m 644 %{SOURCE2} %{buildroot}%{_datadir}/metainfo/dev.kiri.Kiri.metainfo.xml
install -D -m 644 %{SOURCE3} %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/kiri.svg
for s in 16 32 64 128 256 512; do
  install -D -m 644 %{_sourcedir}/kiri-app-icon-$s.png %{buildroot}%{_datadir}/icons/hicolor/${s}x${s}/apps/kiri.png
done
install -D -m 644 %{SOURCE10} %{buildroot}%{_licensedir}/%{name}/LICENSE
install -D -m 644 %{SOURCE11} %{buildroot}%{_licensedir}/%{name}/NOTICE

%preun
if [ "$1" -eq 0 ]; then
  for sig in TERM KILL; do
    pkill -$sig -f '^/usr/lib/kiri/kiri-window( |$)' >/dev/null 2>&1 || :
    [ "$sig" = KILL ] || sleep 1
  done
fi
exit 0

%files
%license %{_licensedir}/%{name}/LICENSE
%license %{_licensedir}/%{name}/NOTICE
%dir /usr/lib/kiri
/usr/lib/kiri/kiri-window
%{_datadir}/applications/kiri.desktop
%{_datadir}/icons/hicolor/*/apps/kiri.*
%{_datadir}/metainfo/dev.kiri.Kiri.metainfo.xml

%changelog
* Sun Oct 25 2026 Kiri <kiri@canestack.com> - %{kiri_version}-1
- Split desktop window into optional kiri-ui package
