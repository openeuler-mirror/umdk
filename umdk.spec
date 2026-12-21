# Build options (disabled by default)
%bcond_with asan
%bcond_with tsan
%bcond_with gcov
%bcond_with extra_ubcore_symbols

# Module selection (build all if none specified)
%bcond_with urma
%bcond_with ums
%bcond_with urpc
%bcond_with dlock

# Enabled by default
%bcond_without udma

%ifarch aarch64
%bcond_with 64kb
%endif

%if %{with 64kb}
%global ums_suffix     -64kb
%global ums_summary    kmod file of UMS (64KB page size)
%global ums_conflict   umdk-ums
%global ums_kernel_req kernel-64k
%global ums_page_size  65536
%else
%global ums_suffix     %{nil}
%global ums_summary    kmod file of ums
%global ums_conflict   umdk-ums-64kb
%global ums_kernel_req kernel
%global ums_page_size  4096
%endif
%global kernel_devel_pkg %{ums_kernel_req}-devel

%global build_all   (!(%{with ums} || %{with urma} || %{with urpc} || %{with dlock}))
%global build_urpc  (%{build_all} || %{with urpc})
%global build_urma  (%{build_urpc} || %{with urma})
%global build_ums   (%{build_all} || %{with ums})
%global build_dlock (%{build_all} || %{with dlock})

%if %{build_ums} && %{undefined kernel_version}
    %global kernel_version %(
        KERNEL_DEVEL_COUNT=$(rpm -qa %{kernel_devel_pkg} 2>/dev/null | wc -l);
        if [ "$KERNEL_DEVEL_COUNT" -eq 1 ]; then
            rpm -q --qf '%%{VERSION}-%%{RELEASE}.%%{ARCH}' %{kernel_devel_pkg} 2>/dev/null;
        else
            uname -r;
        fi
    )
%endif

%if %{undefined rpm_release}
    %global rpm_release 0
%endif

Name          : umdk
Summary       : Unified memory development kit
Version       : 25.12.0
Release       : %{rpm_release}%{?dist}
Group         : umdk
License       : Proprietary
Vendor        : Huawei Technologies Co., Ltd
Source0       : %{name}-%{version}.tar.gz
ExclusiveArch : x86_64 aarch64

BuildRequires:  rpm-build, make, cmake, gcc, gcc-c++, glibc-devel
Requires:       glibc, glib2

%if %{with asan}
BuildRequires:  libasan, libubsan
Requires:       libasan, libubsan
%endif
%if %{with tsan}
Requires:       libtsan
%endif
%if %{build_all}
Requires: umdk-urma-lib = %{version}
Requires: umdk-urma-devel = %{version}
Requires: umdk-urma-tools = %{version}
Requires: umdk-urma-bin = %{version}
Requires: umdk-urpc-framework = %{version}
Requires: umdk-urpc-framework-devel = %{version}
Requires: umdk-urpc-framework-tools = %{version}
Requires: umdk-urpc-umq = %{version}
Requires: umdk-urpc-umq-devel = %{version}
Requires: umdk-urpc-umq-tools = %{version}
Requires: umdk-dlock-lib = %{version}
Requires: umdk-dlock-devel = %{version}
Requires: umdk-ums-kmod = %{version}
Requires: umdk-ums-tools = %{version}
Requires: umdk-ums-agent = %{version}
%endif

%description
A new system interconnect architecture

%if %{build_urma}
%package urma-lib
Requires:       glibc
%if %{with udma}
BuildRequires:  libummu-devel
Requires:       libummu
%endif
Summary:        Basic URMA libraries of UMDK

%description urma-lib
This package contains basic URMA libraries of UMDK, such as liburma.so.

%package urma-devel
Summary:        Include Files and Libraries mandatory for URMA
Requires:       umdk-urma-lib = %{version}

%description urma-devel
This package contains all necessary include files and libraries needed
to develop applications that require the provided includes and
libraries.

%package urma-tools
Summary:        tools of urma
BuildRequires:  libnl3-devel
Requires:       glibc, libnl3, umdk-urma-lib = %{version}
%description urma-tools
tools of urma, contains  urma_perftest, urma_admin, urma_ping, urma_diag.

%package urma-bin
Summary:        binary file of urma
Requires:       glibc, libnl3
%description urma-bin
binary file of urma

%package urma-example
Summary:        UMDK examples
Requires:       glibc, umdk-urma-lib = %{version}
%description urma-example
This package contains all the executable examples of UMDK.
%endif

%if %{build_urpc}
%package urpc-framework
Summary:        URPC framework shared library
BuildRequires:  openssl-devel
Requires:       umdk-urma-lib
%description urpc-framework
This package contains the URPC framework shared libraries (e.g. liburpc.so).

%package urpc-umq
Summary:        URPC umq shared library
BuildRequires:  openssl-devel
Requires:       umdk-urma-lib
%description urpc-umq
This package contains the URPC umq shared libraries (e.g. libumq.so).

%package urpc-framework-devel
Summary:        URPC framework development headers
Requires:       umdk-urpc-framework = %{version}
%description urpc-framework-devel
This package contains all necessary headers for URPC framework development.

%package urpc-umq-devel
Summary:        UMQ development headers
Requires:       umdk-urpc-umq = %{version}
%description urpc-umq-devel
This package contains all necessary headers for UMQ development.

%package urpc-framework-example
Summary:        URPC framework example
Requires:       umdk-urma-lib umdk-urpc-framework-devel = %{version}
%description urpc-framework-example
This package contains example for URPC framework.

%package urpc-umq-example
Summary:        UMQ example
Requires:       umdk-urma-lib umdk-urpc-umq-devel = %{version}
%description urpc-umq-example
This package contains example for URPC umq.

%package urpc-framework-tools
Summary:        URPC framework tools
Requires:       umdk-urma-lib umdk-urpc-framework-devel = %{version}
%description urpc-framework-tools
This package contains urpc_admin and related URPC framework tools.

%package urpc-umq-tools
Summary:        UMQ tools
Requires:       umdk-urma-lib umdk-urpc-umq-devel = %{version}
%description urpc-umq-tools
This package contains umq_perftest and related UMQ tools.
%endif

%if %{build_dlock}
%package dlock-lib
Summary:        Library files of dlock
BuildRequires:  openssl-devel
Requires:       umdk-urma-lib = %{version}

%description dlock-lib
This package contains the libdlock*.so files for the distributed lock feature.

%package dlock-devel
Summary:        Include development libraries and headers for dlock
Requires:       umdk-dlock-lib = %{version}

%description dlock-devel
This package contains all necessary include files and libraries needed
to develop applications based on dlock.

%package dlock-example
Summary:        Executable examples of dlock
Requires:       umdk-dlock-lib = %{version}

%description dlock-example
This package contains all the executable examples of dlock.
%endif

%if %{build_ums}
%package ums%{ums_suffix}
Summary:        %{ums_summary}
BuildRequires:  glib2-devel, libnl3-devel, %{kernel_devel_pkg}
Requires:       glib2, libnl3, %{ums_kernel_req}
Provides:       umdk-ums-kmod = %{version}
Conflicts:      %{ums_conflict}
%description ums%{ums_suffix}
UMS kernel module for transparent TCP acceleration via shared memory over UB

%package ums-tools
Summary:        tools of ums
%description ums-tools
tools of ums, contains ums_run

%package ums-agent
Summary:        UMS Agent daemon for secure token exchange
BuildRequires:  systemd-devel, keyutils-libs-devel, openssl-devel
Requires:       systemd-libs, glib2, libnl3, openssl, keyutils
Requires(pre):  shadow-utils
%description ums-agent
UMS Agent is a user-space daemon for secure TokenValue exchange
between UMS kernel modules via TLS 1.3 channel.
%endif

%if !%{build_all}
    %global debug_package %{nil}
%endif

%prep
%setup -c -n %{name}-%{version}

%build
    cmake ./src/ -DCMAKE_INSTALL_PREFIX=/usr\
    -DBUILD_DATE=%{rpm_build_date} \
%if %{with asan}
    -DASAN="enable" \
%endif
%if %{with tsan}
    -DTSAN="enable" \
%endif
%if %{with gcov}
    -DCODE_COVERAGE="enable" \
%endif
%if %{build_ums}
    -DKERNEL_RELEASE=%{kernel_version} \
    -DKERNEL_PATH=/lib/modules/%{kernel_version}/build \
%endif
%if %{build_all}
    -DBUILD_ALL="enable" \
%else
    -DBUILD_ALL="disable" \
%if %{build_urma}
    -DBUILD_URMA="enable" \
%endif
%if %{build_ums}
    -DBUILD_UMS="enable" \
%endif
%if %{build_urpc}
    -DBUILD_URPC="enable" \
%endif
%if %{build_dlock}
    -DBUILD_DLOCK="enable" \
%endif
%endif
%if %{without udma_stb64_disable}
    -DUDMA_ST64B="enable" \
%endif
%if %{without udma}
    -DBUILD_UDMA="disable" \
%endif
%if %{with extra_ubcore_symbols}
    -DBUILD_EXTRA_UBCORE_SYMBOLS="enable" \
%endif

make %{?_smp_mflags}

%install
%{__rm} -rf %{buildroot}
make install DESTDIR=%{buildroot}

%if %{with gcov}
    mkdir -p %{buildroot}/var/lib/umdk/gcov/%{name}
    find %{_builddir} -name '*.gcno' -exec cp --parents {} %{buildroot}/var/lib/umdk/gcov/%{name} \;
%endif

%clean
%{__rm} -rf %{buildroot}

%if %{build_all}
%files
%endif

%if %{build_urma}
%files urma-lib
%defattr(-,root,root)
    %{_libdir}/liburma.so.*
    %{_libdir}/liburma_common.so.*
    %dir %{_libdir}/urma
    %{_libdir}/urma/liburma_ubagg.so.*
%if %{with udma}
    %{_libdir}/urma/liburma-udma.so
%endif
    /etc/rsyslog.d/urma.conf
    /etc/logrotate.d/urma
    %attr(0755,root,root) /etc/cron.hourly/urma-logrotate

%post urma-lib
if [ -x %{_bindir}/systemctl ] && [ -x %{_sbindir}/rsyslogd ]; then
    %{_bindir}/systemctl restart rsyslog >/dev/null  2>&1
fi

%files urma-devel
%defattr(-,root,root)
    %{_libdir}/liburma.so
    %{_libdir}/liburma_common.so
    %{_libdir}/urma/liburma_ubagg.so
    %dir %{_includedir}/ub
    %dir %{_includedir}/ub/umdk
    %dir %{_includedir}/ub/umdk/urma
    %{_includedir}/ub/umdk/urma/urma_*.h
    %{_includedir}/ub/umdk/urma/uvs_types.h
    %{_includedir}/ub/umdk/urma/uvs_api.h
%if %{with udma}
    %dir %{_includedir}/ub/umdk/urma/udma
    %{_includedir}/ub/umdk/urma/udma/udma_u_ctl.h
%endif
%if %{with gcov}
    %dir /var/lib/umdk/gcov/%{name}
    /var/lib/umdk/gcov/%{name}/
%endif

%pre urma-tools
if [ -d /usr/bin/urma_admin ] && [ ! -L /usr/bin/urma_admin ]; then
    rm -rf /usr/bin/urma_admin
fi

%files urma-tools
%defattr(-,root,root)
    %{_bindir}/urma_admin
    %{_bindir}/urma_ping
    /etc/rsyslog.d/urma_admin.conf
    %{_bindir}/urma_perftest
    %{_bindir}/urma_diag

%post urma-tools
if [ -x %{_bindir}/systemctl ] && [ -x %{_sbindir}/rsyslogd ]; then
    %{_bindir}/systemctl restart rsyslog >/dev/null  2>&1
fi

%files urma-bin
%defattr(-,root,root)
    /etc/rsyslog.d/tpsa.conf
    /etc/logrotate.d/tpsa
    %{_libdir}/libtpsa.so
    %{_libdir}/libtpsa.so.*
%post urma-bin
if [ -x %{_bindir}/systemctl ]; then
    %{_bindir}/systemctl daemon-reload >/dev/null  2>&1
fi
if [ -x %{_bindir}/systemctl ] && [ -x %{_sbindir}/rsyslogd ]; then
    %{_bindir}/systemctl restart rsyslog >/dev/null  2>&1
fi

%files urma-example
%defattr(-,root,root)
    %{_bindir}/urma_sample
    %dir %{_docdir}/umdk-examples
    %dir %{_docdir}/umdk-examples/urma_example
    %{_docdir}/umdk-examples/urma_example/README.md
%endif

%if %{build_urpc}
%files urpc-framework
%defattr(-,root,root)
    %{_libdir}/liburpc_framework.so.*
    /etc/rsyslog.d/urpc_framework.conf
    /etc/logrotate.d/urpc_framework

%files urpc-umq
%defattr(-,root,root)
    %{_libdir}/libumq.so.*
    %{_libdir}/libumq_buf.so.*
    %{_libdir}/libumq_ub.so.*
    /etc/rsyslog.d/umq.conf
    /etc/logrotate.d/umq

%files urpc-framework-devel
%defattr(-,root,root)
    %{_libdir}/liburpc_framework.so
    %dir %{_includedir}/ub
    %dir %{_includedir}/ub/umdk
    %dir %{_includedir}/ub/umdk/urpc
    %{_includedir}/ub/umdk/urpc/urpc_framework_api.h
    %{_includedir}/ub/umdk/urpc/urpc_framework_types.h
    %{_includedir}/ub/umdk/urpc/urpc_framework_errno.h

%files urpc-umq-devel
%defattr(-,root,root)
    %{_libdir}/libumq.so
    %{_libdir}/libumq_buf.so
    %{_libdir}/libumq_ub.so
    %dir %{_includedir}/ub
    %dir %{_includedir}/ub/umdk
    %dir %{_includedir}/ub/umdk/urpc
    %dir %{_includedir}/ub/umdk/urpc/umq
    %{_includedir}/ub/umdk/urpc/umq/umq_api.h
    %{_includedir}/ub/umdk/urpc/umq/umq_errno.h
    %{_includedir}/ub/umdk/urpc/umq/umq_pro_api.h
    %{_includedir}/ub/umdk/urpc/umq/umq_pro_types.h
    %{_includedir}/ub/umdk/urpc/umq/umq_types.h
    %{_includedir}/ub/umdk/urpc/umq/umq_dfx_api.h
    %{_includedir}/ub/umdk/urpc/umq/umq_dfx_types.h

%files urpc-framework-example
%defattr(-,root,root)
    %{_bindir}/urpc_framework_example
    %dir %{_docdir}/umdk-examples/urpc_example/urpc_framework_example

%files urpc-umq-example
%defattr(-,root,root)
    %{_bindir}/umq_example
    %dir %{_docdir}/umdk-examples/urpc_example/umq_example

%files urpc-framework-tools
%defattr(-,root,root)
    %{_bindir}/urpc_admin
    %{_bindir}/urpc_framework_perftest

%files urpc-umq-tools
%defattr(-,root,root)
    %{_bindir}/umq_perftest
%endif

%if %{build_dlock}
%files dlock-lib
%defattr(-,root,root)
    %{_libdir}/libdlockm.so.*
    %{_libdir}/libdlocks.so.*
    %{_libdir}/libdlockc.so.*

%files dlock-devel
%defattr(-,root,root)
    %{_libdir}/libdlockm.so
    %{_libdir}/libdlocks.so
    %{_libdir}/libdlockc.so
    %dir %{_includedir}/ub
    %dir %{_includedir}/ub/umdk
    %dir %{_includedir}/ub/umdk/ulock
    %dir %{_includedir}/ub/umdk/ulock/dlock
    %{_includedir}/ub/umdk/ulock/dlock/dlock_client_api.h
    %{_includedir}/ub/umdk/ulock/dlock/dlock_types.h
    %{_includedir}/ub/umdk/ulock/dlock/dlock_server_api.h

%files dlock-example
%defattr(-,root,root)
    %{_bindir}/dlock_primary_test
    %{_bindir}/dlock_client_test
    %{_bindir}/dlock_client_object_test
%endif

%if %{build_ums}
%files ums%{ums_suffix}
%defattr(-,root,root)
    %dir /lib/modules/%{kernel_version}/extra/ums/
    /lib/modules/%{kernel_version}/extra/ums/ums.ko
    /etc/modules-load.d/ums.conf

%pre ums%{ums_suffix}
RUNTIME_PAGESIZE=$(getconf PAGESIZE)
EXPECTED_PAGESIZE=%{ums_page_size}
if [ "$RUNTIME_PAGESIZE" != "$EXPECTED_PAGESIZE" ]; then
    fmt_size() { [ $1 -ge 1024 ] && echo "$(( $1 / 1024 ))KB" || echo "${1}B"; }
    echo "ERROR: umdk-ums%{ums_suffix} requires $(fmt_size $EXPECTED_PAGESIZE) page size kernel," \
         "but current is $(fmt_size $RUNTIME_PAGESIZE)." >&2
    exit 1
fi
exit 0

%post ums%{ums_suffix}
if [ -d /lib/modules/$(uname -r)/kernel/net/smc ]; then
    %{__rm} -rf /lib/modules/$(uname -r)/kernel/net/smc
fi
if [ "%{kernel_version}" != "$(uname -r)" ]; then
    mkdir -p /lib/modules/$(uname -r)/weak-updates/drivers/ums/
    echo "/lib/modules/%{kernel_version}/extra/ums/ums.ko" | /sbin/weak-modules --add-module --no-initramfs --verbose
fi

echo "omit_drivers+=\" ums \"" > /etc/dracut.conf.d/ums.conf

/sbin/depmod -a $(uname -r)

%postun ums%{ums_suffix}
if [ $1 -eq 0 ]; then
    if [ "%{kernel_version}" != "$(uname -r)" ]; then
        if [ -d /lib/modules/$(uname -r)/weak-updates/drivers ]; then
                %{__rm} -rf /lib/modules/$(uname -r)/weak-updates/drivers/ums/ums.ko
                %{__rm} -rf /lib/modules/$(uname -r)/weak-updates/drivers/ums/
            else
                %{__rm} -rf /lib/modules/$(uname -r)/weak-updates/ums/ums.ko
                %{__rm} -rf /lib/modules/$(uname -r)/weak-updates/ums/
        fi
    fi
fi
/sbin/depmod -a $(uname -r)

%files ums-tools
%defattr(-,root,root)
    /usr/lib/libums-preload.so
    /usr/bin/ums_run

%postun ums-tools
if [ $1 -eq 0 ]; then
    [ -f /usr/lib/libums-preload.so ] && %{__rm} -f /usr/lib/libums-preload.so || :
    [ -f /usr/bin/ums_run ] && %{__rm} -f /usr/bin/ums_run || :
fi

%pre ums-agent
getent passwd ums >/dev/null || \
    useradd -r -s /sbin/nologin -d /var/lib/ums ums

%post ums-agent
if [ -x %{_bindir}/systemctl ] && [ -x %{_sbindir}/rsyslogd ]; then
    %{_bindir}/systemctl restart rsyslog >/dev/null  2>&1
fi
%systemd_post ums_agent.service

%preun ums-agent
%systemd_preun ums_agent.service

%postun ums-agent
%systemd_postun ums_agent.service

%files ums-agent
%defattr(-,root,root)
    %attr(750,root,ums) %{_sbindir}/ums_agent
    %attr(644,root,root) %{_unitdir}/ums_agent.service
    %dir %attr(750,root,ums) /etc/ums_agent
    %attr(640,root,ums) %config(noreplace) /etc/ums_agent/ums_agent.conf
    %attr(644,root,root) /etc/rsyslog.d/ums_agent.conf
    %attr(644,root,root) /etc/logrotate.d/ums_agent
%endif

%changelog
* Fri Jun 26 2026 umdk wujie <wujie66@huawei.com>
- Change package version to 25.12.0 to keep package version consistency for sp3 branch.
* Tue Jun 16 2026 huying <huying21@huawei.com>
- ums: support building umdk-ums-64kb for 64KB page size kernel
* Fri May 29 2026 umdk wujie <wujie66@huawei.com>
- Change package version to 26.06.0.
* Tue Dec 30 2025 umdk
- Initial UMDK-25.12.0 rpm spec file.
